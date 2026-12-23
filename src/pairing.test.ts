import { randomBytes } from 'node:crypto';
import { connect, type Socket } from 'node:net';
import { DatabaseSync } from 'node:sqlite';

import {
  auth,
  type OAuthClientProvider,
  type StoredOAuthClientInformation,
  type StoredOAuthTokens,
} from '@modelcontextprotocol/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { chatgpt, claude, type PairingClient } from './clients.js';
import {
  at,
  CHALLENGE,
  CLIENT_ID,
  DAY,
  ENDPOINT,
  Harness,
  HOUR,
  ISSUER,
  MINUTE,
  REDIRECT_URI,
  refusal,
  RESOURCE_METADATA,
  SERVER_METADATA,
  signInParams,
  tokensOf,
  VERIFIER,
} from './harness.js';
import { revoke } from './operator.js';
import { openPairing } from './pairing.js';

describe('sign-in', () => {
  let server: Harness;
  const sockets: Socket[] = [];

  beforeEach(async () => {
    server = new Harness();
    await server.start();
  });

  afterEach(async () => {
    for (const socket of sockets.splice(0)) {
      socket.destroy();
    }
    await server.dispose();
  });

  it.each([chatgpt, claude])(
    'lets a standard MCP client sign in as $name and renew',
    async (app) => {
      const { redirectUri } = app;
      let stored: StoredOAuthTokens | undefined;
      let identity: StoredOAuthClientInformation | undefined;
      let sentTo: URL | undefined;
      let verifier = '';
      const provider: OAuthClientProvider = {
        redirectUrl: redirectUri,
        clientMetadataUrl: app.clientId,
        clientMetadata: {
          client_name: app.name,
          redirect_uris: [redirectUri],
          token_endpoint_auth_method: 'none',
        },
        state: () => 'sdk-state',
        clientInformation: () => identity,
        saveClientInformation: (information) => {
          identity = information;
        },
        tokens: () => stored,
        saveTokens: (tokens) => {
          stored = tokens;
        },
        redirectToAuthorization: (url) => {
          sentTo = url;
        },
        saveCodeVerifier: (value) => {
          verifier = value;
        },
        codeVerifier: () => verifier,
      };
      const options = { serverUrl: ENDPOINT, fetchFn: server.fetch };
      expect(await auth(provider, options)).toBe('REDIRECT');

      // The page, as the browser would load and submit it.
      const page = await server.fetch(sentTo ?? '');
      expect(page.status).toBe(200);
      const html = await page.text();
      expect(html).toContain(`action="${ISSUER}/authorize"`);
      expect(html).toContain(`<strong>${app.name}</strong>`);
      expect(html).toContain(`notes oauth pair ${app.id}</code>`);
      expect(page.headers.get('content-security-policy')).toContain(
        `form-action 'self' ${new URL(redirectUri).origin};`,
      );
      const fields = new URLSearchParams(
        [...html.matchAll(/type="hidden" name="(\w+)" value="([^"]*)"/g)].map(
          ([, name, value]): [string, string] => [name ?? '', value ?? ''],
        ),
      );
      fields.set('pairing_code', server.pair(app.id));
      // A page with no referrer posts its form with the origin `null`.
      const approved = await server.fetch(`${ISSUER}/authorize`, {
        method: 'POST',
        headers: { origin: 'null' },
        body: fields,
      });
      expect(approved.status).toBe(303);
      const back = new URL(approved.headers.get('location') ?? '');
      expect(`${back.origin}${back.pathname}`).toBe(redirectUri);
      expect(back.searchParams.get('state')).toBe('sdk-state');
      expect(
        await auth(provider, {
          ...options,
          authorizationCode: back.searchParams.get('code') ?? '',
          iss: back.searchParams.get('iss') ?? '',
        }),
      ).toBe('AUTHORIZED');
      const first = stored?.access_token ?? '';
      expect(server.pairing.authenticate(`Bearer ${first}`)?.client).toBe(
        app.id,
      );

      expect(await auth(provider, options)).toBe('AUTHORIZED');
      expect(stored?.access_token).not.toBe(first);
      expect(await server.call(stored?.access_token ?? '')).toBe(200);
    },
  );

  it('keeps two clients apart', async () => {
    const asClaude = {
      client_id: claude.clientId,
      redirect_uri: claude.redirectUri,
    };
    // A code minted for one is no use to the other, and is not spent by it.
    const pairingCode = server.pair();
    expect((await server.submit(pairingCode, asClaude)).status).toBe(400);
    const code = await server.approve(pairingCode);
    expect(await refusal(await server.exchange(code, asClaude))).toBe(
      'invalid_grant',
    );
    const first = await tokensOf(await server.exchange(code));
    const second = await server.connect(claude);
    expect(await server.call(first.access_token)).toBe(200);
    expect(
      await refusal(await server.renew(first.refresh_token, asClaude)),
    ).toBe('invalid_grant');
    await tokensOf(await server.renew(first.refresh_token));

    // Neither redirect address serves for the other.
    const crossed = await server.fetch(
      `${ISSUER}/authorize?${signInParams({ client_id: claude.clientId }).toString()}`,
    );
    expect(crossed.status).toBe(400);
    expect(crossed.headers.get('location')).toBeNull();

    expect(revoke(server.operator, 'chatgpt')).toBe(true);
    expect(await server.call(first.access_token)).toBe(401);
    expect(await server.call(second.access_token)).toBe(200);
  });

  it('ends the connection of a client that is no longer allowed, for good', async () => {
    const first = await server.connect(chatgpt);
    const second = await server.connect(claude);
    await server.stop();
    await server.start(ENDPOINT, [claude]);
    expect(await server.call(first.access_token)).toBe(401);
    expect(await server.call(second.access_token)).toBe(200);
    await server.stop();
    await server.start();
    expect(await server.call(first.access_token)).toBe(401);
  });

  it.each([
    ['client ID', { ...chatgpt, clientId: 'https://other.example/client' }],
    ['redirect address', { ...chatgpt, redirectUri: 'https://other.example/' }],
  ])(
    'gives an app with another %s nothing its namesake was approved for',
    async (_what, app) => {
      const restartWith = async (client: PairingClient) => {
        await server.stop();
        await server.start(ENDPOINT, [client]);
      };
      const as = { client_id: app.clientId, redirect_uri: app.redirectUri };
      const tokens = await server.connect();
      await restartWith(app);
      expect(await server.call(tokens.access_token)).toBe(401);
      expect(await refusal(await server.renew(tokens.refresh_token, as))).toBe(
        'invalid_grant',
      );

      await restartWith(chatgpt);
      const code = await server.approve(server.pair());
      await restartWith(app);
      expect(await refusal(await server.exchange(code, as))).toBe(
        'invalid_grant',
      );

      // The owner's command still has the old entry.
      expect((await server.submit(server.pair(), as)).status).toBe(400);
    },
  );

  it('does not take on what a second server on the same file approves for another app', async () => {
    // As when a new release starts before the old one has stopped.
    const next = openPairing({
      ...server.operator,
      clients: [{ ...chatgpt, clientId: 'https://other.example/client' }],
      name: 'Notes',
      pairCommand: 'notes oauth pair',
    });
    try {
      const { access_token: access } = await server.connect();
      const caller = server.pairing.authenticate(`Bearer ${access}`);
      expect(caller?.client).toBe('chatgpt');
      expect(next.authenticate(`Bearer ${access}`)).toBeNull();
      expect(next.isActive(caller?.grantId ?? '')).toBe(false);
    } finally {
      next.close();
    }
  });

  it('goes by the apps it was opened with, whatever happens to the list later', async () => {
    await server.stop();
    const app = { ...chatgpt };
    const clients = [app];
    await server.start(ENDPOINT, clients);
    app.clientId = 'https://other.example/client';
    clients.push(claude);
    const as = { client_id: app.clientId };
    expect((await server.submit(server.pair(), as)).status).toBe(400);
    const { access_token: access } = await server.connect();
    expect(await server.call(access)).toBe(200);
  });

  it('keeps the connection of an app that is only called something else', async () => {
    const { access_token: access } = await server.connect();
    await server.stop();
    await server.start(ENDPOINT, [{ ...chatgpt, name: 'My ChatGPT' }]);
    expect(await server.call(access)).toBe(200);
  });

  it('publishes metadata built from the endpoint, whatever the request says', async () => {
    const headers = {
      'x-forwarded-host': 'evil.example',
      forwarded: 'host=evil.example',
    };
    const resource = await server.fetch(RESOURCE_METADATA, { headers });
    expect(await resource.json()).toEqual({
      resource: ENDPOINT,
      authorization_servers: [ISSUER],
      bearer_methods_supported: ['header'],
    });
    for (const url of [
      SERVER_METADATA,
      `${ISSUER}/.well-known/oauth-authorization-server`,
    ]) {
      expect(await (await server.fetch(url, { headers })).json()).toEqual({
        issuer: ISSUER,
        authorization_endpoint: `${ISSUER}/authorize`,
        token_endpoint: `${ISSUER}/token`,
        response_types_supported: ['code'],
        grant_types_supported: ['authorization_code', 'refresh_token'],
        code_challenge_methods_supported: ['S256'],
        token_endpoint_auth_methods_supported: ['none'],
        client_id_metadata_document_supported: true,
        authorization_response_iss_parameter_supported: true,
      });
    }
    expect(server.pairing.challenge).toBe(
      `Bearer resource_metadata="${RESOURCE_METADATA}"`,
    );
  });

  it('asks for a code on a page that cannot be framed, scripted or cached, and never approves by itself', async () => {
    server.pair();
    const hostile = '"><script>alert(1)</script>';
    const page = await server.fetch(
      `${ISSUER}/authorize?${signInParams({ state: hostile }).toString()}`,
    );
    expect(page.status).toBe(200);
    expect(page.headers.get('location')).toBeNull();
    expect(page.headers.get('cache-control')).toBe('no-store');
    expect(page.headers.get('referrer-policy')).toBe('no-referrer');
    expect(page.headers.get('x-frame-options')).toBe('DENY');
    const policy = page.headers.get('content-security-policy');
    expect(policy).toContain("default-src 'none'");
    expect(policy).toContain("frame-ancestors 'none'");
    expect(policy).toContain("form-action 'self' https://chatgpt.com;");
    expect(await page.text()).not.toContain('<script');
  });

  it('never redirects for another client or redirect URI', async () => {
    const code = server.pair();
    const foreign: Record<string, string | null>[] = [
      { client_id: 'https://evil.example/oauth/client.json' },
      { client_id: null },
      { redirect_uri: 'https://evil.example/callback' },
      { redirect_uri: `${REDIRECT_URI}/../evil` },
      { redirect_uri: null },
    ];
    for (const changes of foreign) {
      const shown = await server.fetch(
        `${ISSUER}/authorize?${signInParams(changes).toString()}`,
      );
      const submitted = await server.submit(code, changes);
      for (const response of [shown, submitted]) {
        expect(response.status).toBe(400);
        expect(response.headers.get('location')).toBeNull();
      }
    }
    const twice = signInParams({ pairing_code: code });
    twice.append('redirect_uri', 'https://evil.example/callback');
    expect((await server.post('/authorize', twice)).status).toBe(400);
    // None of those used the code up.
    expect((await server.submit(code)).status).toBe(303);
  });

  it('returns other request errors to ChatGPT with state and iss', async () => {
    for (const [changes, error] of [
      [{ response_type: 'token' }, 'unsupported_response_type'],
      [{ code_challenge_method: 'plain' }, 'invalid_request'],
      [{ code_challenge: null }, 'invalid_request'],
      [{ resource: 'https://mcp.example/other/mcp' }, 'invalid_target'],
      [{ resource: null }, 'invalid_target'],
    ] as const) {
      const response = await server.fetch(
        `${ISSUER}/authorize?${signInParams(changes).toString()}`,
      );
      expect(response.status).toBe(303);
      const back = new URL(response.headers.get('location') ?? '');
      expect(`${back.origin}${back.pathname}`).toBe(REDIRECT_URI);
      expect(Object.fromEntries(back.searchParams)).toEqual({
        error,
        state: 'state-1',
        iss: ISSUER,
      });
    }
  });

  it('accepts a pairing code once, within 10 minutes, however it is typed', async () => {
    const wrong = await server.submit('00000-00000');
    expect(wrong.status).toBe(400);
    expect(wrong.headers.get('location')).toBeNull();

    const first = server.pair();
    expect(first).toMatch(/^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/);
    const typed = first
      .toLowerCase()
      .replace('-', ' ')
      .replaceAll('0', 'o')
      .replaceAll('1', 'l');
    expect((await server.submit(` ${typed} `)).status).toBe(303);
    expect((await server.submit(first)).status).toBe(400);

    const expiring = server.pair();
    const minted = Date.now();
    at(minted, 10 * MINUTE + 1000);
    expect((await server.submit(expiring)).status).toBe(400);
    at(minted, 9 * MINUTE);
    expect((await server.submit(expiring)).status).toBe(303);
  });

  it('does not accept a spent pairing code again after its connection has ended', async () => {
    const pairingCode = server.pair();
    const code = await server.approve(pairingCode);
    await tokensOf(await server.exchange(code));
    expect(await refusal(await server.exchange(code))).toBe('invalid_grant');
    expect((await server.submit(pairingCode)).status).toBe(400);
  });

  it('exchanges an authorization code once, for its own verifier, within a minute', async () => {
    const other = { code_verifier: 'w'.repeat(43) };
    const guessed = await server.approve(server.pair());
    expect(await refusal(await server.exchange(guessed, other))).toBe(
      'invalid_grant',
    );
    // The failed attempt used the code up.
    expect(await refusal(await server.exchange(guessed))).toBe('invalid_grant');

    const late = await server.approve(server.pair());
    at(Date.now(), MINUTE + 1000);
    expect(await refusal(await server.exchange(late))).toBe('invalid_grant');
    vi.useRealTimers();

    const code = await server.approve(server.pair());
    const tokens = await tokensOf(await server.exchange(code));
    expect(await server.call(tokens.access_token)).toBe(200);
    // The code without its verifier proves nothing, so nothing ends.
    expect(await refusal(await server.exchange(code, other))).toBe(
      'invalid_grant',
    );
    expect(await server.call(tokens.access_token)).toBe(200);
    // With it, someone else has both: what the code produced ends.
    expect(await refusal(await server.exchange(code))).toBe('invalid_grant');
    expect(await server.call(tokens.access_token)).toBe(401);
    expect(await refusal(await server.renew(tokens.refresh_token))).toBe(
      'invalid_grant',
    );
  });

  it('refuses a foreign client, client authentication, resource or redirect without spending the credential', async () => {
    const code = await server.approve(server.pair());
    for (const [fields, error] of [
      [{ client_id: 'https://evil.example/client.json' }, 'invalid_client'],
      [{ client_secret: 'x' }, 'invalid_client'],
      [{ client_assertion: 'x' }, 'invalid_client'],
      [{ resource: 'https://mcp.example/other/mcp' }, 'invalid_target'],
      [{ redirect_uri: 'https://evil.example/callback' }, 'invalid_grant'],
      [{ grant_type: 'client_credentials' }, 'unsupported_grant_type'],
    ] as const) {
      expect(await refusal(await server.exchange(code, fields))).toBe(error);
    }
    const response = await server.exchange(code, {
      resource: ENDPOINT,
      redirect_uri: REDIRECT_URI,
    });
    expect(response.headers.get('cache-control')).toBe('no-store');
    const tokens = await tokensOf(response);
    expect(tokens).toMatchObject({ token_type: 'Bearer', expires_in: 3600 });
    expect(
      await refusal(
        await server.renew(tokens.refresh_token, {
          resource: 'https://mcp.example/other/mcp',
        }),
      ),
    ).toBe('invalid_target');
    await tokensOf(
      await server.renew(tokens.refresh_token, { resource: ENDPOINT }),
    );
  });

  it('renews with a new pair each time, and ends the connection when a used refresh token returns', async () => {
    const first = await server.connect();
    const second = await tokensOf(await server.renew(first.refresh_token));
    expect(second.refresh_token).not.toBe(first.refresh_token);
    expect(await server.call(second.access_token)).toBe(200);
    // Neither kind of token passes as the other.
    expect(await server.call(second.refresh_token)).toBe(401);
    expect(await refusal(await server.renew(second.access_token))).toBe(
      'invalid_grant',
    );
    expect(await server.call(second.access_token)).toBe(200);

    expect(await refusal(await server.renew(first.refresh_token))).toBe(
      'invalid_grant',
    );
    expect(await server.call(second.access_token)).toBe(401);
    expect(await refusal(await server.renew(second.refresh_token))).toBe(
      'invalid_grant',
    );
  });

  it('expires an access token after an hour and a refresh token after 30 days, used or not', async () => {
    const began = Date.now();
    const first = await server.connect();
    at(began, 59 * MINUTE);
    expect(await server.call(first.access_token)).toBe(200);
    at(began, HOUR + MINUTE);
    expect(await server.call(first.access_token)).toBe(401);

    at(began, 29 * DAY);
    const second = await tokensOf(await server.renew(first.refresh_token));
    // The used one has expired: refused, and no longer a sign of theft.
    at(began, 30 * DAY + HOUR);
    expect(await refusal(await server.renew(first.refresh_token))).toBe(
      'invalid_grant',
    );
    await tokensOf(await server.renew(second.refresh_token));

    const last = await server.connect();
    at(began, 61 * DAY);
    expect(await refusal(await server.renew(last.refresh_token))).toBe(
      'invalid_grant',
    );
  });

  it('cuts the client off at once on revoke, and voids a sign-in in progress', async () => {
    const tokens = await server.connect();
    expect(revoke(server.operator, 'chatgpt')).toBe(true);
    expect(await server.call(tokens.access_token)).toBe(401);
    expect(await refusal(await server.renew(tokens.refresh_token))).toBe(
      'invalid_grant',
    );

    const code = await server.approve(server.pair());
    revoke(server.operator, 'chatgpt');
    expect(await refusal(await server.exchange(code))).toBe('invalid_grant');

    const unused = server.pair();
    revoke(server.operator, 'chatgpt');
    expect((await server.submit(unused)).status).toBe(400);
    expect(revoke(server.operator, 'chatgpt')).toBe(false);
  });

  it('ends the previous connection when a new code is minted, for good', async () => {
    const old = await server.connect();
    const replaced = server.pair();
    const pairingCode = server.pair();
    expect(await server.call(old.access_token)).toBe(401);
    expect((await server.submit(replaced)).status).toBe(400);
    const current = await tokensOf(
      await server.exchange(await server.approve(pairingCode)),
    );
    // The new connection does not bring the old tokens back, and one of them
    // turning up does not end it.
    expect(await server.call(old.access_token)).toBe(401);
    expect(await refusal(await server.renew(old.refresh_token))).toBe(
      'invalid_grant',
    );
    expect(await server.call(current.access_token)).toBe(200);
  });

  it('names a connection the same through renewals and differently after a new pairing', async () => {
    const callerOf = (access: string) =>
      server.pairing.authenticate(`Bearer ${access}`);
    const first = await server.connect();
    const caller = callerOf(first.access_token);
    expect(caller?.client).toBe('chatgpt');
    const grantId = caller?.grantId ?? '';
    const renewed = await tokensOf(await server.renew(first.refresh_token));
    expect(callerOf(renewed.access_token)?.grantId).toBe(grantId);
    expect(server.pairing.isActive(grantId)).toBe(true);

    server.pair();
    expect(server.pairing.isActive(grantId)).toBe(false);
    const second = callerOf((await server.connect()).access_token);
    expect(second?.grantId).not.toBe(grantId);
    revoke(server.operator, 'chatgpt');
    expect(server.pairing.isActive(second?.grantId ?? '')).toBe(false);
  });

  it('calls a connection inactive once ChatGPT can no longer renew it', async () => {
    const began = Date.now();
    const { access_token: access } = await server.connect();
    const grantId =
      server.pairing.authenticate(`Bearer ${access}`)?.grantId ?? '';
    at(began, 29 * DAY);
    expect(server.pairing.isActive(grantId)).toBe(true);
    at(began, 30 * DAY + HOUR);
    expect(server.pairing.isActive(grantId)).toBe(false);
  });

  it('goes by the refresh token still in use when the clock was set back', async () => {
    const began = Date.now();
    at(began, 40 * DAY);
    const tokens = await server.connect();
    const grantId =
      server.pairing.authenticate(`Bearer ${tokens.access_token}`)?.grantId ??
      '';
    at(began, 0);
    await tokensOf(await server.renew(tokens.refresh_token));
    // The first access token expires an hour into day 40, the connection on day 30.
    at(began, 31 * DAY);
    expect(server.pairing.isActive(grantId)).toBe(false);
    expect(await server.call(tokens.access_token)).toBe(401);
  });

  it('keeps the connection across a restart, and drops it for good when the endpoint changes', async () => {
    const tokens = await server.connect();
    await server.stop();
    await server.start();
    expect(await server.call(tokens.access_token)).toBe(200);
    await server.stop();
    await server.start('https://other.example/notes/mcp');
    expect(await server.call(tokens.access_token)).toBe(401);
    await server.stop();
    await server.start();
    expect(await server.call(tokens.access_token)).toBe(401);
    expect(await refusal(await server.renew(tokens.refresh_token))).toBe(
      'invalid_grant',
    );
  });

  it('does not accept a code minted for another endpoint', async () => {
    const pairingCode = server.pair();
    await server.stop();
    await server.start('https://other.example/notes/mcp');
    const response = await server.submit(pairingCode, {
      resource: 'https://other.example/notes/mcp',
    });
    expect(response.status).toBe(400);
  });

  it('reports what happened and never a code, token, verifier or state', async () => {
    const pairingCode = server.pair();
    await server.fetch(`${ISSUER}/authorize?${signInParams().toString()}`);
    await server.submit('AAAAA-AAAAA');
    const code = await server.approve(pairingCode);
    const first = await tokensOf(await server.exchange(code));
    const second = await tokensOf(await server.renew(first.refresh_token));
    const grantId = server.pairing.authenticate(
      `Bearer ${second.access_token}`,
    )?.grantId;
    await server.renew(first.refresh_token);
    const client = 'chatgpt';
    expect(server.events).toEqual([
      { route: 'authorize', status: 200, outcome: 'ok', client },
      { route: 'authorize', status: 400, outcome: 'pairing_refused', client },
      { route: 'authorize', status: 303, outcome: 'ok', client, grantId },
      { route: 'token', status: 200, outcome: 'ok', client, grantId },
      { route: 'token', status: 200, outcome: 'ok', client, grantId },
      {
        route: 'token',
        status: 400,
        outcome: 'refresh_reused',
        client,
        grantId,
      },
    ]);
    const text = JSON.stringify(server.events);
    for (const secret of [
      pairingCode,
      'AAAAA',
      code,
      first.access_token,
      first.refresh_token,
      second.access_token,
      second.refresh_token,
      VERIFIER,
      CHALLENGE,
      'state-1',
    ]) {
      expect(text).not.toContain(secret);
    }
  });

  it('asks ChatGPT to try again, without ending anything, while the database is locked', async () => {
    const tokens = await server.connect();
    const other = new DatabaseSync(server.database);
    other.exec('BEGIN EXCLUSIVE');
    try {
      expect((await server.renew(tokens.refresh_token)).status).toBe(503);
      expect(await server.call(tokens.access_token)).toBe(401);
      expect(server.events.at(-1)).toMatchObject({
        route: 'mcp',
        outcome: 'internal_error',
      });
    } finally {
      other.exec('ROLLBACK');
      other.close();
    }
    expect(await server.call(tokens.access_token)).toBe(200);
    await tokensOf(await server.renew(tokens.refresh_token));
  });

  it('accepts nobody once closed', async () => {
    const { access_token: access } = await server.connect();
    const { pairing } = server;
    const grantId = pairing.authenticate(`Bearer ${access}`)?.grantId ?? '';
    await pairing.stop();
    expect(pairing.isActive(grantId)).toBe(true);
    pairing.close();
    expect(pairing.authenticate(`Bearer ${access}`)).toBeNull();
    expect(pairing.isActive(grantId)).toBe(false);
  });

  it('refuses a random bearer token without disturbing the connection', async () => {
    const { access_token: access } = await server.connect();
    const unknown = randomBytes(32).toString('base64url');
    expect(await server.call(unknown)).toBe(401);
    expect(await refusal(await server.renew(unknown))).toBe('invalid_grant');
    expect(await refusal(await server.exchange(unknown))).toBe('invalid_grant');
    expect(await server.call(access)).toBe(200);
  });

  it('takes only form posts', async () => {
    const response = await server.fetch(`${ISSUER}/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}',
    });
    expect(response.status).toBe(415);
    const get = await server.fetch(`${ISSUER}/token`);
    expect(get.status).toBe(405);
    expect(get.headers.get('allow')).toBe('POST');
  });

  /** Open a token post and send its head only. */
  function holdOpen(length: number) {
    const { hostname, port } = new URL(server.url);
    const socket = connect(Number(port), hostname);
    sockets.push(socket);
    socket.on('error', () => undefined);
    let received = '';
    const waiting = new Promise<void>((resolve) => {
      socket.on('data', (data) => {
        received += data.toString('latin1');
        if (received.startsWith('HTTP/1.1 100')) {
          resolve();
        }
      });
    });
    const text = new Promise<string>((resolve) => {
      socket.on('close', () => resolve(received));
    });
    socket.write(
      [
        'POST /oauth/token HTTP/1.1',
        `Host: ${hostname}`,
        'Content-Type: application/x-www-form-urlencoded',
        `Content-Length: ${String(length)}`,
        'Expect: 100-continue',
        '\r\n',
      ].join('\r\n'),
    );
    return { socket, waiting, text };
  }

  it('bounds the size, number and time of anonymous bodies', async () => {
    const tooLarge = await server.post(
      '/token',
      new URLSearchParams({ x: 'x'.repeat(16 * 1024) }),
    );
    expect(tooLarge.status).toBe(413);
    const { access_token: access } = await server.connect();
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const held = Array.from({ length: 16 }, () => holdOpen(100));
    await Promise.all(held.map(({ waiting }) => waiting));
    expect((await server.renew('anything')).status).toBe(503);
    expect(await server.call(access)).toBe(200);
    // Ten seconds without the body: each is refused and frees its place.
    vi.advanceTimersByTime(10_000);
    for (const { text } of held) {
      expect(await text).toContain('HTTP/1.1 408 ');
    }
    expect((await server.renew('anything')).status).toBe(400);
  });

  it('frees the place of a caller that goes away mid-body', async () => {
    const held = Array.from({ length: 16 }, () => holdOpen(100));
    await Promise.all(held.map(({ waiting }) => waiting));
    for (const { socket } of held) {
      socket.destroy();
    }
    await vi.waitFor(async () => {
      expect((await server.renew('anything')).status).toBe(400);
    });
  });

  it('changes nothing for a request that a stop has overtaken, and does not wait for its body', async () => {
    const { refresh_token: refresh } = await server.connect();
    const body = new URLSearchParams({
      client_id: CLIENT_ID,
      grant_type: 'refresh_token',
      refresh_token: refresh,
    }).toString();
    const held = holdOpen(body.length);
    await held.waiting;
    await server.pairing.stop();
    held.socket.write(body);
    expect(await held.text).toContain('HTTP/1.1 503 ');
    // The token was not spent: it still renews after the restart.
    await server.stop();
    await server.start();
    await tokensOf(await server.renew(refresh));
  });
});

it.each([
  [
    'throws',
    () => {
      throw new Error('log failed');
    },
  ],
  ['rejects', () => Promise.reject(new Error('log failed'))],
])('keeps working when onEvent %s', async (_how, onEvent) => {
  const server = new Harness(undefined, onEvent);
  await server.start();
  try {
    const { access_token: access } = await server.connect();
    expect(await server.call(access)).toBe(200);
    // A request that is reported outside `handle`.
    server.pairing.close();
    expect(server.pairing.authenticate(`Bearer ${access}`)).toBeNull();
  } finally {
    await server.dispose();
  }
});

describe('options', () => {
  it('refuses an endpoint that is not a plain https URL ending in /mcp', () => {
    for (const endpoint of [
      'http://mcp.example/mcp',
      'https://mcp.example/',
      'https://mcp.example/mcp/',
      'https://mcp.example/mcp?key=1',
      'https://mcp.example/mcp?',
      'https://mcp.example/mcp#',
      'https://user:pass@mcp.example/mcp',
      'https://MCP.example/mcp',
      'mcp.example/mcp',
    ]) {
      expect(() =>
        openPairing({
          endpoint,
          name: 'Notes',
          pairCommand: 'notes oauth pair',
          database: '/nonexistent/pairing.sqlite',
          clients: [chatgpt],
        }),
      ).toThrowError(expect.objectContaining({ code: 'invalid_option' }));
    }
  });

  it('refuses a client list that is empty, ambiguous or sends people to an unsafe address', () => {
    for (const clients of [
      [],
      [chatgpt, chatgpt],
      [chatgpt, { ...chatgpt, id: 'other' }],
      [{ ...chatgpt, id: 'Chat GPT' }],
      // As a configuration file might leave it.
      [{ ...chatgpt, id: undefined as unknown as string }],
      [{ ...chatgpt, name: undefined as unknown as string }],
      [{ ...chatgpt, redirectUri: undefined as unknown as string }],
      [{ ...chatgpt, redirectUri: 'http://chatgpt.com/callback' }],
      [{ ...chatgpt, redirectUri: 'app://callback' }],
    ]) {
      expect(() =>
        openPairing({
          endpoint: ENDPOINT,
          name: 'Notes',
          pairCommand: 'notes oauth pair',
          database: '/nonexistent/pairing.sqlite',
          clients,
        }),
      ).toThrowError(expect.objectContaining({ code: 'invalid_option' }));
    }
  });
});
