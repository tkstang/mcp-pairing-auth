import { createHash } from 'node:crypto';
import { mkdtempSync, realpathSync, rmSync } from 'node:fs';
import { createServer, type RequestListener, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { expect, vi } from 'vitest';

import { chatgpt, claude, type PairingClient } from './clients.js';
import { pair, type OperatorOptions } from './operator.js';
import { openPairing, type Pairing, type PairingEvent } from './pairing.js';

/** What an owner would configure, and what each public path is mounted on. */
export const ENDPOINT = 'https://mcp.example/notes/mcp';
export const ISSUER = 'https://mcp.example/notes/oauth';
export const RESOURCE_METADATA =
  'https://mcp.example/.well-known/oauth-protected-resource/notes/mcp';
export const SERVER_METADATA =
  'https://mcp.example/.well-known/oauth-authorization-server/notes/oauth';
const MOUNTS = [
  [ENDPOINT, '/mcp'],
  [ISSUER, '/oauth'],
  [RESOURCE_METADATA, '/.well-known/oauth-protected-resource/mcp'],
  [SERVER_METADATA, '/.well-known/oauth-authorization-server/oauth'],
] as const;

/** ChatGPT's identity, from https://chatgpt.com/oauth/client.json (2026-12-21). */
export const CLIENT_ID = 'https://chatgpt.com/oauth/client.json';
export const REDIRECT_URI =
  'https://chatgpt.com/connector_platform_oauth_redirect';

export const VERIFIER = 'v'.repeat(43);
export const CHALLENGE = createHash('sha256')
  .update(VERIFIER)
  .digest('base64url');

export const MINUTE = 60_000;
export const HOUR = 60 * MINUTE;
export const DAY = 24 * HOUR;

export interface Tokens {
  readonly access_token: string;
  readonly refresh_token: string;
}

type Changes = Readonly<Record<string, string | null>>;

/** Move the clock the package reads. Timers keep running. */
export function at(from: number, later: number): void {
  vi.useFakeTimers({ toFake: ['Date'], now: from + later });
}

export function signInParams(changes: Changes = {}): URLSearchParams {
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    code_challenge: CHALLENGE,
    code_challenge_method: 'S256',
    resource: ENDPOINT,
    state: 'state-1',
  });
  for (const [name, value] of Object.entries(changes)) {
    if (value === null) {
      params.delete(name);
    } else {
      params.set(name, value);
    }
  }
  return params;
}

export async function tokensOf(response: Response): Promise<Tokens> {
  expect(response.status).toBe(200);
  return (await response.json()) as Tokens;
}

export async function refusal(response: Response): Promise<unknown> {
  expect(response.status).toBe(400);
  return ((await response.json()) as { error: unknown }).error;
}

/** Build a listener around a `Pairing`, as a server would. */
export type Mount = (pairing: Pairing) => RequestListener;

/** The smallest server: sign-in, then a 401 or the caller. */
export const plainServer: Mount = (pairing) => (req, res) => {
  if (pairing.serves(req.url)) {
    void pairing.handle(req, res);
    return;
  }
  const caller = pairing.authenticate(req.headers.authorization);
  if (caller === null) {
    res.writeHead(401, { 'www-authenticate': pairing.challenge }).end();
    return;
  }
  res.writeHead(200).end(JSON.stringify(caller));
};

/** A server with sign-in, reached as ChatGPT and its owner reach it. */
export class Harness {
  readonly directory = realpathSync(
    mkdtempSync(join(tmpdir(), 'mcp-pairing-auth-')),
  );
  readonly database = join(this.directory, 'pairing.sqlite');
  readonly events: PairingEvent[] = [];
  readonly #mount: Mount;
  readonly #onEvent: (event: PairingEvent) => void;
  #pairing: Pairing | undefined;
  #server: Server | undefined;

  constructor(
    mount: Mount = plainServer,
    onEvent?: (event: PairingEvent) => void,
  ) {
    this.#mount = mount;
    this.#onEvent = onEvent ?? ((event) => this.events.push(event));
  }

  get operator(): OperatorOptions {
    return {
      endpoint: ENDPOINT,
      database: this.database,
      clients: [chatgpt, claude],
    };
  }

  get pairing(): Pairing {
    if (this.#pairing === undefined) {
      throw new Error('not started');
    }
    return this.#pairing;
  }

  get url(): string {
    if (this.#server === undefined) {
      throw new Error('not started');
    }
    const { port } = this.#server.address() as AddressInfo;
    return `http://127.0.0.1:${String(port)}`;
  }

  async start(
    endpoint = ENDPOINT,
    clients: readonly PairingClient[] = [chatgpt, claude],
  ): Promise<void> {
    this.#pairing = openPairing({
      endpoint,
      clients,
      name: 'Notes',
      pairCommand: 'notes oauth pair',
      database: this.database,
      onEvent: this.#onEvent,
    });
    const server = createServer(this.#mount(this.#pairing));
    this.#server = server;
    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', resolve);
    });
  }

  async stop(): Promise<void> {
    const server = this.#server;
    this.#server = undefined;
    if (server === undefined) {
      return;
    }
    await this.pairing.stop();
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections();
    });
    this.pairing.close();
  }

  async dispose(): Promise<void> {
    vi.useRealTimers();
    await this.stop();
    rmSync(this.directory, { recursive: true });
  }

  /** `fetch` of a public URL, through the mounts, as a proxy would map it. */
  readonly fetch = (
    input: string | URL,
    init?: RequestInit,
  ): Promise<Response> => {
    const url = new URL(input);
    const target = MOUNTS.find(
      ([from]) =>
        `${url.origin}${url.pathname}` === from ||
        `${url.origin}${url.pathname}`.startsWith(`${from}/`),
    );
    if (target === undefined) {
      return Promise.resolve(new Response(null, { status: 404 }));
    }
    const rest = `${url.origin}${url.pathname}`.slice(target[0].length);
    return fetch(`${this.url}${target[1]}${rest}${url.search}`, {
      ...init,
      redirect: 'manual',
    });
  };

  /** Mint a pairing code as the owner does, and read it off the terminal. */
  pair(client = 'chatgpt'): string {
    let printed = '';
    pair(this.operator, client, {
      isTTY: true,
      write: (text) => {
        printed += text;
      },
    });
    return printed.trim();
  }

  readonly post = (path: string, params: URLSearchParams): Promise<Response> =>
    this.fetch(`${ISSUER}${path}`, { method: 'POST', body: params });

  readonly submit = (
    pairingCode: string,
    changes: Changes = {},
  ): Promise<Response> =>
    this.post(
      '/authorize',
      signInParams({ ...changes, pairing_code: pairingCode }),
    );

  /** Submit a good pairing code and return the authorization code. */
  async approve(pairingCode: string, changes: Changes = {}): Promise<string> {
    const response = await this.submit(pairingCode, changes);
    expect(response.status).toBe(303);
    const back = new URL(response.headers.get('location') ?? '');
    return back.searchParams.get('code') ?? '';
  }

  readonly token = (fields: Record<string, string>): Promise<Response> =>
    this.post(
      '/token',
      new URLSearchParams({ client_id: CLIENT_ID, ...fields }),
    );

  readonly exchange = (
    code: string,
    fields: Record<string, string> = {},
  ): Promise<Response> =>
    this.token({
      grant_type: 'authorization_code',
      code,
      code_verifier: VERIFIER,
      ...fields,
    });

  readonly renew = (
    refreshToken: string,
    fields: Record<string, string> = {},
  ): Promise<Response> =>
    this.token({
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
      ...fields,
    });

  /** Pair and sign in: the tokens the client would hold. */
  async connect(client: PairingClient = chatgpt): Promise<Tokens> {
    const as = { client_id: client.clientId };
    const code = await this.approve(this.pair(client.id), {
      ...as,
      redirect_uri: client.redirectUris[0],
    });
    return tokensOf(await this.exchange(code, as));
  }

  /** The status of an MCP request with `bearer`. */
  async call(bearer: string): Promise<number> {
    const response = await this.fetch(ENDPOINT, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${bearer}`,
        'content-type': 'application/json',
      },
      body: '{}',
    });
    await response.text();
    return response.status;
  }
}
