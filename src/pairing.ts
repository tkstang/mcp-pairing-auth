import { createHash } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';

import { checkClients, isText, type PairingClient } from './clients.js';
import { addressesOf, type Addresses } from './endpoint.js';
import { PairingError } from './errors.js';
import { NO_STORE, readBody, sendJson } from './http.js';
import { sendForm, sendPage, type PageOptions } from './page.js';
import { hashPairingCode, hashSecret, newToken } from './secrets.js';
import { PairingStore, type Exchange, type TokenPair } from './store.js';

const CODE_TTL_MS = 60 * 1000;
const ACCESS_TTL_MS = 60 * 60 * 1000;
const REFRESH_TTL_MS = 30 * 24 * 60 * 60 * 1000;

const MAX_BODY_BYTES = 16 * 1024;
const BODY_TIMEOUT_MS = 10_000;
/** Posts being read at once. They carry no credential, so they are capped. */
const MAX_IN_FLIGHT = 16;

/** Waiting for the database stops the whole server, so not for long. */
const BUSY_TIMEOUT_MS = 250;

/** RFC 7636: a 43 to 128 character verifier, and its SHA-256 in base64url. */
const PKCE_VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/;
const PKCE_CHALLENGE = /^[A-Za-z0-9_-]{43}$/;

const BEARER = /^Bearer +([A-Za-z0-9_-]{43})$/i;

type Route = 'resource_metadata' | 'server_metadata' | 'authorize' | 'token';

/** Paths on the server's own listener. */
const ROUTES: ReadonlyMap<string, Route> = new Map([
  ['/.well-known/oauth-protected-resource/mcp', 'resource_metadata'],
  ['/.well-known/oauth-authorization-server/oauth', 'server_metadata'],
  // Where a client that appends the well-known path to the issuer looks.
  ['/oauth/.well-known/oauth-authorization-server', 'server_metadata'],
  ['/oauth/authorize', 'authorize'],
  ['/oauth/token', 'token'],
]);

const METHODS: Readonly<Record<Route, readonly string[]>> = {
  resource_metadata: ['GET'],
  server_metadata: ['GET'],
  authorize: ['GET', 'POST'],
  token: ['POST'],
};

export interface PairingOptions extends PageOptions {
  /** The public URL of the MCP endpoint, exactly as clients are given it. */
  readonly endpoint: string;
  /** The apps that may ask to sign in, such as `chatgpt`. Each is paired alone. */
  readonly clients: readonly PairingClient[];
  /**
   * The absolute path of this package's own SQLite file. Created if missing, in
   * an existing directory.
   */
  readonly database: string;
  /** Called once per sign-in request, for a log. What it throws is ignored. */
  readonly onEvent?: (event: PairingEvent) => void;
}

/** What happened, with no code, token or other secret in it. */
export interface PairingEvent {
  readonly route: Route | 'mcp';
  /** `ok`, an OAuth error, or this package's own word for a refusal. */
  readonly outcome: string;
  /** The HTTP status answered; absent for `mcp`, which the server answers. */
  readonly status?: number;
  /** The `id` of the client that asked, when it is one of yours. */
  readonly client?: string;
  /** The connection concerned, once it is known. */
  readonly grantId?: string;
  /** With the outcome `internal_error`: what failed, such as the database. */
  readonly error?: unknown;
}

/** Who a valid access token belongs to. */
export interface PairedCaller {
  /** The client's `id`. */
  readonly client: string;
  /** The connection: new for each pairing, the same through every renewal. */
  readonly grantId: string;
}

/** The parts of an event that a handler fills in. */
interface Outcome {
  outcome: string;
  client?: string;
  grantId?: string;
  error?: unknown;
}

interface Exchanged {
  readonly req: IncomingMessage;
  readonly res: ServerResponse;
  readonly record: Outcome;
}

/** A sign-in request from an allowed client, to one of its own addresses. */
interface SignIn {
  readonly client: PairingClient;
  readonly state: string | undefined;
  readonly challenge: string;
}

type ParsedSignIn =
  | { readonly ok: true; readonly signIn: SignIn }
  | {
      readonly ok: false;
      readonly error: string;
      /** Undefined when the client or redirect is not an allowed one. */
      readonly redirectUri: string | undefined;
      readonly state: string | undefined;
    };

/**
 * An OAuth 2.1 authorization server for the public clients its owner names,
 * with S256 PKCE, where the owner approves each by typing a pairing code minted
 * on the server's machine. It answers its own routes and checks access tokens; the
 * server it is part of keeps everything else.
 */
export class Pairing {
  /** The `WWW-Authenticate` value for a 401 from the MCP endpoint. */
  readonly challenge: string;

  readonly #options: PairingOptions;
  readonly #addresses: Addresses;
  readonly #store: PairingStore;
  readonly #stopping = new AbortController();
  readonly #posts = new Set<Promise<void>>();

  /** @internal Use `openPairing`. */
  constructor(options: PairingOptions) {
    if (!isText(options.name) || !isText(options.pairCommand)) {
      throw new PairingError(
        'invalid_option',
        'name and pairCommand must not be empty',
      );
    }
    checkClients(options.clients);
    // A copy, so that nothing the caller changes later can make the request
    // checks and the store disagree about who is allowed.
    const clients = options.clients.map((client) => ({ ...client }));
    this.#options = { ...options, clients };
    this.#addresses = addressesOf(options.endpoint);
    this.challenge = `Bearer resource_metadata="${this.#addresses.resourceMetadata}"`;
    this.#store = new PairingStore(
      options.database,
      options.endpoint,
      clients,
      BUSY_TIMEOUT_MS,
    );
    try {
      this.#store.dropStale();
    } catch (cause) {
      this.#store.close();
      throw new PairingError(
        'store_unreadable',
        `cannot write ${options.database}`,
        cause,
      );
    }
  }

  /** Whether `url`, a request's path with or without a query, is a sign-in route. */
  serves(url: string | undefined): boolean {
    return ROUTES.has(pathOf(url));
  }

  /**
   * Answer a request that `serves` accepts. It reads the body itself, so call
   * it before any body parser. It always answers and never rejects.
   */
  async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const route = ROUTES.get(pathOf(req.url));
    if (route === undefined) {
      sendJson(res, 404, { error: 'not_found' });
      return;
    }
    const record: Outcome = { outcome: 'ok' };
    const exchange = { req, res, record };
    try {
      await this.#route(exchange, route);
    } catch (error) {
      // Most likely the database. Nothing was granted: its change rolled back.
      record.outcome = 'internal_error';
      record.error = error;
      this.#unavailable(exchange);
    }
    this.#report({ route, status: res.statusCode, ...record });
  }

  /**
   * The caller of an MCP request's `Authorization` header, or null when it
   * holds no valid access token. A database that cannot be read is null too.
   */
  authenticate(authorization: string | undefined): PairedCaller | null {
    const token = BEARER.exec(authorization ?? '')?.[1];
    if (token === undefined) {
      return null;
    }
    const found = this.#read(() =>
      this.#store.accepts(hashSecret(token), Date.now()),
    );
    return found == null
      ? null
      : { client: found.client, grantId: found.grant_id };
  }

  /**
   * Whether a connection still stands: not revoked, replaced, ended or
   * expired. For work that outlives the request that started it. False when
   * the database cannot be read.
   */
  isActive(grantId: string): boolean {
    return this.#read(() => this.#store.active(grantId, Date.now())) != null;
  }

  /**
   * Refuse sign-in posts from now on, those still sending their body
   * included. Resolves when none can use the database any more.
   */
  async stop(): Promise<void> {
    this.#stopping.abort();
    await Promise.all(this.#posts);
  }

  /**
   * Close the database. Call it after `stop`, and after the last use of
   * `authenticate` and `isActive`, which answer null and false from then on.
   */
  close(): void {
    this.#store.close();
  }

  async #route(exchange: Exchanged, route: Route): Promise<void> {
    const { req, res, record } = exchange;
    const methods = METHODS[route];
    if (!methods.includes(req.method ?? '')) {
      record.outcome = 'method_not_allowed';
      reject(
        res,
        405,
        { error: 'invalid_request' },
        { allow: methods.join(', ') },
      );
      return;
    }
    if (route === 'resource_metadata') {
      sendJson(res, 200, {
        resource: this.#addresses.resource,
        authorization_servers: [this.#addresses.issuer],
        bearer_methods_supported: ['header'],
      });
    } else if (route === 'server_metadata') {
      const { issuer } = this.#addresses;
      sendJson(res, 200, {
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`,
        response_types_supported: ['code'],
        grant_types_supported: ['authorization_code', 'refresh_token'],
        code_challenge_methods_supported: ['S256'],
        token_endpoint_auth_methods_supported: ['none'],
        client_id_metadata_document_supported: true,
        authorization_response_iss_parameter_supported: true,
      });
    } else if (req.method === 'GET') {
      const parsed = this.#parseSignIn(
        new URLSearchParams((req.url ?? '').split('?').slice(1).join('?')),
        record,
      );
      if (parsed.ok) {
        this.#form(exchange, 200, parsed.signIn);
      } else {
        this.#refuseSignIn(exchange, parsed);
      }
    } else {
      await this.#track(this.#post(exchange, route));
    }
  }

  /** Let `stop` wait for a post. */
  async #track(post: Promise<void>): Promise<void> {
    // `stop` only waits: a failure is for the caller of `handle`.
    const settled = post.catch(() => undefined);
    this.#posts.add(settled);
    try {
      await post;
    } finally {
      this.#posts.delete(settled);
    }
  }

  /**
   * Read a post's form and handle it. After the body there is no pause: the
   * credential is checked and the database changed in one step, which never
   * starts for a caller that has gone or a server that is stopping.
   */
  async #post(
    exchange: Exchanged,
    route: 'authorize' | 'token',
  ): Promise<void> {
    const { req, res, record } = exchange;
    if (this.#stopping.signal.aborted || this.#posts.size >= MAX_IN_FLIGHT) {
      record.outcome = 'busy';
      this.#unavailable(exchange);
      return;
    }
    if (req.readableEnded || req.readableEncoding !== null) {
      // Something else read the body first, or changed how it is read.
      record.outcome = 'body_already_read';
      sendJson(res, 500, { error: 'server_error' });
      return;
    }
    const type = req.headers['content-type']?.split(';')[0]?.trim();
    if (type?.toLowerCase() !== 'application/x-www-form-urlencoded') {
      record.outcome = 'content_type_refused';
      reject(res, 415, { error: 'invalid_request' });
      return;
    }
    const body = await readBody(
      req,
      MAX_BODY_BYTES,
      BODY_TIMEOUT_MS,
      this.#stopping.signal,
    );
    if (body === 503 || this.#stopping.signal.aborted || res.destroyed) {
      record.outcome = 'not_admitted';
      this.#unavailable(exchange);
      return;
    }
    if (typeof body === 'number') {
      record.outcome = body === 413 ? 'body_too_large' : 'body_timeout';
      reject(res, body, { error: 'invalid_request' });
      return;
    }
    const params = new URLSearchParams(body);
    if (route === 'authorize') {
      this.#approve(exchange, params);
    } else {
      this.#token(exchange, params);
    }
  }

  #parseSignIn(params: URLSearchParams, record: Outcome): ParsedSignIn {
    const state = params.get('state') ?? undefined;
    const client = this.#clientOf(params);
    if (client !== undefined) {
      record.client = client.id;
    }
    if (
      client === undefined ||
      client.redirectUri !== params.get('redirect_uri') ||
      hasRepeats(params)
    ) {
      return {
        ok: false,
        error: client === undefined ? 'invalid_client' : 'invalid_request',
        redirectUri: undefined,
        state,
      };
    }
    const refuse = (error: string): ParsedSignIn => ({
      ok: false,
      error,
      redirectUri: client.redirectUri,
      state,
    });
    if (params.get('response_type') !== 'code') {
      return refuse('unsupported_response_type');
    }
    const challenge = params.get('code_challenge') ?? '';
    if (
      params.get('code_challenge_method') !== 'S256' ||
      !PKCE_CHALLENGE.test(challenge)
    ) {
      return refuse('invalid_request');
    }
    if (params.get('resource') !== this.#addresses.resource) {
      return refuse('invalid_target');
    }
    return { ok: true, signIn: { client, state, challenge } };
  }

  #clientOf(params: URLSearchParams): PairingClient | undefined {
    const clientId = params.get('client_id');
    return this.#options.clients.find((client) => client.clientId === clientId);
  }

  #refuseSignIn(
    exchange: Exchanged,
    refused: Extract<ParsedSignIn, { ok: false }>,
  ): void {
    exchange.record.outcome = refused.error;
    if (refused.redirectUri !== undefined) {
      this.#redirect(exchange, refused.redirectUri, {
        error: refused.error,
        state: refused.state,
      });
    } else {
      sendPage(
        exchange.res,
        400,
        this.#options.name,
        '<p>This sign-in request is not one this server accepts. Start again from the app.</p>',
      );
    }
  }

  /** The submitted page: a right pairing code sends the client its authorization code. */
  #approve(exchange: Exchanged, params: URLSearchParams): void {
    const parsed = this.#parseSignIn(params, exchange.record);
    if (!parsed.ok) {
      this.#refuseSignIn(exchange, parsed);
      return;
    }
    const { signIn } = parsed;
    const now = Date.now();
    const code = newToken();
    const grantId = this.#store.redeem(
      signIn.client,
      hashPairingCode(params.get('pairing_code') ?? ''),
      {
        hash: hashSecret(code),
        challenge: signIn.challenge,
        expiresAt: now + CODE_TTL_MS,
      },
      now,
    );
    if (grantId === null) {
      exchange.record.outcome = 'pairing_refused';
      this.#form(
        exchange,
        400,
        signIn,
        'That code was not accepted. A code works once, for 10 minutes. Get a new one and try again.',
      );
      return;
    }
    exchange.record.grantId = grantId;
    this.#redirect(exchange, signIn.client.redirectUri, {
      code,
      state: signIn.state,
    });
  }

  #token(exchange: Exchanged, params: URLSearchParams): void {
    const { req, res, record } = exchange;
    const refuse = (error: string, outcome = error): void => {
      record.outcome = outcome;
      sendJson(res, 400, { error });
    };
    const absentOr = (name: string, value: string): boolean =>
      !params.has(name) || params.get(name) === value;
    if (hasRepeats(params)) {
      refuse('invalid_request');
      return;
    }
    const client = this.#clientOf(params);
    if (client !== undefined) {
      record.client = client.id;
    }
    // A public client: any client authentication is one not offered.
    if (
      client === undefined ||
      req.headers.authorization !== undefined ||
      params.has('client_secret') ||
      params.has('client_assertion')
    ) {
      refuse('invalid_client');
      return;
    }
    if (!absentOr('resource', this.#addresses.resource)) {
      refuse('invalid_target');
      return;
    }
    const grantType = params.get('grant_type');
    if (grantType !== 'authorization_code' && grantType !== 'refresh_token') {
      refuse('unsupported_grant_type');
      return;
    }
    const verifier = params.get('code_verifier') ?? '';
    if (
      grantType === 'authorization_code' &&
      (!PKCE_VERIFIER.test(verifier) ||
        !absentOr('redirect_uri', client.redirectUri))
    ) {
      refuse('invalid_grant');
      return;
    }
    const now = Date.now();
    const access = newToken();
    const refresh = newToken();
    const pair: TokenPair = {
      accessHash: hashSecret(access),
      accessExpiresAt: now + ACCESS_TTL_MS,
      refreshHash: hashSecret(refresh),
      refreshExpiresAt: now + REFRESH_TTL_MS,
    };
    const exchanged: Exchange =
      grantType === 'authorization_code'
        ? this.#store.exchange(
            client,
            hashSecret(params.get('code') ?? ''),
            createHash('sha256').update(verifier).digest('base64url'),
            pair,
            now,
          )
        : this.#store.renew(
            client,
            hashSecret(params.get('refresh_token') ?? ''),
            pair,
            now,
          );
    if (exchanged.result === 'invalid') {
      refuse('invalid_grant');
      return;
    }
    record.grantId = exchanged.grantId;
    if (exchanged.result === 'replayed') {
      refuse(
        'invalid_grant',
        grantType === 'authorization_code' ? 'code_reused' : 'refresh_reused',
      );
      return;
    }
    sendJson(res, 200, {
      access_token: access,
      token_type: 'Bearer',
      expires_in: ACCESS_TTL_MS / 1000,
      refresh_token: refresh,
    });
  }

  /** Back to the client, with `iss` (RFC 9207) on every answer, errors included. */
  #redirect(
    { res }: Exchanged,
    redirectUri: string,
    fields: Readonly<Record<string, string | undefined>>,
  ): void {
    const url = new URL(redirectUri);
    for (const [name, value] of Object.entries({
      ...fields,
      iss: this.#addresses.issuer,
    })) {
      if (value !== undefined) {
        url.searchParams.set(name, value);
      }
    }
    res.writeHead(303, {
      ...NO_STORE,
      location: url.href,
      'content-length': '0',
    });
    res.end();
  }

  #form(
    { res }: Exchanged,
    status: number,
    signIn: SignIn,
    problem?: string,
  ): void {
    sendForm(
      res,
      status,
      this.#options,
      signIn.client,
      `${this.#addresses.issuer}/authorize`,
      {
        response_type: 'code',
        client_id: signIn.client.clientId,
        redirect_uri: signIn.client.redirectUri,
        code_challenge: signIn.challenge,
        code_challenge_method: 'S256',
        resource: this.#addresses.resource,
        ...(signIn.state === undefined ? {} : { state: signIn.state }),
      },
      problem,
    );
  }

  /** Try again later: never `invalid_grant`, which would end the connection. */
  #unavailable({ res }: Exchanged): void {
    if (res.headersSent) {
      res.destroy();
    } else {
      reject(res, 503, { error: 'temporarily_unavailable' });
    }
  }

  #read<T>(body: () => T): T | null {
    try {
      return body();
    } catch (error) {
      this.#report({ route: 'mcp', outcome: 'internal_error', error });
      return null;
    }
  }

  /** A log that fails must not take the server down with it. */
  #report(event: PairingEvent): void {
    try {
      const logged: unknown = this.#options.onEvent?.(event);
      // An async function is a valid `onEvent` too.
      Promise.resolve(logged).catch(() => undefined);
    } catch {
      // Ignored, as documented.
    }
  }
}

/** Open the sign-in of one MCP server. Throws a `PairingError`. */
export function openPairing(options: PairingOptions): Pairing {
  return new Pairing(options);
}

/**
 * Answer without having read the body, and close the connection afterwards so
 * an unread body is never kept for a next request.
 */
function reject(
  res: ServerResponse,
  status: number,
  body: unknown,
  headers: Readonly<Record<string, string>> = {},
): void {
  sendJson(res, status, body, { connection: 'close', ...headers });
}

function pathOf(url: string | undefined): string {
  return url?.split('?', 1)[0] ?? '';
}

/** RFC 6749 3.1 and 3.2: no parameter may be given more than once. */
function hasRepeats(params: URLSearchParams): boolean {
  return new Set(params.keys()).size !== params.size;
}
