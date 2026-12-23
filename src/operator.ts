import { checkClients, type PairingClient } from './clients.js';
import { addressesOf } from './endpoint.js';
import { PairingError } from './errors.js';
import { hashPairingCode, newPairingCode } from './secrets.js';
import { PairingStore, type PairingRow } from './store.js';

/** How long a pairing code can be used. */
const PAIRING_TTL_MS = 10 * 60 * 1000;

/** A command can wait for the server; nothing else is waiting on it. */
const BUSY_TIMEOUT_MS = 2000;

/** The same values the server is opened with. */
export interface OperatorOptions {
  readonly endpoint: string;
  readonly database: string;
  readonly clients: readonly PairingClient[];
}

/** Where `pair` prints: `process.stdout`, or anything shaped like it. */
export interface Terminal {
  readonly isTTY?: boolean;
  write(text: string): unknown;
}

export interface PairingStatus {
  /** The client's `id`. */
  readonly client: string;
  /**
   * `waiting`: a pairing code or sign-in is open. `connected`: the client
   * can still renew its access.
   */
  readonly state: 'none' | 'waiting' | 'connected';
  /** When the pairing code was minted. */
  readonly pairedAt?: Date;
  /** When the client last renewed, once it has. */
  readonly renewedAt?: Date;
  /** When the code, or a connection that is not renewed, runs out. */
  readonly expiresAt?: Date;
}

/**
 * Print a new pairing code for the client with this `id`, and end its current
 * connection. Other clients are not affected. The code goes to
 * a terminal or nowhere: it is not returned, and `not_a_terminal` is thrown
 * before anything changes when the output is a pipe or a file, as it is for
 * most agents. That guards against a careless program, not a hostile one: any
 * process running as this user can fake a terminal or write the database.
 */
export function pair(
  options: OperatorOptions,
  client: string,
  terminal: Terminal = process.stdout,
): void {
  if (terminal.isTTY !== true) {
    throw new PairingError(
      'not_a_terminal',
      'a pairing code is printed only to a terminal',
    );
  }
  withStore(options, client, (store, app) => {
    const code = newPairingCode();
    const now = Date.now();
    store.mint(app, hashPairingCode(code), now, now + PAIRING_TTL_MS);
    terminal.write(`${code.slice(0, 5)}-${code.slice(5)}\n`);
  });
}

/**
 * End a client's connection, sign-in in progress and unused pairing code, from
 * the next request on. Returns whether there was anything to end.
 */
export function revoke(options: OperatorOptions, client: string): boolean {
  return withStore(options, client, (store) => store.revoke(client));
}

/** Where each allowed client stands, in the order they are configured. */
export function status(options: OperatorOptions): PairingStatus[] {
  const store = openStore(options);
  try {
    return options.clients.map((app) => describe(app.id, store.row(app)));
  } finally {
    store.close();
  }
}

function describe(client: string, row: PairingRow | undefined): PairingStatus {
  if (row === undefined) {
    return { client, state: 'none' };
  }
  const connected = row.exchanged_at !== null;
  const expiresAt = connected
    ? (row.refresh_expires_at ?? 0)
    : (row.code_expires_at ?? row.pairing_expires_at);
  if (expiresAt <= Date.now()) {
    return { client, state: 'none' };
  }
  return {
    client,
    state: connected ? 'connected' : 'waiting',
    pairedAt: new Date(row.created_at),
    expiresAt: new Date(expiresAt),
    ...(row.renewed_at === null ? {} : { renewedAt: new Date(row.renewed_at) }),
  };
}

function withStore<T>(
  options: OperatorOptions,
  client: string,
  body: (store: PairingStore, app: PairingClient) => T,
): T {
  checkClients(options.clients);
  const app = options.clients.find(({ id }) => id === client);
  if (app === undefined) {
    throw new PairingError(
      'invalid_option',
      `no client ${client}: use one of ${options.clients.map(({ id }) => id).join(', ')}`,
    );
  }
  const store = openStore(options);
  try {
    return body(store, app);
  } finally {
    store.close();
  }
}

function openStore(options: OperatorOptions): PairingStore {
  checkClients(options.clients);
  addressesOf(options.endpoint);
  return new PairingStore(
    options.database,
    options.endpoint,
    options.clients,
    BUSY_TIMEOUT_MS,
  );
}
