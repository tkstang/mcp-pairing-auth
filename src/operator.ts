import { addressesOf } from './endpoint.js';
import { PairingError } from './errors.js';
import { hashPairingCode, newPairingCode } from './secrets.js';
import { PairingStore } from './store.js';

/** How long a pairing code can be used. */
const PAIRING_TTL_MS = 10 * 60 * 1000;

/** A command can wait for the server; nothing else is waiting on it. */
const BUSY_TIMEOUT_MS = 2000;

/** The same `endpoint` and `database` the server is opened with. */
export interface OperatorOptions {
  readonly endpoint: string;
  readonly database: string;
}

/** Where `pair` prints: `process.stdout`, or anything shaped like it. */
export interface Terminal {
  readonly isTTY?: boolean;
  write(text: string): unknown;
}

export interface PairingStatus {
  /**
   * `waiting`: a pairing code or sign-in is open. `connected`: ChatGPT can
   * still renew its access.
   */
  readonly state: 'none' | 'waiting' | 'connected';
  /** When the pairing code was minted. */
  readonly pairedAt?: Date;
  /** When ChatGPT last renewed, once it has. */
  readonly renewedAt?: Date;
  /** When the code, or a connection that is not renewed, runs out. */
  readonly expiresAt?: Date;
}

/**
 * Print a new pairing code, and end the current connection. The code goes to
 * a terminal or nowhere: it is not returned, and `not_a_terminal` is thrown
 * before anything changes when the output is a pipe or a file, as it is for
 * most agents. That guards against a careless program, not a hostile one: any
 * process running as this user can fake a terminal or write the database.
 */
export function pair(
  options: OperatorOptions,
  terminal: Terminal = process.stdout,
): void {
  if (terminal.isTTY !== true) {
    throw new PairingError(
      'not_a_terminal',
      'a pairing code is printed only to a terminal',
    );
  }
  withStore(options, (store) => {
    const code = newPairingCode();
    const now = Date.now();
    store.mint(hashPairingCode(code), now, now + PAIRING_TTL_MS);
    terminal.write(`${code.slice(0, 5)}-${code.slice(5)}\n`);
  });
}

/**
 * End the connection, a sign-in in progress and an unused pairing code, from
 * the next request on. Returns whether there was anything to end.
 */
export function revoke(options: OperatorOptions): boolean {
  return withStore(options, (store) => store.revoke());
}

export function status(options: OperatorOptions): PairingStatus {
  return withStore(options, (store) => {
    const row = store.read();
    if (row === undefined) {
      return { state: 'none' };
    }
    const connected = row.exchanged_at !== null;
    const expiresAt = connected
      ? (row.refresh_expires_at ?? 0)
      : (row.code_expires_at ?? row.pairing_expires_at);
    if (expiresAt <= Date.now()) {
      return { state: 'none' };
    }
    return {
      state: connected ? 'connected' : 'waiting',
      pairedAt: new Date(row.created_at),
      expiresAt: new Date(expiresAt),
      ...(row.renewed_at === null
        ? {}
        : { renewedAt: new Date(row.renewed_at) }),
    };
  });
}

function withStore<T>(
  options: OperatorOptions,
  body: (store: PairingStore) => T,
): T {
  addressesOf(options.endpoint);
  const store = new PairingStore(
    options.database,
    options.endpoint,
    BUSY_TIMEOUT_MS,
  );
  try {
    return body(store);
  } finally {
    store.close();
  }
}
