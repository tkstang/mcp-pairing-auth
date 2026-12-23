import { randomUUID, timingSafeEqual } from 'node:crypto';
import { closeSync, constants, lstatSync, openSync, type Stats } from 'node:fs';
import { dirname, isAbsolute } from 'node:path';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';

import type { PairingClient } from './clients.js';
import { PairingError } from './errors.js';

const SCHEMA_VERSION = 1;
/** Marks the file as this package's: "MPA1" in ASCII. */
const APPLICATION_ID = 0x4d504131;

/**
 * One connection per client: `pairing` has at most one row for each, from the
 * minting of a pairing code to the end of the connection it led to. Deleting
 * the row deletes its tokens, so nothing outlives it. Only hashes are stored.
 * Times are milliseconds since the epoch.
 */
const SCHEMA = `
CREATE TABLE pairing (
  client TEXT PRIMARY KEY,
  -- Who the code was minted for. Another app under the same name is not it.
  oauth_client_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  -- New for each pairing code, and the same through every renewal.
  grant_id TEXT NOT NULL UNIQUE,
  endpoint TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  -- Until the pairing code is used, then null.
  pairing_hash TEXT,
  pairing_expires_at INTEGER NOT NULL,
  -- From then on: the authorization code it produced.
  code_hash TEXT,
  code_challenge TEXT,
  code_expires_at INTEGER,
  exchanged_at INTEGER,
  renewed_at INTEGER
) STRICT;

CREATE TABLE tokens (
  token_hash TEXT PRIMARY KEY,
  grant_id TEXT NOT NULL REFERENCES pairing (grant_id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('access', 'refresh')),
  expires_at INTEGER NOT NULL,
  -- When a refresh token was exchanged for the next pair.
  used_at INTEGER
) STRICT;

PRAGMA user_version = ${String(SCHEMA_VERSION)};
PRAGMA application_id = ${String(APPLICATION_ID)};
`;

/** The hashes and expiry times of a new access and refresh token. */
export interface TokenPair {
  readonly accessHash: string;
  readonly accessExpiresAt: number;
  readonly refreshHash: string;
  readonly refreshExpiresAt: number;
}

/**
 * What presenting an authorization code or refresh token did. `replayed`: it
 * had been used before, so the connection has ended.
 */
export type Exchange =
  | { readonly result: 'ok' | 'replayed'; readonly grantId: string }
  | { readonly result: 'invalid' };

const INVALID: Exchange = { result: 'invalid' };

export interface PairingRow {
  client: string;
  oauth_client_id: string;
  redirect_uri: string;
  endpoint: string;
  grant_id: string;
  created_at: number;
  pairing_hash: string | null;
  pairing_expires_at: number;
  code_hash: string | null;
  code_challenge: string | null;
  code_expires_at: number | null;
  exchanged_at: number | null;
  renewed_at: number | null;
  /** When the refresh token that can still be used expires. */
  refresh_expires_at: number | null;
}

/**
 * The state of one server's sign-in, in a file the server and its operator
 * command both write. Every change reads what it depends on inside the same
 * `BEGIN IMMEDIATE` transaction, so a code the other process has just
 * replaced or revoked is never acted on.
 */
export class PairingStore {
  readonly #database: DatabaseSync;
  readonly #endpoint: string;
  readonly #clients: readonly PairingClient[];

  /**
   * `busyTimeoutMs`: how long a call waits, blocking its process, while the
   * other process holds the file's lock.
   */
  constructor(
    path: string,
    endpoint: string,
    clients: readonly PairingClient[],
    busyTimeoutMs: number,
  ) {
    this.#database = openPrivate(path, busyTimeoutMs);
    this.#endpoint = endpoint;
    this.#clients = clients;
  }

  /**
   * Forget connections made for another endpoint, or for an app that is no
   * longer allowed as it was. The server calls it on start.
   */
  dropStale(): void {
    this.#write(() => {
      const grants = this.#database
        .prepare('SELECT grant_id FROM pairing')
        .all() as unknown as Pick<PairingRow, 'grant_id'>[];
      for (const { grant_id: grantId } of grants) {
        if (this.#rowWhere('grant_id', grantId) === undefined) {
          this.#end(grantId);
        }
      }
    });
  }

  /** Record a new pairing code. The client's current connection ends here. */
  mint(
    client: PairingClient,
    pairingHash: string,
    now: number,
    expiresAt: number,
  ): void {
    this.#write(() => {
      this.#run('DELETE FROM pairing WHERE client = ?', client.id);
      this.#run(
        `INSERT INTO pairing (client, oauth_client_id, redirect_uri, grant_id,
           endpoint, created_at, pairing_hash, pairing_expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        client.id,
        client.clientId,
        client.redirectUri,
        randomUUID(),
        this.#endpoint,
        now,
        pairingHash,
        expiresAt,
      );
    });
  }

  /**
   * Use up a client's pairing code for an authorization code. The grant ID, or
   * null. A code minted for another client is not this one's.
   */
  redeem(
    client: PairingClient,
    pairingHash: string,
    code: {
      readonly hash: string;
      readonly challenge: string;
      readonly expiresAt: number;
    },
    now: number,
  ): string | null {
    return this.#write(() => {
      const row = this.row(client);
      if (
        row === undefined ||
        row.pairing_hash === null ||
        !sameHash(row.pairing_hash, pairingHash) ||
        row.pairing_expires_at <= now
      ) {
        return null;
      }
      this.#run(
        `UPDATE pairing SET pairing_hash = NULL, code_hash = ?,
           code_challenge = ?, code_expires_at = ?
         WHERE client = ?`,
        code.hash,
        code.challenge,
        code.expiresAt,
        client.id,
      );
      return row.grant_id;
    });
  }

  /**
   * Exchange an authorization code for `pair`. The code gets one attempt: a
   * wrong challenge ends the waiting sign-in. Once exchanged, only a second
   * use with the right challenge ends the connection: a code alone does not
   * prove who holds it.
   */
  exchange(
    client: PairingClient,
    codeHash: string,
    challenge: string,
    pair: TokenPair,
    now: number,
  ): Exchange {
    return this.#write(() => {
      const row = this.row(client);
      if (row === undefined || row.code_hash !== codeHash) {
        return INVALID;
      }
      const proven = row.code_challenge === challenge;
      if (row.exchanged_at !== null) {
        if (!proven) {
          return INVALID;
        }
        this.#end(row.grant_id);
        return { result: 'replayed', grantId: row.grant_id };
      }
      if ((row.code_expires_at ?? 0) <= now || !proven) {
        this.#end(row.grant_id);
        return INVALID;
      }
      this.#run(
        'UPDATE pairing SET exchanged_at = ? WHERE client = ?',
        now,
        client.id,
      );
      this.#insert(row.grant_id, pair);
      return { result: 'ok', grantId: row.grant_id };
    });
  }

  /**
   * Exchange a refresh token for `pair`. One that was used before ends the
   * connection it belongs to, until its own expiry; after that it is just
   * expired.
   */
  renew(
    client: PairingClient,
    refreshHash: string,
    pair: TokenPair,
    now: number,
  ): Exchange {
    return this.#write(() => {
      const row = this.row(client);
      const token = this.#get<{ used_at: number | null }>(
        `SELECT used_at FROM tokens
         WHERE token_hash = ? AND grant_id = ? AND kind = 'refresh'
           AND expires_at > ?`,
        refreshHash,
        row?.grant_id ?? '',
        now,
      );
      if (row === undefined || token === undefined) {
        return INVALID;
      }
      if (token.used_at !== null) {
        this.#end(row.grant_id);
        return { result: 'replayed', grantId: row.grant_id };
      }
      this.#run('DELETE FROM tokens WHERE expires_at <= ?', now);
      this.#run(
        'UPDATE tokens SET used_at = ? WHERE token_hash = ?',
        now,
        refreshHash,
      );
      this.#run(
        'UPDATE pairing SET renewed_at = ? WHERE client = ?',
        now,
        client.id,
      );
      this.#insert(row.grant_id, pair);
      return { result: 'ok', grantId: row.grant_id };
    });
  }

  /** The active connection an unexpired access token belongs to. */
  accepts(accessHash: string, now: number): PairingRow | undefined {
    const token = this.#get<{ grant_id: string }>(
      `SELECT grant_id FROM tokens
       WHERE token_hash = ? AND kind = 'access' AND expires_at > ?`,
      accessHash,
      now,
    );
    return token && this.active(token.grant_id, now);
  }

  /** This connection, if it stands and can still be renewed. */
  active(grantId: string, now: number): PairingRow | undefined {
    const row = this.#rowWhere('grant_id', grantId);
    return (row?.refresh_expires_at ?? 0) > now ? row : undefined;
  }

  /** End a client's pairing code, sign-in in progress and connection. */
  revoke(client: string): boolean {
    return this.#write(
      () => this.#run('DELETE FROM pairing WHERE client = ?', client) > 0,
    );
  }

  /** A client's pairing code or connection. */
  row(client: PairingClient): PairingRow | undefined {
    return this.#rowWhere('client', client.id);
  }

  close(): void {
    if (this.#database.isOpen) {
      this.#database.close();
    }
  }

  /**
   * Every read of a connection comes through here, so none is ever seen for
   * another endpoint, or for an app other than the one it was approved for: a
   * second server on the same file may have been given a different list.
   */
  #rowWhere(
    column: 'client' | 'grant_id',
    value: string,
  ): PairingRow | undefined {
    const row = this.#get<PairingRow>(
      `SELECT p.*, (
         SELECT max(expires_at) FROM tokens t
         WHERE t.grant_id = p.grant_id AND t.kind = 'refresh'
           -- A used one can expire later, if the clock was set back since.
           AND t.used_at IS NULL
       ) AS refresh_expires_at
       FROM pairing p WHERE p.${column} = ? AND p.endpoint = ?`,
      value,
      this.#endpoint,
    );
    const app = this.#clients.find(({ id }) => id === row?.client);
    return app !== undefined &&
      app.clientId === row?.oauth_client_id &&
      app.redirectUri === row.redirect_uri
      ? row
      : undefined;
  }

  #end(grantId: string): void {
    this.#run('DELETE FROM pairing WHERE grant_id = ?', grantId);
  }

  #insert(grantId: string, pair: TokenPair): void {
    for (const [hash, kind, expiresAt] of [
      [pair.accessHash, 'access', pair.accessExpiresAt],
      [pair.refreshHash, 'refresh', pair.refreshExpiresAt],
    ] as const) {
      this.#run(
        `INSERT INTO tokens (token_hash, grant_id, kind, expires_at)
         VALUES (?, ?, ?, ?)`,
        hash,
        grantId,
        kind,
        expiresAt,
      );
    }
  }

  #get<Row>(sql: string, ...values: SQLInputValue[]): Row | undefined {
    return this.#database.prepare(sql).get(...values) as Row | undefined;
  }

  #run(sql: string, ...values: SQLInputValue[]): number {
    return Number(this.#database.prepare(sql).run(...values).changes);
  }

  #write<T>(body: () => T): T {
    return immediately(this.#database, body);
  }
}

function sameHash(a: string, b: string): boolean {
  return timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}

function immediately<T>(database: DatabaseSync, body: () => T): T {
  database.exec('BEGIN IMMEDIATE');
  try {
    const result = body();
    database.exec('COMMIT');
    return result;
  } catch (error) {
    if (database.isTransaction) {
      database.exec('ROLLBACK');
    }
    throw error;
  }
}

/**
 * Open the file, creating an empty one if there is none. It must be a regular
 * file of this user's at mode 0600, not a symlink, in a directory of this
 * user's that no one else can write.
 */
function openPrivate(path: string, busyTimeoutMs: number): DatabaseSync {
  // The server and the owner's command seldom start in the same directory.
  if (!isAbsolute(path)) {
    throw new PairingError(
      'invalid_option',
      'database must be an absolute path',
    );
  }
  const directory = statOf(dirname(path));
  if (directory === undefined || !directory.isDirectory()) {
    throw new PairingError(
      'store_unreadable',
      `no directory for the pairing database: ${path}`,
    );
  }
  if (!isOwn(directory) || (directory.mode & 0o022) !== 0) {
    throw new PairingError(
      'store_permissions',
      `the directory of ${path} must belong to this user and be writable by no one else`,
    );
  }
  if (statOf(path) === undefined) {
    createEmpty(path);
  }
  const file = statOf(path);
  if (
    file?.isFile() !== true ||
    !isOwn(file) ||
    (file.mode & 0o777) !== 0o600
  ) {
    throw new PairingError(
      'store_permissions',
      `${path} must be a regular file of this user's with mode 0600`,
    );
  }
  let database: DatabaseSync | undefined;
  try {
    database = new DatabaseSync(path, { timeout: busyTimeoutMs });
    prepare(database);
    return database;
  } catch (cause) {
    database?.close();
    throw new PairingError(
      'store_unreadable',
      `${path} is not a pairing database this version can use`,
      cause,
    );
  }
}

/** Create the tables in an empty file, and refuse any other file. */
function prepare(database: DatabaseSync): void {
  immediately(database, () => {
    const { user_version: version } = database
      .prepare('PRAGMA user_version')
      .get() as { user_version: number };
    const { application_id: application } = database
      .prepare('PRAGMA application_id')
      .get() as { application_id: number };
    const { tables } = database
      .prepare('SELECT count(*) AS tables FROM sqlite_schema')
      .get() as { tables: number };
    if (application === 0 && version === 0 && tables === 0) {
      database.exec(SCHEMA);
    } else if (application !== APPLICATION_ID || version !== SCHEMA_VERSION) {
      throw new Error(
        `application ${String(application)}, schema version ${String(version)}`,
      );
    }
  });
}

function createEmpty(path: string): void {
  try {
    closeSync(
      openSync(
        path,
        constants.O_WRONLY |
          constants.O_CREAT |
          constants.O_EXCL |
          constants.O_NOFOLLOW,
        0o600,
      ),
    );
  } catch (cause) {
    // The other process may have created it first; the checks that follow decide.
    if ((cause as NodeJS.ErrnoException).code !== 'EEXIST') {
      throw new PairingError(
        'store_unreadable',
        `cannot create ${path}`,
        cause,
      );
    }
  }
}

function statOf(path: string): Stats | undefined {
  try {
    return lstatSync(path, { throwIfNoEntry: false });
  } catch (cause) {
    throw new PairingError('store_unreadable', `cannot read ${path}`, cause);
  }
}

function isOwn(stats: Stats): boolean {
  return stats.uid === process.getuid?.();
}
