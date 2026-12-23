import {
  chmodSync,
  mkdirSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { at, DAY, Harness, MINUTE, tokensOf } from './harness.js';
import { pair, revoke, status } from './operator.js';

describe('operator commands', () => {
  let server: Harness;

  beforeEach(async () => {
    server = new Harness();
    await server.start();
  });

  afterEach(() => server.dispose());

  it('prints a code only to a terminal, and changes nothing otherwise', async () => {
    const { access_token: access } = await server.connect();
    const written: string[] = [];
    const write = (text: string) => written.push(text);
    for (const output of [{ write }, { isTTY: false, write }]) {
      expect(() => pair(server.operator, 'chatgpt', output)).toThrowError(
        expect.objectContaining({ code: 'not_a_terminal' }),
      );
    }
    expect(written).toEqual([]);
    expect(await server.call(access)).toBe(200);
  });

  it('names the clients it knows when asked for another', () => {
    const write = vi.fn();
    for (const command of [
      () => pair(server.operator, 'chatgtp', { isTTY: true, write }),
      () => revoke(server.operator, 'chatgtp'),
    ]) {
      expect(command).toThrowError(
        expect.objectContaining({
          code: 'invalid_option',
          message: expect.stringContaining('chatgpt, claude'),
        }),
      );
    }
    expect(write).not.toHaveBeenCalled();
  });

  it('reports the state from code to connection to expiry', async () => {
    const current = () => status(server.operator)[0];
    expect(current()).toEqual({ client: 'chatgpt', state: 'none' });
    const began = Date.now();
    at(began, 0);
    const code = server.pair();
    expect(current()).toEqual({
      client: 'chatgpt',
      state: 'waiting',
      pairedAt: new Date(began),
      expiresAt: new Date(began + 10 * MINUTE),
    });
    const tokens = await tokensOf(
      await server.exchange(await server.approve(code)),
    );
    expect(current()).toEqual({
      client: 'chatgpt',
      state: 'connected',
      pairedAt: new Date(began),
      expiresAt: new Date(began + 30 * DAY),
    });
    at(began, DAY);
    await tokensOf(await server.renew(tokens.refresh_token));
    expect(current()).toEqual({
      client: 'chatgpt',
      state: 'connected',
      pairedAt: new Date(began),
      renewedAt: new Date(began + DAY),
      expiresAt: new Date(began + 31 * DAY),
    });
    expect(status(server.operator)[1]).toEqual({
      client: 'claude',
      state: 'none',
    });
    at(began, 32 * DAY);
    expect(current()).toEqual({ client: 'chatgpt', state: 'none' });
  });
});

describe('the database file', () => {
  let server: Harness;

  beforeEach(() => {
    server = new Harness();
  });

  afterEach(() => server.dispose());

  const open = () => revoke(server.operator, 'chatgpt');
  const refusedAs = (code: string) => {
    expect(open).toThrowError(expect.objectContaining({ code }));
  };

  it('is created private, and refused once others can read it', () => {
    open();
    expect(statSync(server.database).mode & 0o777).toBe(0o600);
    chmodSync(server.database, 0o640);
    refusedAs('store_permissions');
  });

  it('is refused through a symlink or in a directory others can write', () => {
    const real = join(server.directory, 'real.sqlite');
    writeFileSync(real, '', { mode: 0o600 });
    symlinkSync(real, server.database);
    refusedAs('store_permissions');

    const shared = join(server.directory, 'shared');
    mkdirSync(shared);
    chmodSync(shared, 0o777);
    expect(() =>
      revoke(
        { ...server.operator, database: join(shared, 'pairing.sqlite') },
        'chatgpt',
      ),
    ).toThrowError(expect.objectContaining({ code: 'store_permissions' }));
  });

  it("is refused, and left alone, when it is another program's", () => {
    const other = new DatabaseSync(server.database);
    // With a version of its own, which may well be the same number as ours.
    other.exec('CREATE TABLE notes (text TEXT); PRAGMA user_version = 1');
    chmodSync(server.database, 0o600);
    refusedAs('store_unreadable');
    expect(other.prepare('SELECT name FROM sqlite_schema').all()).toMatchObject(
      [{ name: 'notes' }],
    );
    other.close();
  });

  it('is refused at a relative path, which each process would resolve its own way', () => {
    for (const database of ['pairing.sqlite', ':memory:']) {
      expect(() =>
        revoke({ ...server.operator, database }, 'chatgpt'),
      ).toThrowError(expect.objectContaining({ code: 'invalid_option' }));
    }
  });

  it('is refused when its directory is missing', () => {
    expect(() =>
      revoke(
        {
          ...server.operator,
          database: join(server.directory, 'missing', 'pairing.sqlite'),
        },
        'chatgpt',
      ),
    ).toThrowError(expect.objectContaining({ code: 'store_unreadable' }));
  });
});
