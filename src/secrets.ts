import { createHash, randomBytes, randomInt } from 'node:crypto';

/** Crockford base32: no I, L, O or U. Ten characters are 50 bits. */
const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const LENGTH = 10;

export function hashSecret(secret: string): string {
  return createHash('sha256').update(secret).digest('hex');
}

/** A new authorization code, access token or refresh token: 256 bits. */
export function newToken(): string {
  return randomBytes(32).toString('base64url');
}

/** A new pairing code, as `hashPairingCode` normalizes it. */
export function newPairingCode(): string {
  return Array.from(
    { length: LENGTH },
    () => ALPHABET[randomInt(ALPHABET.length)],
  ).join('');
}

/**
 * The hash of a pairing code as typed: letter case, spaces and hyphens do not
 * matter, and O reads as 0, I and L as 1.
 */
export function hashPairingCode(typed: string): string {
  return hashSecret(
    typed
      .toUpperCase()
      .replaceAll(/[\s-]/g, '')
      .replaceAll('O', '0')
      .replaceAll(/[IL]/g, '1'),
  );
}
