/** Every reason this package throws. Switch on the code, never the message. */
export type PairingErrorCode =
  /** An option is missing or malformed. */
  | 'invalid_option'
  /** `pair` was asked to print a code somewhere other than a terminal. */
  | 'not_a_terminal'
  /** The database file or its directory is not private to this user. */
  | 'store_permissions'
  /** The database file cannot be opened, or is not one of this package's. */
  | 'store_unreadable';

export class PairingError extends Error {
  readonly code: PairingErrorCode;

  constructor(code: PairingErrorCode, message: string, cause?: unknown) {
    super(message, cause === undefined ? undefined : { cause });
    this.name = 'PairingError';
    this.code = code;
  }
}
