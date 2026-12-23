export { chatgpt, claude, type PairingClient } from './clients.js';
export { PairingError, type PairingErrorCode } from './errors.js';
export {
  pair,
  revoke,
  status,
  type OperatorOptions,
  type PairingStatus,
  type Terminal,
} from './operator.js';
export {
  openPairing,
  type PairedCaller,
  type Pairing,
  type PairingEvent,
  type PairingOptions,
} from './pairing.js';
