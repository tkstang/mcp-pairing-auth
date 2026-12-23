import { PairingError } from './errors.js';

/**
 * An app that may ask to sign in. Its OAuth client ID and redirect addresses
 * are fixed by the server's owner: nothing is registered or fetched, so no
 * request to this package causes an outbound one.
 */
export interface PairingClient {
  /** Your own short name for it: letters, digits and hyphens. */
  readonly id: string;
  /** What the sign-in page calls it. */
  readonly name: string;
  /** The OAuth client ID it presents. For many apps this is a URL. */
  readonly clientId: string;
  /** Every address it may be sent back to, matched exactly. */
  readonly redirectUris: readonly [string, ...string[]];
}

/** From https://chatgpt.com/oauth/client.json, read on 2026-12-22. */
export const chatgpt: PairingClient = {
  id: 'chatgpt',
  name: 'ChatGPT',
  clientId: 'https://chatgpt.com/oauth/client.json',
  redirectUris: ['https://chatgpt.com/connector_platform_oauth_redirect'],
};

/**
 * Claude on the web, desktop and mobile, not Claude Code. From
 * https://claude.ai/oauth/mcp-oauth-client-metadata, read on 2026-12-22.
 */
export const claude: PairingClient = {
  id: 'claude',
  name: 'Claude',
  clientId: 'https://claude.ai/oauth/mcp-oauth-client-metadata',
  redirectUris: ['https://claude.ai/api/mcp/auth_callback'],
};

const ID = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);

export function checkClients(clients: readonly PairingClient[]): void {
  if (clients.length === 0) {
    refuse('clients must name at least one app');
  }
  for (const [index, client] of clients.entries()) {
    if (!ID.test(client.id)) {
      refuse(
        `client id ${client.id} must be lowercase letters, digits and hyphens`,
      );
    }
    if (client.name === '' || client.clientId === '') {
      refuse(`client ${client.id} needs a name and an OAuth client ID`);
    }
    if (
      clients
        .slice(0, index)
        .some(
          (other) =>
            other.id === client.id || other.clientId === client.clientId,
        )
    ) {
      refuse(`client ${client.id} is listed twice`);
    }
    if (
      client.redirectUris.length === 0 ||
      !client.redirectUris.every(isRedirect)
    ) {
      refuse(
        `client ${client.id} needs redirect addresses that are https, or http on this machine`,
      );
    }
  }
}

function refuse(message: string): never {
  throw new PairingError('invalid_option', message);
}

function isRedirect(value: string): boolean {
  const url = URL.parse(value);
  return (
    url !== null &&
    url.username === '' &&
    url.password === '' &&
    url.hash === '' &&
    (url.protocol === 'https:' ||
      (url.protocol === 'http:' && LOOPBACK.has(url.hostname)))
  );
}
