import { PairingError } from './errors.js';

/**
 * An app that may ask to sign in. Its OAuth client ID and redirect address are
 * fixed by the server's owner: nothing is registered or fetched, so no
 * request to this package causes an outbound one.
 */
export interface PairingClient {
  /** Your own short name for it: letters, digits and hyphens. */
  readonly id: string;
  /** What the sign-in page calls it. */
  readonly name: string;
  /** The OAuth client ID it presents. For many apps this is a URL. */
  readonly clientId: string;
  /** The address it is sent back to, matched exactly. */
  readonly redirectUri: string;
}

/** From https://chatgpt.com/oauth/client.json, read on 2026-12-22. */
export const chatgpt: PairingClient = {
  id: 'chatgpt',
  name: 'ChatGPT',
  clientId: 'https://chatgpt.com/oauth/client.json',
  redirectUri: 'https://chatgpt.com/connector_platform_oauth_redirect',
};

/**
 * Claude on the web, desktop and mobile, not Claude Code. From
 * https://claude.ai/oauth/mcp-oauth-client-metadata, read on 2026-12-22.
 */
export const claude: PairingClient = {
  id: 'claude',
  name: 'Claude',
  clientId: 'https://claude.ai/oauth/mcp-oauth-client-metadata',
  redirectUri: 'https://claude.ai/api/mcp/auth_callback',
};

const ID = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);

/** Checks values, not only types: a server may read its clients from a file. */
export function checkClients(clients: readonly PairingClient[]): void {
  if (!Array.isArray(clients) || clients.length === 0) {
    refuse('clients must list at least one app');
  }
  const seen = new Set<string>();
  for (const { id, name, clientId, redirectUri } of clients) {
    if (!isText(id) || !ID.test(id)) {
      refuse('a client id must be lowercase letters, digits and hyphens');
    }
    if (!isText(name) || !isText(clientId)) {
      refuse(`client ${id} needs a name and an OAuth client ID`);
    }
    if (!isText(redirectUri) || !isRedirect(redirectUri)) {
      refuse(
        `client ${id} needs a redirect address that is https, or http on this machine`,
      );
    }
    if (seen.has(`id ${id}`) || seen.has(`oauth ${clientId}`)) {
      refuse(`client ${id} is listed twice`);
    }
    seen.add(`id ${id}`).add(`oauth ${clientId}`);
  }
}

export function isText(value: unknown): value is string {
  return typeof value === 'string' && value !== '';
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
