import { PairingError } from './errors.js';

/** The addresses a sign-in uses, all derived from one configured URL. */
export interface Addresses {
  /** The protected resource: the MCP endpoint, exactly as configured. */
  readonly resource: string;
  readonly issuer: string;
  readonly resourceMetadata: string;
}

/**
 * Addresses come only from configuration, never from a request, so a forged
 * `Host` or forwarding header cannot change where a client is sent.
 */
export function addressesOf(endpoint: string): Addresses {
  const url = URL.parse(endpoint);
  if (
    url === null ||
    url.protocol !== 'https:' ||
    url.username !== '' ||
    url.password !== '' ||
    url.search !== '' ||
    url.hash !== '' ||
    url.href !== endpoint ||
    // The text itself: `/mcp?` and `/mcp#` parse as if nothing followed.
    !endpoint.endsWith('/mcp')
  ) {
    throw new PairingError(
      'invalid_option',
      'endpoint must be a plain https URL ending in /mcp, written as clients use it',
    );
  }
  return {
    resource: endpoint,
    issuer: endpoint.replace(/\/mcp$/, '/oauth'),
    resourceMetadata: `${url.origin}/.well-known/oauth-protected-resource${url.pathname}`,
  };
}
