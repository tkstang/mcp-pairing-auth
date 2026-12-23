/**
 * The one OAuth client accepted: the URL of ChatGPT's client metadata
 * document and the one redirect URI in it. The document is never fetched, so
 * no request to this package causes an outbound one.
 */
export const CHATGPT_CLIENT_ID = 'https://chatgpt.com/oauth/client.json';
export const CHATGPT_REDIRECT_URI =
  'https://chatgpt.com/connector_platform_oauth_redirect';
