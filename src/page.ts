import type { ServerResponse } from 'node:http';

import type { PairingClient } from './clients.js';
import { NO_STORE } from './http.js';

const PAGE_HEADERS = {
  ...NO_STORE,
  'content-type': 'text/html; charset=utf-8',
  'x-frame-options': 'DENY',
  'x-content-type-options': 'nosniff',
};

export interface PageOptions {
  /** The server's name, as its owner knows it. */
  readonly name: string;
  /**
   * What the owner runs to get a code. The page adds the client's `id` to it:
   * `notes oauth pair` is shown as `notes oauth pair chatgpt`.
   */
  readonly pairCommand: string;
}

/** The page that asks for the pairing code. It carries the request along. */
export function sendForm(
  res: ServerResponse,
  status: number,
  options: PageOptions,
  client: PairingClient,
  redirectUri: string,
  action: string,
  fields: Readonly<Record<string, string>>,
  problem?: string,
): void {
  const { origin, host } = new URL(redirectUri);
  const app = escapeHtml(client.name);
  const hidden = Object.entries(fields)
    .map(
      ([name, value]) =>
        `<input type="hidden" name="${name}" value="${escapeHtml(value)}">`,
    )
    .join('\n');
  const alert =
    problem === undefined ? '' : `<p role="alert">${escapeHtml(problem)}</p>\n`;
  sendPage(
    res,
    status,
    options.name,
    `${alert}<p><strong>${app}</strong> (${escapeHtml(host)}) is asking to connect to ${escapeHtml(options.name)}.</p>
<p>Continue only if you started this from your own ${app} just now: whoever started it gets the access.</p>
<p>Run <code>${escapeHtml(`${options.pairCommand} ${client.id}`)}</code> in a terminal on the server's machine, then type the code it prints.</p>
<form method="post" action="${escapeHtml(action)}">
${hidden}
<label for="pairing_code">Pairing code</label>
<input id="pairing_code" name="pairing_code" autocomplete="one-time-code" autocapitalize="characters" spellcheck="false" required maxlength="32">
<button type="submit">Connect</button>
</form>`,
    origin,
  );
}

export function sendPage(
  res: ServerResponse,
  status: number,
  name: string,
  content: string,
  /** Where the page's form may lead, besides this server. */
  formTarget = '',
): void {
  const title = `Connect to ${escapeHtml(name)}`;
  const text = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<style>
:root{color-scheme:light dark}
body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem}
label{display:block}
input,button{font:inherit;padding:.4rem .6rem}
#pairing_code{width:12rem;letter-spacing:.1em}
[role=alert]{border-left:4px solid #c22;padding-left:.75rem}
</style>
</head>
<body>
<main>
<h1>${title}</h1>
${content}
</main>
</body>
</html>
`;
  res.writeHead(status, {
    ...PAGE_HEADERS,
    // Browsers apply form-action to the redirect after the form is sent, too.
    'content-security-policy': `default-src 'none'; style-src 'unsafe-inline'; form-action 'self' ${formTarget}; frame-ancestors 'none'; base-uri 'none'`,
    'content-length': String(Buffer.byteLength(text)),
  });
  res.end(text);
}

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}
