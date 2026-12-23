// Use the built package through its own exports, as a consumer would.
import assert from 'node:assert/strict';
import { mkdtempSync, realpathSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { chatgpt, openPairing, pair, status } from '@tkstang/mcp-pairing-auth';

const directory = realpathSync(mkdtempSync(join(tmpdir(), 'pairing-smoke-')));
const options = {
  endpoint: 'https://mcp.example/mcp',
  database: join(directory, 'pairing.sqlite'),
  clients: [chatgpt],
};
const pairing = openPairing({
  ...options,
  name: 'Smoke',
  pairCommand: 'smoke pair',
});
const server = createServer((req, res) => {
  void pairing.handle(req, res);
});
try {
  await new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve(undefined));
  });
  const address = server.address();
  assert(typeof address === 'object' && address !== null);
  const response = await fetch(
    `http://127.0.0.1:${address.port}/.well-known/oauth-protected-resource/mcp`,
  );
  assert.equal(response.status, 200);
  let printed = '';
  pair(options, 'chatgpt', {
    isTTY: true,
    write: (text) => {
      printed += text;
    },
  });
  assert.match(printed, /^\w{5}-\w{5}\n$/);
  assert.equal(status(options)[0]?.state, 'waiting');
} finally {
  await pairing.stop();
  server.close();
  pairing.close();
  rmSync(directory, { recursive: true });
}
