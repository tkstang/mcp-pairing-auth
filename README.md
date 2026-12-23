# mcp-pairing-auth

Lets ChatGPT sign in to an MCP server that has one owner, approved by a short
code the owner types.

ChatGPT connects to a custom MCP server with OAuth and offers no place for a
fixed token. This package is the OAuth server it needs, small enough to live
inside your MCP server: no accounts, no login page and no identity provider.
Clients that can send a header, such as Claude, keep using the token you give
them.

1. You add your server in ChatGPT. ChatGPT opens a page on your server.
2. You run your server's `pair` command in a terminal, and it prints a code.
3. You type the code into the page. ChatGPT is connected and renews its own
   access from then on.

**Use it when** you are the only owner and want ChatGPT to act as one client.
**Do not use it** for several users, or for OAuth clients other than ChatGPT:
its client ID and redirect address are fixed in the code.

## Install

```sh
npm install @tkstang/mcp-pairing-auth
```

It needs Node.js 24 or newer on macOS or Linux (it relies on Unix file ownership
and modes, so not Windows), and has no dependencies. It uses `node:sqlite`,
which prints an experimental warning on some Node 24 releases.

## Add it to a server

```ts
import { createServer } from 'node:http';
import { openPairing } from '@tkstang/mcp-pairing-auth';

const pairing = openPairing({
  // The public URL of your MCP endpoint, exactly as you give it to ChatGPT.
  endpoint: 'https://mcp.example.com/notes/mcp',
  name: 'Notes',
  pairCommand: 'notes oauth pair',
  // Its own file, by absolute path, in a directory only you can write.
  database: '/Users/me/.notes/pairing.sqlite',
  onEvent: (event) => console.error(JSON.stringify(event)),
});

createServer((req, res) => {
  // Your `Host` check, if you have one, goes first.
  if (pairing.serves(req.url)) {
    void pairing.handle(req, res);
    return;
  }
  if (req.url !== '/mcp') {
    res.writeHead(404).end();
    return;
  }
  // Your own token first, then ChatGPT's.
  const caller =
    ownToken(req.headers.authorization) ??
    pairing.authenticate(req.headers.authorization);
  if (caller === null) {
    res.writeHead(401, { 'www-authenticate': pairing.challenge }).end();
    return;
  }
  handleMcp(req, res, caller);
}).listen(3000, '127.0.0.1');
```

Two rules, whatever the framework:

- **Call `handle` before any body parser.** It reads the request body itself.
- **Keep your `/mcp` checks off the sign-in routes.** In particular, do not
  apply an `Origin` list to them: browsers post the page's form with
  `Origin: null`. The code in the form is what stops a forged post.

### Express

```ts
app.use((req, res, next) => {
  if (pairing.serves(req.url)) {
    void pairing.handle(req, res);
  } else {
    next();
  }
});
// Your credential check for /mcp, and only then:
app.use(express.json());
```

### Fastify

```ts
app.addHook('onRequest', async (request, reply) => {
  if (pairing.serves(request.raw.url)) {
    reply.hijack();
    await pairing.handle(request.raw, reply.raw);
  }
});
```

## Add the commands

Run these on the server's machine, as the user the server runs as, with the
same `endpoint` and `database`. The server can keep running.

```ts
import { pair, revoke, status } from '@tkstang/mcp-pairing-auth';

const options = { endpoint, database };
pair(options); // prints a code, and ends the current connection
revoke(options); // ends the connection from the next request
status(options); // { state: 'none' | 'waiting' | 'connected', ... }
```

`pair` prints to a terminal or fails with `not_a_terminal`, so an agent whose
output is captured gets no code by simply running it. Over SSH, use `ssh -t`.

That stops an accident, not an attack. Anything running as the server's user can
fake a terminal or write the database, so do not run a program you do not trust
as that user.

## Make it reachable

ChatGPT calls from OpenAI's servers, so your endpoint needs a public HTTPS
address. The package answers fixed paths on your listener. For an endpoint of
`https://mcp.example.com/notes/mcp`, your proxy maps:

| Public path                                           | Path on your listener                           |
| ----------------------------------------------------- | ----------------------------------------------- |
| `/notes/mcp`                                          | `/mcp`, which you serve                         |
| `/notes/oauth/` and below                             | `/oauth/`                                       |
| `/.well-known/oauth-protected-resource/notes/mcp`     | `/.well-known/oauth-protected-resource/mcp`     |
| `/.well-known/oauth-authorization-server/notes/oauth` | `/.well-known/oauth-authorization-server/oauth` |

With an endpoint of `https://mcp.example.com/mcp` the two columns are the same
and nothing needs mapping.

Then, in ChatGPT on the web, add a custom MCP server with your endpoint, choose
**OAuth** and leave the client ID and secret empty.

## Reference

### `openPairing(options)`

Opens the database and returns a `Pairing`. It throws a `PairingError` with a
`code`: `invalid_option`, `store_permissions` or `store_unreadable`.

| Member                        | Does                                                                                       |
| ----------------------------- | ------------------------------------------------------------------------------------------ |
| `serves(url)`                 | Whether a request's path is a sign-in route                                                |
| `handle(req, res)`            | Answers it. Always answers, never rejects                                                  |
| `authenticate(authorization)` | `{ client: 'chatgpt', grantId }`, or null                                                  |
| `isActive(grantId)`           | Whether that connection still stands. Check it again before work that outlives the request |
| `challenge`                   | The `WWW-Authenticate` value for your 401. ChatGPT finds the sign-in through it            |
| `stop()`                      | Refuses new sign-ins, and resolves when none can use the database                          |
| `close()`                     | Closes the database. Call it after `stop` and your last `isActive`                         |

`grantId` is new for each pairing and stays the same through renewals. `onEvent`
gets the route, the status, the outcome and the `grantId`, never a code or a
token. An error it throws is ignored.

### Lifetimes

| Credential         | Lasts      | Use                                                 |
| ------------------ | ---------- | --------------------------------------------------- |
| Pairing code       | 10 minutes | Once                                                |
| Authorization code | 1 minute   | Once                                                |
| Access token       | 1 hour     | Until it expires                                    |
| Refresh token      | 30 days    | Once: renewing gives a new access and refresh token |

Renewing does not cancel the previous access token, which works until its own hour
is up. When the connection ends, all of its tokens stop at once.

You pair again after 30 days without a renewal, after `revoke`, and after a used
refresh token is presented a second time. The server cannot tell that from a
stolen token, so it ends the connection.

## Security

- The database holds only SHA-256 hashes of codes and tokens. It must be a
  regular file of your user's at mode 0600, in a directory no one else can
  write.
- Every address sent to ChatGPT comes from `endpoint`, never from a request's
  `Host` or forwarding headers. The server never fetches a URL a client names.
- Leave the database out of backups, since pairing again replaces it. If you
  restore an old copy, run `revoke` before the server starts: it could hold a
  connection you had ended.
- Keep credentials out of your proxy's and framework's logs: `Authorization`
  headers on every route, and on the sign-in routes the request and response
  bodies, query strings and redirect addresses.
- Your server decides what `chatgpt` may do. Anyone who controls your ChatGPT
  account has the same access.
- Wrong codes are not counted. A code is 50 random bits and lasts 10 minutes, so
  guessing is impractical. Limit request rates at your proxy if load concerns
  you.

Report a vulnerability privately through this repository's **Security** tab.

## Develop

Node 26 and pnpm 12.

```sh
pnpm install
pnpm test
pnpm validate   # everything CI runs, on a clean checkout
```

See [AGENTS.md](AGENTS.md) for conventions. MIT licensed.
