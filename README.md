# mcp-pairing-auth

Lets apps such as ChatGPT and Claude sign in to an MCP server that has one
owner, approved by a short code the owner types.

Some apps connect to an MCP server only with OAuth. ChatGPT, for one, has no
place for a fixed token. This package is the OAuth server they need, small enough
to live inside your MCP server: no accounts, no login page and no identity
provider. Clients that can send a header can keep using a token you give them.

1. You add your server in the app. The app opens a page on your server.
2. You run your server's `pair` command in a terminal, and it prints a code.
3. You type the code into the page. The app is connected and renews its own
   access from then on.

**Use it when** you are the only owner and can name the apps you want to connect.
**Do not use it** for several users, or when any app at all should be able to ask.

## Which apps

You list the apps that may ask. Each has its own code, its own connection and its
own name in your server.

| App                                   | Use                  | Tried with the real app                                                                                         |
| ------------------------------------- | -------------------- | --------------------------------------------------------------------------------------------------------------- |
| ChatGPT                               | The `chatgpt` preset | Not with this package. The code it was taken from has been, on the web and in a voice session, in December 2026 |
| Claude on the web, desktop and mobile | The `claude` preset  | No. It uses the identity Claude publishes                                                                       |
| Another app                           | Your own entry       | No                                                                                                              |

An entry of your own needs an OAuth client ID and one redirect address that stay
the same, either published by the app or entered in its settings:

```ts
const myApp = {
  id: 'my-app',
  name: 'My App',
  clientId: 'https://app.example/oauth/client.json',
  redirectUri: 'https://app.example/oauth/callback',
};
```

An app that can only register itself (dynamic client registration), or that comes
back to a different port each time, as Claude Code does, will not work.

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

import { chatgpt, claude, openPairing } from '@tkstang/mcp-pairing-auth';

const pairing = openPairing({
  // The public URL of your MCP endpoint, exactly as you give it to an app.
  endpoint: 'https://mcp.example.com/notes/mcp',
  clients: [chatgpt, claude],
  name: 'Notes',
  // The page adds the app's id: `notes oauth pair chatgpt`.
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
  // Your own token first, then a signed-in app's.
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
same `endpoint`, `database` and `clients`. The server can keep running.

```ts
import { pair, revoke, status } from '@tkstang/mcp-pairing-auth';

const options = { endpoint, database, clients: [chatgpt, claude] };

// Each is a command of its own.
switch (command) {
  case 'pair':
    pair(options, client); // prints a code, and ends that app's connection
    break;
  case 'revoke':
    revoke(options, client); // ends its connection from the next request
    break;
  case 'status':
    console.log(status(options)); // [{ client: 'chatgpt', state: 'none', ... }]
    break;
}
```

`state` is `none`, `waiting` or `connected`.

`pair` prints to a terminal or fails with `not_a_terminal`, so an agent whose
output is captured gets no code by simply running it. Over SSH, use `ssh -t`.

That stops an accident, not an attack. Anything running as the server's user can
fake a terminal or write the database, so do not run a program you do not trust
as that user.

## Make it reachable

Hosted apps call from their vendor's servers, so your endpoint needs a public HTTPS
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

Then add your endpoint in the app as a custom MCP server. In ChatGPT on the web,
choose **OAuth** and leave the client ID and secret empty.

## Reference

### `openPairing(options)`

Opens the database and returns a `Pairing`. It throws a `PairingError` with a
`code`: `invalid_option`, `store_permissions` or `store_unreadable`.

| Member                        | Does                                                                                       |
| ----------------------------- | ------------------------------------------------------------------------------------------ |
| `serves(url)`                 | Whether a request's path is a sign-in route                                                |
| `handle(req, res)`            | Answers it. Always answers, never rejects                                                  |
| `authenticate(authorization)` | `{ client, grantId }`, or null. `client` is the app's `id`                                 |
| `isActive(grantId)`           | Whether that connection still stands. Check it again before work that outlives the request |
| `challenge`                   | The `WWW-Authenticate` value for your 401. Apps find the sign-in through it                |
| `stop()`                      | Refuses new sign-ins, and resolves when none can use the database                          |
| `close()`                     | Closes the database. Call it after `stop` and your last `isActive`                         |

`grantId` is new for each pairing and stays the same through renewals. `onEvent`
gets the route, the status, the outcome, the `client` and the `grantId`, never a code or a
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
- Every address sent to an app comes from `endpoint`, never from a request's
  `Host` or forwarding headers. The server never fetches a URL a client names.
- Leave the database out of backups, since pairing again replaces it. If you
  restore an old copy, run `revoke` before the server starts: it could hold a
  connection you had ended.
- Keep credentials out of your proxy's and framework's logs: `Authorization`
  headers on every route, and on the sign-in routes the request and response
  bodies, query strings and redirect addresses.
- Your server decides what each app may do. Anyone who controls your account in
  that app has the same access.
- Taking an app out of `clients`, or changing its client ID or redirect address,
  ends its connection when the server restarts.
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
