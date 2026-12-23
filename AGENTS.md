# AGENTS.md

A small TypeScript library: OAuth sign-in for apps such as ChatGPT, approved by a
pairing code, for an MCP server with one owner. ESM only, no runtime dependencies,
Node 24 or newer for users, Node 26 for development. `README.md` is the user
documentation and the behavior contract.

## Layout

```text
src/pairing.ts    the sign-in routes and the token check (`openPairing`)
src/operator.ts   the owner's commands: pair, revoke, status
src/store.ts      the SQLite file, its transactions and its file checks
src/secrets.ts    codes, tokens and hashes
src/endpoint.ts   every public address, from the one configured URL
src/page.ts       the page that asks for the code
src/http.ts       JSON answers and the bounded body reader
src/clients.ts    who may ask to sign in: the type, the presets, the checks
src/harness.ts    the test server (not published)
```

## Rules

- **Security-sensitive.** Any change under `src/` needs an independent review by
  a model from another provider than the author's before it merges.
- **One owner, named clients.** The server's owner lists each app and its exact
  redirect addresses, and pairs each with its own code. Do not add client
  registration, fetching of client metadata, scopes or accounts without the
  owner's say.
- **A preset is a published identity.** Read it from the vendor's client metadata
  document and note the address and date beside it. Say in the README whether the
  real app has been tried.
- **No runtime dependencies.** Use `node:` modules.
- **One transaction per change.** A store method reads what it depends on inside
  the same `BEGIN IMMEDIATE` transaction it writes in: the server and the
  owner's command are two processes on one file.
- **Nothing secret leaves.** No code, token, verifier or `state` in an event, an
  error or a log. `pair` never returns the code.
- **A database error answers 503, never `invalid_grant`.** `invalid_grant` is for a
  code or token that is no good: it makes the app drop its connection.
- **Error codes, not messages.** Callers switch on `PairingError.code`.
- **Imports** are same-directory (`./x.js`). Conventional Commits. No
  `CLAUDE.md`: `pnpm check:agents` rejects it.
- Keep private hostnames, server names and other personal details out of this
  public repository.

## Verify

`pnpm validate` runs every check on a clean checkout; CI runs it on Node 26 and
then installs the packed package and uses it on Node 24.0.0
(`bash scripts/ci/smoke-package.sh`, after a build).
Tests go through a real HTTP server, as a client sees it.

## Release

A `v*` tag runs `.github/workflows/release.yml`, which publishes to npm through
trusted publishing, with no stored token. The tag must match the version in
`package.json`. Publishing is the owner's decision.
