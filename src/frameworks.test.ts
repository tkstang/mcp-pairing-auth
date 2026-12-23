import express from 'express';
import fastify from 'fastify';
import { afterEach, describe, expect, it } from 'vitest';

import { ENDPOINT, Harness, refusal, tokensOf, type Mount } from './harness.js';

/** The README's Express server, with the body parsers a real one has. */
const expressServer: Mount = (pairing) => {
  const app = express();
  app.use((req, res, next) => {
    if (pairing.serves(req.url)) {
      void pairing.handle(req, res);
    } else {
      next();
    }
  });
  app.use('/mcp', (req, res, next) => {
    if (pairing.authenticate(req.headers.authorization) === null) {
      res.status(401).set('WWW-Authenticate', pairing.challenge).end();
    } else {
      next();
    }
  });
  app.use(express.json());
  app.use(express.urlencoded({ extended: false }));
  app.post('/mcp', (_req, res) => {
    res.json({ ok: true });
  });
  return app;
};

/** The README's Fastify server. */
const fastifyServer: Mount = (pairing) => {
  const app = fastify();
  app.addHook('onRequest', async (request, reply) => {
    if (pairing.serves(request.raw.url)) {
      reply.hijack();
      await pairing.handle(request.raw, reply.raw);
    } else if (pairing.authenticate(request.headers.authorization) === null) {
      await reply
        .code(401)
        .header('www-authenticate', pairing.challenge)
        .send();
    }
  });
  app.post('/mcp', () => ({ ok: true }));
  const ready = app.ready();
  return (req, res) => {
    void ready.then(() => app.routing(req, res));
  };
};

describe.each([
  ['Express', expressServer],
  ['Fastify', fastifyServer],
])('in %s', (_name, mount) => {
  let server: Harness;

  afterEach(() => server.dispose());

  it('signs in, renews and guards the endpoint beside the framework', async () => {
    server = new Harness(mount);
    await server.start();
    // Not JSON: a 401 here shows the credential is checked before the body.
    const anonymous = await server.fetch(ENDPOINT, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: 'not json',
    });
    expect(anonymous.status).toBe(401);
    expect(anonymous.headers.get('www-authenticate')).toBe(
      server.pairing.challenge,
    );
    const tokens = await server.connect();
    expect(await server.call(tokens.access_token)).toBe(200);
    await tokensOf(await server.renew(tokens.refresh_token));
    expect(await refusal(await server.renew('unknown'))).toBe('invalid_grant');
  });
});

it('answers at once when a body parser has already read the request', async () => {
  const server = new Harness((pairing) => {
    const app = express();
    app.use(express.urlencoded({ extended: false }));
    app.use((req, res) => {
      void pairing.handle(req, res);
    });
    return app;
  });
  await server.start();
  expect((await server.renew('anything')).status).toBe(500);
  expect(server.events).toEqual([
    { route: 'token', status: 500, outcome: 'body_already_read' },
  ]);
  await server.dispose();
});
