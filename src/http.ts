import type { IncomingMessage, ServerResponse } from 'node:http';

export const NO_STORE = {
  'cache-control': 'no-store',
  'referrer-policy': 'no-referrer',
};

export function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  headers: Readonly<Record<string, string>> = {},
): void {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    ...NO_STORE,
    'content-type': 'application/json',
    'content-length': String(Buffer.byteLength(text)),
    ...headers,
  });
  res.end(text);
}

/**
 * The body, or the status that refuses it: 413 past `limit`, 408 after
 * `timeoutMs`, 503 when `signal` aborts. Past the limit nothing more is kept:
 * the rest is discarded until the body ends or reaches four times the limit,
 * so a client that is still sending sees the 413 instead of a reset.
 */
export function readBody(
  req: IncomingMessage,
  limit: number,
  timeoutMs: number,
  signal: AbortSignal,
): Promise<string | 408 | 413 | 503> {
  const declared = Number(req.headers['content-length']);
  if (Number.isFinite(declared) && declared > limit) {
    return Promise.resolve(413);
  }
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let size = 0;
    const finish = (result: string | 408 | 413 | 503): void => {
      clearTimeout(timer);
      signal.removeEventListener('abort', onAbort);
      req.off('data', onData);
      req.off('end', onEnd);
      req.off('close', onGone);
      resolve(result);
    };
    const onData = (chunk: Buffer): void => {
      size += chunk.length;
      if (size <= limit) {
        chunks.push(chunk);
      } else if (size > 4 * limit) {
        finish(413);
      }
    };
    const onEnd = (): void => {
      finish(size > limit ? 413 : Buffer.concat(chunks).toString('utf8'));
    };
    const onGone = (): void => finish(503);
    const onAbort = (): void => finish(503);
    const timer = setTimeout(finish, timeoutMs, 408);
    signal.addEventListener('abort', onAbort);
    // A caller that goes away mid-body: `close` follows, with or without it.
    req.on('error', () => undefined);
    req.on('close', onGone);
    req.on('end', onEnd);
    req.on('data', onData);
  });
}
