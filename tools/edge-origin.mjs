import assert from 'node:assert/strict';
import http from 'node:http';
import edge from '../deploy/edge.mjs';

const [socketPath, expected] = process.argv.slice(2);
const host = 'pkg.hirsel.ai';
globalThis.fetch = (request, init) => new Promise((resolve, reject) => {
  const headers = Object.fromEntries(request.headers);
  const target = new URL(request.url);
  assert.equal(init?.cache, target.pathname === '/' ? undefined : 'no-store');
  const forwarded = http.request({
    socketPath, path: target.pathname + target.search, method: request.method,
    headers: { ...headers, host },
  }, response => {
    const chunks = [];
    response.on('data', chunk => chunks.push(chunk));
    response.on('error', reject);
    response.on('end', () => resolve(new Response(
      request.method === 'HEAD' ? null : Buffer.concat(chunks),
      { status: response.statusCode, headers: response.headers },
    )));
  });
  forwarded.on('error', reject);
  forwarded.end();
});

const routes = [
  '/', '/index.json?limit=1&after=cursor',
  '/p/hirsel.ai/pkg@1/1.0.0/metadata.json',
  '/p/hirsel.ai/pkg@1/1.0.0/overview.md',
];
for (const path of routes) {
  for (const method of ['GET', 'HEAD']) {
    const request = new Request(`https://${host}${path}`, {
      method, headers: { 'CF-Connecting-IP': '192.0.2.80' },
    });
    const reply = await edge.fetch(request, {});
    assert.equal(reply.status, Number(expected));
    assert.equal(reply.headers.get('cache-control'), 'no-store');
    if (path === '/' && expected === '503') assert.match(reply.headers.get('retry-after'), /^[1-9][0-9]*$/);
    const body = await reply.text();
    if (method === 'HEAD') assert.equal(body, '');
    else if (path === '/') assert.match(body, expected === '503' ? /temporarily unavailable/ : /<title>Registry/);
    else if (expected === '200') assert.equal(body, path);
  }
}
