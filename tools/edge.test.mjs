import assert from 'node:assert/strict';
import test from 'node:test';

import edge from '../deploy/edge.mjs';

const origin = 'https://pkg.hirsel.ai';

test('unknown paths render an uncached 404 with a link to the package directory', async () => {
  for (const path of ['/packages', '/does-not-exist']) {
    const response = await edge.fetch(new Request(origin + path), {});
    assert.equal(response.status, 404);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    assert.match(response.headers.get('content-type'), /^text\/html\b/);
    const body = await response.text();
    assert.match(body, /<h1>Page not found<\/h1>/);
    assert.match(body, /href="\/"[^>]*>Browse Hirsel packages<\/a>/);
  }
  const head = await edge.fetch(new Request(origin + '/packages', { method: 'HEAD' }), {});
  assert.equal(head.status, 404);
  assert.equal(await head.text(), '');
});

test('sitemap reaches origin with GET and HEAD and refuses queries and POST', async (t) => {
  const methods = [];
  t.mock.method(globalThis, 'fetch', async (request) => {
    assert.equal(request.url, origin + '/sitemap.xml');
    methods.push(request.method);
    return new Response(null);
  });
  for (const method of ['GET', 'HEAD']) {
    assert.equal((await edge.fetch(new Request(origin + '/sitemap.xml', { method }), {})).status, 200);
  }
  assert.equal((await edge.fetch(new Request(origin + '/sitemap.xml?all'), {})).status, 400);
  const post = await edge.fetch(new Request(origin + '/sitemap.xml', { method: 'POST' }), {});
  assert.equal(post.status, 405);
  assert.equal(post.headers.get('allow'), 'GET, HEAD');
  assert.deepEqual(methods, ['GET', 'HEAD']);
});
