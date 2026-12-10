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

test('negotiated catalogue and package URLs bypass cache while HTML search can be cached', async (t) => {
  const seen = [];
  t.mock.method(globalThis, 'fetch', async (request, init) => {
    seen.push({
      url: request.url,
      cookie: request.headers.get('cookie'),
      cache: init?.cache ?? null,
    });
    return new Response('ok');
  });

  // Cacheable anonymous HTML routes strip Cookie and omit cache: no-store.
  for (const [path, accept] of [
    ['/search?q=parse', 'text/html'],
  ]) {
    seen.length = 0;
    const res = await edge.fetch(new Request(origin + path, {
      headers: { Accept: accept, Cookie: 'hirsel_theme=dark' },
    }), {});
    assert.equal(res.status, 200);
    assert.equal(seen.length, 1);
    assert.equal(seen[0].cookie, null, `${path} (${accept}) should strip Cookie`);
    assert.equal(seen[0].cache, null, `${path} (${accept}) should allow edge caching`);
  }

  // text/plain on /, Datastar SSE on any HTML route, machine metadata, and Authorization must bypass cache.
  for (const [path, headers] of [
    ['/llms.txt', {}],
    ['/index.json', {}],
    ['/', { Accept: 'text/html' }],
    ['/', { Accept: '*/*' }],
    ['/', { Accept: 'application/json' }],
    ['/', { Accept: 'text/markdown' }],
    ['/enroll', { Accept: 'text/markdown' }],
    ['/policy', { Accept: 'text/html' }],
    ['/p/hirsel.ai/json_value@1', { Accept: 'text/html' }],
    ['/p/hirsel.ai/json_value@1', { Accept: 'text/markdown' }],
    ['/p/hirsel.ai/json_value@1', { Accept: 'application/json' }],
    ['/p/hirsel.ai/json_value@1/overview.md', {}],
    ['/', { Accept: 'text/plain' }],
    ['/', { Accept: 'TEXT/PLAIN; q=0.9' }],
    ['/', { Accept: 'text/html', 'Datastar-Request': 'true' }],
    ['/search?q=parse', { Accept: 'text/event-stream', 'Datastar-Request': 'true' }],
    ['/p/hirsel.ai/json_value@1', { 'Datastar-Request': 'TRUE' }],
    ['/p/hirsel.ai/json_value@1/1.0.0/metadata.json', { Accept: 'application/json' }],
    ['/p/hirsel.ai/json_value@1/1.0.0/overview.md', { Accept: 'text/markdown' }],
    ...['README', 'USAGE'].flatMap(name => ['md', 'json', 'html'].map(ext =>
      [`/p/hirsel.ai/json_value@1/1.0.0/${name}.${ext}`, { Accept: 'text/html' }])),
    ['/', { Accept: 'text/html', Authorization: 'Bearer token' }],
  ]) {
    seen.length = 0;
    const res = await edge.fetch(new Request(origin + path, { headers }), {});
    assert.equal(res.status, 200);
    assert.equal(seen.length, 1);
    assert.equal(seen[0].cache, 'no-store', `${path} ${JSON.stringify(headers)} must bypass cache`);
  }
});
