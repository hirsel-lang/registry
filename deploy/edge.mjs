const production = 'pkg.hirsel.ai';
const maxUint64 = (1n << 64n) - 1n;

const frame = /^\/c\/[0-9a-f]{64}\.zst$/;
const evidence = /^\/e\/[0-9a-f]{64}$/;
const head = /^\/(?:log|status)\/heads\/(0|[1-9][0-9]{0,19})$/;
const tile = /^\/(?:log|status)\/tile\/(?:entries|[0-7])\/((?:x[0-9]{3}\/){0,6}[0-9]{3})(?:\.p\/([1-9][0-9]{0,2}))?$/;
const hint = /^\/versions\/[a-z0-9._-]+(?:\/[a-z0-9._-]+)*$/;
const denial = /^\/deny\/[a-z0-9.-]+(?:\/[a-z0-9-]+)?\.json$/;
const asset = /^\/assets\/[a-zA-Z0-9._-]+(?:\/[a-zA-Z0-9._-]+)*$/;
const staticFiles = new Set([
  '/log/checkpoint', '/status/checkpoint', '/p/datastar-rocket.js', '/p/register.js',
  '/.well-known/hirsel-registry.json', '/enroll', '/policy', '/sitemap.xml',
]);
const staticPrefixes = [
  '/c/', '/e/', '/log/', '/status/', '/versions/', '/assets/', '/.well-known/',
];

function canonicalStatic(path) {
  if (staticFiles.has(path) || frame.test(path) || evidence.test(path) || asset.test(path)) {
    return true;
  }
  if (hint.test(path)) return path.length <= '/versions/'.length + 255 && !path.includes('..');
  const headMatch = path.match(head);
  if (headMatch) return BigInt(headMatch[1]) <= maxUint64;
  const tileMatch = path.match(tile);
  if (!tileMatch) return false;
  const [, index, width] = tileMatch;
  if (index.startsWith('x000/') || (width && Number(width) > 255)) return false;
  return BigInt(index.replace(/[x/]/g, '')) <= maxUint64;
}

function allowedMethods(path) {
  if (path === '/mcp') return ['GET', 'POST', 'DELETE'];
  if (path === '/v1/submit' || /^\/v1\/discovery\/[^/]+$/.test(path) && path !== '/v1/discovery/ready') {
    return ['POST'];
  }
  if (path === '/' || path === '/search' || path === '/index.json' || path === '/v1/discovery/ready' || denial.test(path) ||
      ['/p/', '/s/'].some(prefix => path.startsWith(prefix))) {
    return ['GET', 'HEAD'];
  }
  return [];
}

function refuse(status, message, allow = []) {
  const headers = { 'Cache-Control': 'no-store' };
  if (allow.length) headers.Allow = allow.join(', ');
  return new Response(message, { status, headers });
}

const notFoundPage = `<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Page not found | Hirsel Packages</title>
<style>
  body { margin: 4rem auto; max-width: 36rem; padding: 0 1.5rem; color: #24211d; background: #f9f6ef;
         font: 1rem/1.6 system-ui, sans-serif; }
  a { color: #7a351c; }
</style>
<main><h1>Page not found</h1><p>This address does not match a registry page.</p>
<p><a href="/">Browse Hirsel packages</a></p></main>
`;

function positiveQ(raw) {
  const q = raw.trim();
  if (!q) return false;
  const num = Number(q);
  return Number.isFinite(num) && num > 0;
}

function selectsMedia(item, mediaType) {
  const parts = item.split(';');
  if (parts[0].trim().toLowerCase() !== mediaType) return false;
  for (let i = 1; i < parts.length; i++) {
    const param = parts[i].trim();
    if (param.toLowerCase().startsWith('q=')) {
      return positiveQ(param.slice(2));
    }
  }
  return true;
}

function wantsText(headers) {
  const accept = headers.get('Accept');
  if (!accept) return false;
  let text = false;
  for (const item of accept.split(',')) {
    if (selectsMedia(item, 'text/html') || selectsMedia(item, 'application/xhtml+xml')) {
      return false;
    }
    if (selectsMedia(item, 'text/plain')) text = true;
  }
  return text;
}

function isDatastar(headers) {
  return (headers.get('Datastar-Request') || '').trim().toLowerCase() === 'true';
}

function htmlPageRoute(path) {
  return path === '/' || path === '/search' ||
    (path.startsWith('/p/') && !staticFiles.has(path) &&
     !path.endsWith('/metadata.json') && !path.endsWith('/overview.md') &&
     !/\/(?:README|USAGE)\.(?:md|json|html)$/.test(path));
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const host = url.hostname;
    if (url.port || (host !== production && host !== env.CANARY_HOST)) {
      return refuse(421, 'Unknown registry host');
    }
    if (/\\|\/\/|%(?:2f|5c|00)/i.test(path)) return refuse(400, 'Noncanonical path');

    const staticRoute = staticFiles.has(path) || staticPrefixes.some(prefix => path.startsWith(prefix));
    if ((staticRoute && !canonicalStatic(path)) ||
        ((staticRoute || denial.test(path)) && request.url.includes('?'))) {
      return refuse(400, 'Noncanonical static URL');
    }

    const methods = staticRoute ? ['GET', 'HEAD'] : allowedMethods(path);
    if (!methods.length) {
      return new Response(request.method === 'HEAD' ? null : notFoundPage, {
        status: 404,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
          'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
          'X-Content-Type-Options': 'nosniff',
        },
      });
    }
    if (!methods.includes(request.method)) return refuse(405, 'Method not allowed', methods);
    if (host === env.CANARY_HOST && !['GET', 'HEAD'].includes(request.method)) {
      return refuse(405, 'Read-only canary', ['GET', 'HEAD']);
    }
    if (url.protocol === 'http:') {
      url.protocol = 'https:';
      return new Response(null, {
        status: 308, headers: { Location: url.href, 'Cache-Control': 'no-store' },
      });
    }

    const headers = new Headers(request.headers);
    const cacheable = !headers.has('Authorization') && (
      (staticRoute && path !== '/status/checkpoint') ||
      (htmlPageRoute(path) && !isDatastar(headers) && !(path === '/' && wantsText(headers)))
    );
    if (cacheable) headers.delete('Cookie');
    // Cloudflare derives CF-Connecting-IP from x-real-ip on same-zone subrequests.
    const visitor = headers.get('CF-Connecting-IP');
    headers.delete('X-Real-IP');
    if (visitor) headers.set('X-Real-IP', visitor);
    return fetch(new Request(request, { headers, redirect: 'manual' }),
      cacheable ? undefined : { cache: 'no-store' });
  },
};
