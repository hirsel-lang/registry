#!/usr/bin/env python3
"""Verify deploy/nginx.conf syntax, edge hardening, routing, and cache isolation.

Launches throwaway nginx containers with a private Unix origin socket
and dedicated `:8081` Fly health port (matching Ubuntu 24.04 `nginx-core`), sending raw
HTTP/1.1 request targets (unnormalized by any HTTP client) to verify:
- only the private Unix tunnel socket serves registry routes; `:8081` serves nginx liveness
  (`/healthz`, independent of Discovery) and Discovery readiness only
- unknown hosts on the tunnel socket are refused with 421 no-store
- literal and percent-encoded dot-segments and noncanonical paths are refused with 400
- unsupported HTTP methods are refused with 405
- stray queries on canonical static routes and unexpected queries on search/package
  routes are refused with 400
- visitor client IP comes from CF-Connecting-IP over unix: while Fly-Client-IP is ignored
- rate limits cover root, catch-all writer, discovery, and MCP while reserving
  readiness and status capacity
- anonymous static routes strip Cookie before origin fetch
- Authorization, sessions, POSTs, errors (including a 503 the origin marks cacheable), 410,
  Set-Cookie and live package documents (`index.json`, `metadata.json`, `overview.md`) are
  forced no-store on both Cache-Control and Cloudflare-CDN-Cache-Control
- positional tiles and frames keep CDN-only freshness on Cloudflare-CDN-Cache-Control
"""

import argparse
import base64
import contextlib
import hashlib
import io
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / 'deploy'
sys.path.insert(0, str(DEPLOY))
import qualify
import registry_config

NGINX_IMAGE = 'nginx:1.24.0-alpine'

STUB_UPSTREAM_CONF = """worker_processes 1;
pid /tmp/stub-nginx.pid;
error_log stderr warn;
events { worker_connections 128; }
http {
    access_log off;
    server {
        listen 127.0.0.1:@writer_port@;
        location = /status/checkpoint {
            add_header Cache-Control "no-store" always;
            add_header X-Seen-Cookie "$http_cookie" always;
            return 200 "status-cp\\n";
        }
        location = /log/checkpoint {
            add_header Cache-Control "public, max-age=5, must-revalidate" always;
            add_header ETag '"cp1"' always;
            add_header X-Seen-Cookie "$http_cookie" always;
            return 200 "log-cp\\n";
        }
        location = /c/4100000000000000000000000000000000000000000000000000000000000000.zst {
            add_header Cache-Control "public, max-age=31536000" always;
            add_header Cloudflare-CDN-Cache-Control "public, max-age=31536000, must-revalidate" always;
            return 410 '["takedown","dmca","gone"]';
        }
        location ~ ^/c/ {
            add_header Cache-Control "public, max-age=0, must-revalidate" always;
            add_header Cloudflare-CDN-Cache-Control "public, max-age=31536000, must-revalidate" always;
            add_header X-Seen-Cookie "$http_cookie" always;
            return 200 "frame-ok";
        }
        location = /e/1111111111111111111111111111111111111111111111111111111111111111 {
            add_header Cache-Control "public, max-age=31536000" always;
            add_header Set-Cookie "sid=leak" always;
            return 200 "ev";
        }
        location = /v1/submit {
            add_header Cache-Control "public, max-age=60" always;
            return 200 "submitted";
        }
        location / {
            add_header Cache-Control "public, max-age=31536000, immutable" always;
            add_header X-Seen-Cookie "$http_cookie" always;
            return 200 "writer-ok";
        }
    }
    server {
        listen 127.0.0.1:@mcp_port@;
        location = /mcp {
            add_header Cache-Control "no-store" always;
            add_header X-Seen-Cookie "$http_cookie" always;
            return 200 "mcp-ok";
        }
    }
    server {
        listen 127.0.0.1:@json_port@;
        location = /v1/discovery/ready {
            add_header Cache-Control "no-store" always;
            add_header X-Seen-Cookie "$http_cookie" always;
            return 200 "true";
        }
        location ~ /(?:index|metadata)\\.json$|/overview\\.md$ {
            add_header Cache-Control "public, max-age=5, stale-while-revalidate=30, stale-if-error=300" always;
            add_header Cloudflare-CDN-Cache-Control "public, max-age=60" always;
            return 200 "doc";
        }
        location = /p/cacheable-503 {
            add_header Cache-Control "public, max-age=5, stale-while-revalidate=30, stale-if-error=300" always;
            add_header Cloudflare-CDN-Cache-Control "public, max-age=60" always;
            return 503 "busy";
        }
        location ~ ^/(?:enroll|policy|p/(?:datastar-rocket|register)\\.js)$ {
            add_header Cache-Control "public, max-age=60, must-revalidate" always;
            add_header ETag '"static1"' always;
            add_header X-Seen-Cookie "$http_cookie" always;
            return 200 "static-disc";
        }
        location / {
            add_header Cache-Control "no-store" always;
            add_header X-Seen-Cookie "$http_cookie" always;
            return 200 "disc-ok";
        }
    }
}
"""


def raw_response(endpoint, target, method='GET', length=None, client_ip=None,
                 fly_client_ip=None, host='pkg.hirsel.ai', extra_headers=None, body=b''):
    headers = ''
    if length is not None:
        headers += f'Content-Length: {length}\r\n'
    elif body:
        headers += f'Content-Length: {len(body)}\r\n'
    if client_ip is not None:
        headers += f'CF-Connecting-IP: {client_ip}\r\n'
    if fly_client_ip is not None:
        headers += f'Fly-Client-IP: {fly_client_ip}\r\n'
    if extra_headers:
        for k, v in extra_headers.items():
            headers += f'{k}: {v}\r\n'
    request = (
        f'{method} {target} HTTP/1.1\r\n'
        f'Host: {host}\r\n'
        'Connection: close\r\n'
        f'{headers}'
        '\r\n'
    ).encode('ascii') + body
    with socket.socket(socket.AF_INET if isinstance(endpoint, tuple) else socket.AF_UNIX) as sock:
        sock.settimeout(5.0)
        sock.connect(endpoint if isinstance(endpoint, tuple) else str(endpoint))
        sock.sendall(request)
        chunks = []
        stop_at_headers = length is not None and length > len(body)
        while data := sock.recv(4096):
            chunks.append(data)
            if stop_at_headers and b'\r\n\r\n' in b''.join(chunks):
                break
    raw = b''.join(chunks)
    if b'\r\n\r\n' in raw:
        head_bytes, resp_body = raw.split(b'\r\n\r\n', 1)
    else:
        head_bytes, resp_body = raw, b''
    lines = head_bytes.decode('latin1').split('\r\n')
    status_line = lines[0] if lines else ''
    parts = status_line.split(' ', 2)
    if len(parts) < 2 or not parts[1].isdigit():
        raise AssertionError(f'unexpected status line for {target!r}: {status_line!r}')
    resp_headers = {}
    for line in lines[1:]:
        if ':' in line:
            k, v = line.split(':', 1)
            resp_headers[k.strip().lower()] = v.strip()
    return int(parts[1]), resp_headers, resp_body


def raw_status(endpoint, target, method='GET', length=None, client_ip=None,
               fly_client_ip=None, host='pkg.hirsel.ai', extra_headers=None):
    status, _, _ = raw_response(
        endpoint, target, method=method, length=length, client_ip=client_ip,
        fly_client_ip=fly_client_ip, host=host, extra_headers=extra_headers,
    )
    return status


def health_address(container):
    published = subprocess.check_output(['docker', 'port', container, '8081/tcp'], text=True)
    host, port = published.strip().split(':')
    return host, int(port)


def wait_socket(origin, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            raw_status(origin, '/')
            return
        except (OSError, AssertionError):
            time.sleep(0.05)
    raise AssertionError(f'nginx did not respond on {origin} within {timeout}s')


def rendered_nginx(template):
    deploy = registry_config.read(DEPLOY / 'config')
    host = registry_config.hostname(deploy['trust']['origin'])
    return registry_config.render_nginx(template, deploy, host)


class RegistryConfigTest(unittest.TestCase):
    def test_image_projects_named_host_ports_and_enrollment_keys(self):
        with tempfile.TemporaryDirectory() as work:
            source = Path(work) / 'source'
            image = Path(work) / 'image'
            (source / 'config').mkdir(parents=True)
            image.mkdir()
            shutil.copyfile(DEPLOY / 'nginx.conf', source / 'nginx.conf')
            deploy = registry_config.read(DEPLOY / 'config')
            deploy['trust']['origin'] = 'https://registry.fixture'
            deploy['writer_port'], deploy['mcp_port'], deploy['json_port'] = 9201, 9202, 9203
            deploy['enrollment'] = {'KeyList': ['fixture-key']}
            (source / 'config/registry.json').write_text(json.dumps(deploy, indent=2) + '\n')
            subprocess.run([sys.executable, DEPLOY / 'registry_config.py', source, image],
                           capture_output=True, check=True)
            config = image / 'config'
            self.assertEqual((config / 'enrollment.json').read_bytes(),
                             b'["hirsel-enroll-v1","https://registry.fixture","registry.fixture",'
                             b'[["ed25519","fixture-key"]]]')
            self.assertEqual(json.loads((config / 'builtin-route.json').read_bytes()),
                             deploy['trust'])
            nginx = (image / 'nginx.conf').read_text()
            self.assertIn('server_name registry.fixture;', nginx)
            for port in (9201, 9202, 9203):
                self.assertIn(f'proxy_pass http://127.0.0.1:{port};', nginx)

    def test_configure_projects_a_staging_enrollment(self):
        with tempfile.TemporaryDirectory() as work:
            base = Path(work)
            image = base / 'image'
            config = image / 'config'
            config.mkdir(parents=True)
            shutil.copyfile(DEPLOY / 'config/registry.json', config / 'registry.json')
            deploy = registry_config.read(config)
            (config / 'builtin-route.json').write_bytes(qualify.canonical(deploy['trust']))
            for name in ('fly.toml', 'start.py'):
                shutil.copyfile(DEPLOY / name, image / name)
            host = 'pkg-staging-config.hirsel.ai'
            nginx = registry_config.render_nginx((DEPLOY / 'nginx.conf').read_text(), deploy, host)
            (image / 'nginx.conf').write_text(nginx)
            owner = base64.b64encode(bytes(1952)).decode()
            driver = base / 'hirsel'
            keygen = json.dumps({'subject': ['ml-dsa-65', owner]})
            driver.write_text(f'#!{sys.executable}\nprint({keygen!r})\n')
            driver.chmod(0o700)
            args = argparse.Namespace(image=image, keys=base / 'keys', client=base / 'client',
                                      host=host, app='hirsel-pkg-stage-config', run='config',
                                      command='configure', hirsel=driver)
            with contextlib.redirect_stdout(io.StringIO()) as receipt:
                qualify.configure(args)
            staged = registry_config.read(config)
            self.assertEqual(staged['trust']['origin'], 'https://' + host)
            self.assertEqual(staged['namespaces'], [host + '/*'])
            self.assertEqual(staged['storage']['prefix'], 'or-qualify-5198/config/')
            self.assertEqual(staged['storage']['registry_bucket'], qualify.BUCKET)
            self.assertEqual(staged['storage']['snapshot_bucket'], qualify.BUCKET)
            self.assertEqual(json.loads((config / 'builtin-route.json').read_bytes()), deploy['trust'])
            publisher = qualify.b64(qualify.public_key(args.keys / 'publisher.pem'))
            grants = [['publisher', ['ed25519', publisher], None, ['publish']],
                      ['owner', ['ml-dsa-65', owner]]]
            self.assertEqual(qualify.grant_set(args.keys), grants)
            self.assertEqual(
                json.loads((config / 'enrollment.json').read_bytes()),
                ['hirsel-enroll-v1', 'https://' + host, host, grants],
            )
            body = (config / 'enrollment.json').read_bytes()
            digest = base64.b32encode(hashlib.sha256(body).digest()).decode().rstrip('=').lower()
            self.assertEqual(json.loads(receipt.getvalue())['enrollment_txt'],
                             'hirsel-enroll=' + digest)


class PkgNginxEdgeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # A skipped run checks nothing; a host without docker fails this gate.
        assert shutil.which('docker'), 'docker is required to test deploy/nginx.conf'
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.origin = Path(directory.name) / 'origin.sock'
        cls.nginx = Path(directory.name) / 'nginx.conf'
        cls.nginx.write_text(rendered_nginx((DEPLOY / 'nginx.conf').read_text()))
        cls.container = subprocess.check_output(
            [
                'docker', 'run', '--rm', '-d', '--publish', '127.0.0.1::8081',
                '-v', f'{directory.name}:/run/registry-tunnel',
                '-v', f'{cls.nginx}:/etc/nginx/nginx.conf:ro',
                NGINX_IMAGE, 'nginx', '-g', 'daemon off;',
            ],
            text=True,
        ).strip()
        try:
            cls.health = health_address(cls.container)
            wait_socket(cls.origin)
        except Exception:
            subprocess.run(['docker', 'rm', '-f', cls.container], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            raise

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, 'container', None):
            subprocess.run(['docker', 'rm', '-f', cls.container], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def test_only_the_unix_socket_serves_registry_routes(self):
        self.assertEqual(raw_status(self.origin, '/log/checkpoint'), 502)
        self.assertEqual(raw_status(self.health, '/log/checkpoint', client_ip='192.0.2.3'), 404)
        self.assertEqual(raw_status(self.health, '/v1/submit', 'POST', 0, '192.0.2.3'), 404)
        self.assertEqual(raw_status(self.health, '/v1/discovery/ready?x=1'), 400)
        self.assertEqual(raw_status(self.health, '/v1/discovery/ready', method='POST', length=0), 405)
        # A connection reaches the readiness upstream even though it is absent in this image.
        self.assertEqual(raw_status(self.health, '/v1/discovery/ready'), 502)

    def test_refuses_unknown_hosts_on_tunnel_socket(self):
        for bad_host in ('evil.example', 'hirsel-pkg.fly.dev', 'pkg.hirsel.test', '1.2.3.4'):
            for target in ('/', '/search', '/log/checkpoint', '/mcp', '/v1/discovery/ready'):
                with self.subTest(host=bad_host, target=target):
                    status, hdrs, _ = raw_response(self.origin, target, host=bad_host)
                    self.assertEqual(status, 421)
                    self.assertEqual(hdrs.get('cache-control'), 'no-store')
                    self.assertEqual(hdrs.get('cloudflare-cdn-cache-control'), 'no-store')
            with self.subTest(host=bad_host, target='/v1/submit'):
                status, hdrs, _ = raw_response(self.origin, '/v1/submit', method='POST', length=0, host=bad_host)
                self.assertEqual(status, 421)
                self.assertEqual(hdrs.get('cache-control'), 'no-store')
                self.assertEqual(hdrs.get('cloudflare-cdn-cache-control'), 'no-store')

    def test_refuses_dot_segment_and_noncanonical_paths(self):
        refused_targets = [
            '/p/../v1/submit',
            '/v1/../p/x',
            '/search/../p/x',
            '/v1/discovery/../v1/submit',
            '/x/../mcp',
            '/x/../search',
            '/assets/../p/x',
            '/.well-known/../p/x',
            '/./search',
            '/search/.',
            '/search/..',
            '/search/..?q=1',
            '/search/%2e%2e/p/x',
            '/search/%2E%2E/p/x',
            '/search/.%2e/p/x',
            '/search/%2e./p/x',
            '/search/%2e/p/x',
            '/%2e%2e/mcp',
            '/v1/discovery/%2e%2e/v1/submit',
            '/search%2f..%2fp/x',
            '/search%2F%2e%2e%2Fp/x',
            '/log//checkpoint',
            '//log/checkpoint',
            '/log\\checkpoint',
            '/log/check%70oint',
            '/log/checkpoint/',
            '/enroll/',
            '/policy/',
            '/search/',
        ]
        for target in refused_targets:
            with self.subTest(target=target):
                status, hdrs, _ = raw_response(self.origin, target)
                self.assertEqual(status, 400)
                self.assertEqual(hdrs.get('cache-control'), 'no-store')
                self.assertEqual(hdrs.get('cloudflare-cdn-cache-control'), 'no-store')

    def test_refuses_unsupported_methods(self):
        disallowed = [
            ('POST', '/'),
            ('POST', '/search'),
            ('POST', '/p/hirsel.ai/std@1'),
            ('POST', '/s/hirsel.ai'),
            ('POST', '/enroll'),
            ('POST', '/policy'),
            ('POST', '/p/datastar-rocket.js'),
            ('POST', '/p/register.js'),
            ('POST', '/log/checkpoint'),
            ('POST', '/status/checkpoint'),
            ('POST', '/v1/discovery/ready'),
            ('POST', '/assets/app.js'),
            ('POST', '/.well-known/hirsel-registry.json'),
            ('GET', '/v1/submit'),
            ('GET', '/v1/discovery/packages'),
            ('PUT', '/v1/submit'),
            ('PATCH', '/mcp'),
            ('OPTIONS', '/'),
            ('PURGE', '/c/' + 'a' * 64 + '.zst'),
        ]
        for method, target in disallowed:
            with self.subTest(method=method, target=target):
                status, hdrs, _ = raw_response(
                    self.origin, target, method=method,
                    length=0 if method in ('POST', 'PUT', 'PATCH') else None,
                )
                self.assertEqual(status, 405)
                self.assertEqual(hdrs.get('cache-control'), 'no-store')
                self.assertEqual(hdrs.get('cloudflare-cdn-cache-control'), 'no-store')

    def test_refuses_stray_and_unexpected_queries(self):
        h = 'a' * 64
        stray_query_targets = [
            f'/c/{h}.zst?x=1',
            f'/c/{h}.zst?',
            f'/e/{h}?x=1',
            '/log/tile/0/000?x=1',
            '/status/tile/entries/000.p/2?x=1',
            '/log/checkpoint?x=1',
            '/log/checkpoint?',
            '/status/checkpoint?x=1',
            '/log/heads/1?x=1',
            '/status/heads/1?x=1',
            '/versions/acme.dev/pkg?x=1',
            '/p/datastar-rocket.js?v=1',
            '/p/register.js?v=1',
            '/assets/app.v1.2.js?v=1',
            '/.well-known/hirsel-registry.json?v=1',
            '/enroll?x=1',
            '/policy?x=1',
            '/?x=1',
            '/s/hirsel.ai?x=1',
            '/s/hirsel.ai/feed.atom?x=1',
            '/mcp?x=1',
            '/v1/discovery/ready?x=1',
            '/search?bogus=1',
            '/search?q=ok&bogus=1',
            '/p/hirsel.ai/std@1?bogus=1',
            '/p/hirsel.ai/std@1?api=2&bogus=1',
            '/p/hirsel.ai/std@1?api',
            '/sitemap.xml?x=1',
        ]
        for target in stray_query_targets:
            with self.subTest(target=target):
                status, hdrs, _ = raw_response(self.origin, target)
                self.assertEqual(status, 400)
                self.assertEqual(hdrs.get('cache-control'), 'no-store')
                self.assertEqual(hdrs.get('cloudflare-cdn-cache-control'), 'no-store')
        self.assertEqual(raw_status(self.origin, '/v1/submit?x=1', method='POST', length=0), 400)
        self.assertEqual(raw_status(self.origin, '/v1/discovery/packages?x=1', method='POST', length=0), 400)

    def test_allows_legitimate_registry_paths(self):
        allowed_cases = [
            ('GET', '/', 503),
            ('GET', '/search', 503),
            ('GET', '/search?q=..', 503),
            ('GET', '/search?tab=code&q=open&page=2&pure=1&authority=Net&depends_on=a&in=b&datastar=%7B%7D', 503),
            ('GET', '/p/hirsel.ai/std@1.0.0', 503),
            ('GET', '/p/hirsel.ai/std@1?api=2&deps=abc&datastar=%7B%7D', 503),
            ('GET', '/p/hirsel.ai/std@1?deps', 503),
            ('GET', '/p/hirsel.ai/std@1?api=2&deps', 503),
            ('GET', '/p/hirsel.ai/std@1/src/lib.hirsel?from=1&files=20', 503),
            ('GET', '/p/hirsel.ai/std@1/dependents?after=x', 503),
            ('GET', '/p/datastar-rocket.js', 503),
            ('GET', '/p/register.js', 503),
            ('GET', '/s/hirsel.ai', 503),
            ('GET', '/s/hirsel.ai/feed.atom', 503),
            ('GET', '/enroll', 503),
            ('GET', '/policy', 503),
            ('GET', '/mcp', 503),
            ('POST', '/mcp', 503),
            ('DELETE', '/mcp', 503),
            ('POST', '/v1/discovery/packages', 503),
            ('GET', '/v1/discovery/ready', 503),
            ('POST', '/v1/submit', 502),
            ('GET', '/log/checkpoint', 502),
            ('GET', '/status/checkpoint', 502),
            ('GET', '/.well-known/hirsel-registry.json', 404),
            ('GET', '/assets/app.v1.2.js', 404),
        ]
        for method, target, expected in allowed_cases:
            with self.subTest(method=method, target=target):
                length = 0 if method == 'POST' else None
                self.assertEqual(raw_status(self.origin, target, method=method, length=length), expected)

    def test_discovery_outage_returns_uncached_unavailable(self):
        status, headers, body = raw_response(self.origin, '/')
        self.assertEqual(status, 503)
        self.assertEqual(headers['cache-control'], 'no-store')
        self.assertIn(b'directory is temporarily unavailable', body)

    def test_discovery_outage_keeps_both_readiness_listeners_unready(self):
        for endpoint, unavailable in ((self.origin, 503), (self.health, 502)):
            status, headers, body = raw_response(endpoint, '/v1/discovery/ready')
            self.assertEqual(status, unavailable)
            self.assertEqual(headers.get('cache-control'), 'no-store')
            self.assertNotEqual(body, b'true')

    def test_liveness_answers_while_discovery_is_down(self):
        status, headers, body = raw_response(self.health, '/healthz')
        self.assertEqual((status, body), (200, b'ok\n'))
        self.assertEqual(headers.get('cache-control'), 'no-store')
        self.assertEqual(raw_status(self.health, '/healthz?x=1'), 400)
        self.assertEqual(raw_status(self.health, '/healthz', method='POST', length=0), 405)

    def test_sitemap_carries_public_canonical_urls(self):
        status, headers, body = raw_response(self.origin, '/sitemap.xml')
        self.assertEqual(status, 200)
        self.assertEqual(headers['content-type'], 'application/xml')
        sitemap = ET.fromstring(body)
        self.assertEqual([item.text for item in sitemap.findall('{*}url/{*}loc')],
                         ['https://pkg.hirsel.ai/', 'https://pkg.hirsel.ai/enroll',
                          'https://pkg.hirsel.ai/policy'])

    def test_submit_budget_is_per_client_and_discovery_has_its_own_budget(self):
        for _ in range(7):
            self.assertEqual(raw_status(self.origin, '/v1/submit', 'POST', 0, '192.0.2.1'), 502)
        # Forged Fly-Client-IP cannot bypass CF-Connecting-IP on the private tunnel socket.
        self.assertEqual(raw_status(self.origin, '/v1/submit', 'POST', 0, '192.0.2.1', '192.0.2.3'), 429)
        self.assertEqual(raw_status(self.origin, '/v1/submit', 'POST', 0, '192.0.2.2'), 502)
        self.assertEqual(raw_status(self.origin, '/v1/discovery/ready', client_ip='192.0.2.1'), 503)

    def test_body_budgets_are_scoped_to_the_route(self):
        for path in ('/mcp', '/v1/discovery/packages'):
            with self.subTest(path=path):
                self.assertEqual(raw_status(self.origin, path, 'POST', 65537), 413)
        self.assertEqual(raw_status(self.origin, '/v1/submit', 'POST', 513 * 1048576 + 1), 413)


class PkgNginxLiveUpstreamTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        assert shutil.which('docker'), 'docker is required to test deploy/nginx.conf'
        cls.tmpdir = tempfile.TemporaryDirectory()
        stub_path = Path(cls.tmpdir.name) / 'stub.conf'
        stub_path.write_text(rendered_nginx(STUB_UPSTREAM_CONF))
        cls.nginx = Path(cls.tmpdir.name) / 'nginx.conf'
        cls.nginx.write_text(rendered_nginx((DEPLOY / 'nginx.conf').read_text()))
        cls.sockdir = tempfile.TemporaryDirectory()
        cls.origin = Path(cls.sockdir.name) / 'origin.sock'
        cls.container = subprocess.check_output(
            [
                'docker', 'run', '--rm', '-d', '--publish', '127.0.0.1::8081',
                '-v', f'{cls.sockdir.name}:/run/registry-tunnel',
                '-v', f'{cls.nginx}:/etc/nginx/nginx.conf:ro',
                NGINX_IMAGE, 'nginx', '-g', 'daemon off;',
            ],
            text=True,
        ).strip()
        cls.upstream = None
        try:
            cls.health = health_address(cls.container)
            cls.upstream = subprocess.check_output(
                [
                    'docker', 'run', '--rm', '-d',
                    f'--network=container:{cls.container}',
                    '-v', f'{stub_path}:/etc/nginx/nginx.conf:ro',
                    NGINX_IMAGE, 'nginx', '-g', 'daemon off;',
                ],
                text=True,
            ).strip()
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                try:
                    if raw_status(cls.origin, '/v1/discovery/ready') == 200:
                        break
                except (OSError, AssertionError):
                    pass
                time.sleep(0.05)
            else:
                raise AssertionError('stub upstream did not become ready')
        except Exception:
            cls._cleanup()
            raise

    @classmethod
    def _cleanup(cls):
        for cid in (getattr(cls, 'upstream', None), getattr(cls, 'container', None)):
            if cid:
                subprocess.run(['docker', 'rm', '-f', cid], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for d in (getattr(cls, 'tmpdir', None), getattr(cls, 'sockdir', None)):
            if d:
                d.cleanup()

    @classmethod
    def tearDownClass(cls):
        cls._cleanup()

    def test_cookie_stripping_on_anonymous_static_routes_and_cache_isolation(self):
        h = 'a' * 64
        static_routes = [
            f'/c/{h}.zst',
            f'/e/{h}',
            '/log/checkpoint',
            '/log/heads/1',
            '/log/tile/0/000',
            '/status/checkpoint',
            '/versions/acme.dev/pkg',
            '/p/datastar-rocket.js',
            '/p/register.js',
            '/enroll',
            '/policy',
        ]
        for path in static_routes:
            with self.subTest(path=path):
                status, hdrs, _ = raw_response(
                    self.origin, path,
                    extra_headers={'Cookie': 'session=secret; hirsel_theme=dark'},
                )
                self.assertEqual(status, 200)
                self.assertEqual(hdrs.get('x-seen-cookie', ''), '', f'Cookie leaked to origin on {path}')

        # Health port also strips Cookie and keeps no-store.
        status, hdrs, _ = raw_response(
            self.health, '/v1/discovery/ready',
            extra_headers={'Cookie': 'session=secret'},
        )
        self.assertEqual(status, 200)
        self.assertEqual(hdrs.get('cache-control'), 'no-store')
        self.assertEqual(hdrs.get('x-seen-cookie', ''), '')

        # Anonymous static 200 keeps upstream Cache-Control.
        status, hdrs, _ = raw_response(self.origin, '/log/checkpoint')
        self.assertEqual(status, 200)
        self.assertEqual(hdrs.get('cache-control'), 'public, max-age=5, must-revalidate')

        # Positional tiles and frames keep CDN-only freshness on Cloudflare-CDN-Cache-Control.
        status, hdrs, _ = raw_response(self.origin, '/log/tile/0/000')
        self.assertEqual(status, 200)
        self.assertEqual(hdrs.get('cache-control'), 'public, max-age=0, must-revalidate')
        self.assertEqual(hdrs.get('cloudflare-cdn-cache-control'), 'public, max-age=31536000, must-revalidate')

        status, hdrs, _ = raw_response(self.origin, f'/c/{h}.zst')
        self.assertEqual(status, 200)
        self.assertEqual(hdrs.get('cache-control'), 'public, max-age=0, must-revalidate')
        self.assertEqual(hdrs.get('cloudflare-cdn-cache-control'), 'public, max-age=31536000, must-revalidate')

        # Authorization forces no-store even when upstream sends public cache-control.
        status, hdrs, _ = raw_response(
            self.origin, '/log/checkpoint',
            extra_headers={'Authorization': 'Bearer tok'},
        )
        self.assertEqual(status, 200)
        self.assertEqual(hdrs.get('cache-control'), 'no-store')
        self.assertEqual(hdrs.get('cloudflare-cdn-cache-control'), 'no-store')

        # Session header forces no-store.
        status, hdrs, _ = raw_response(
            self.origin, '/log/checkpoint',
            extra_headers={'Mcp-Session-Id': 'sess-1'},
        )
        self.assertEqual(status, 200)
        self.assertEqual(hdrs.get('cache-control'), 'no-store')
        self.assertEqual(hdrs.get('cloudflare-cdn-cache-control'), 'no-store')

        # Upstream Set-Cookie forces no-store.
        status, hdrs, _ = raw_response(self.origin, '/e/' + '1' * 64)
        self.assertEqual(status, 200)
        self.assertEqual(hdrs.get('cache-control'), 'no-store')
        self.assertEqual(hdrs.get('cloudflare-cdn-cache-control'), 'no-store')

        # 410 takedown forces no-store even if upstream sets a public TTL.
        status, hdrs, _ = raw_response(self.origin, '/c/410' + '0' * 61 + '.zst')
        self.assertEqual(status, 410)
        self.assertEqual(hdrs.get('cache-control'), 'no-store')
        self.assertEqual(hdrs.get('cloudflare-cdn-cache-control'), 'no-store')

        # Live package documents and a 503 stay no-store even when the origin marks them cacheable.
        for path in ('/p/acme.dev/pkg@1/index.json', '/p/acme.dev/pkg@1/metadata.json',
                     '/p/acme.dev/pkg@1/overview.md', '/p/cacheable-503'):
            with self.subTest(path=path):
                status, hdrs, _ = raw_response(self.origin, path)
                self.assertEqual(status, 503 if path.endswith('503') else 200)
                self.assertEqual(hdrs.get('cache-control'), 'no-store')
                self.assertEqual(hdrs.get('cloudflare-cdn-cache-control'), 'no-store')

        # POST forces no-store even if upstream sets a public TTL.
        status, hdrs, _ = raw_response(self.origin, '/v1/submit', method='POST', length=0, client_ip='192.0.2.90')
        self.assertEqual(status, 200)
        self.assertEqual(hdrs.get('cache-control'), 'no-store')
        self.assertEqual(hdrs.get('cloudflare-cdn-cache-control'), 'no-store')

    def test_rate_limits_cover_root_catchall_discovery_mcp_and_preserve_readiness_and_status(self):
        # Each route class enforces the 20r/s burst=40 visitor ceiling.
        for ip, path in (
            ('192.0.2.31', '/'),
            ('192.0.2.32', '/search'),
            ('192.0.2.33', '/mcp'),
            ('192.0.2.34', '/log/checkpoint'),
        ):
            with self.subTest(path=path):
                seen_429 = False
                for _ in range(50):
                    code = raw_status(self.origin, path, client_ip=ip)
                    if code == 429:
                        seen_429 = True
                        break
                    self.assertEqual(code, 200)
                self.assertTrue(seen_429, f'{path} did not rate-limit burst above 40')
        # Exhausting discovery/origin for a client IP does not block readiness or status checkpoint.
        self.assertEqual(raw_status(self.origin, '/v1/discovery/ready', client_ip='192.0.2.32'), 200)
        self.assertEqual(raw_status(self.origin, '/status/checkpoint', client_ip='192.0.2.34'), 200)


if __name__ == '__main__':
    unittest.main()
