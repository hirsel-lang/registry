#!/usr/bin/env python3
"""Exercise the built Registry front over its Unix origin and TCP readiness listeners."""

import argparse
import contextlib
import gzip
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import itertools
import json
import os
from pathlib import Path
from queue import Empty, Queue
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / 'deploy'
sys.path.insert(0, str(DEPLOY))
import registry_config

CLOUDFLARED = 11003
DISCOVERY = 11002

HOST = 'pkg.hirsel.ai'
HOME = b'<!doctype html><title>Registry</title>' * 32
ADDRESSES = itertools.count(1)


def connect(endpoint):
    if isinstance(endpoint, tuple):
        return socket.create_connection(endpoint, timeout=5)
    sock = socket.socket(socket.AF_UNIX)
    try:
        sock.settimeout(5)
        sock.connect(str(endpoint))
    except BaseException:
        sock.close()
        raise
    return sock


def raw_response(endpoint, target, method='GET', length=None, client_ip=None,
                 fly_client_ip=None, host=HOST, extra_headers=None, body=b''):
    headers = {'Host': host, 'Connection': 'close'}
    if length is not None or body:
        headers['Content-Length'] = str(length if length is not None else len(body))
    if not isinstance(endpoint, tuple) and client_ip is None:
        address = next(ADDRESSES)
        client_ip = f'198.18.{address // 254}.{address % 254 + 1}'
    if client_ip:
        headers['CF-Connecting-IP'] = client_ip
    if fly_client_ip is not None:
        headers['Fly-Client-IP'] = fly_client_ip
    headers.update(extra_headers or {})
    fields = ''.join(f'{name}: {value}\r\n' for name, value in headers.items())
    request = f'{method} {target} HTTP/1.1\r\n{fields}\r\n'.encode() + body
    with connect(endpoint) as wire:
        wire.sendall(request)
        with http.client.HTTPResponse(wire, method=method) as response:
            response.begin()
            return response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()


def raw_status(*args, **kwargs):
    return raw_response(*args, **kwargs)[0]


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


class Upstream(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *_):
        pass

    def parse_request(self):
        accepted = super().parse_request()
        if accepted and self.server.upload_reports is not None:
            self.connection.settimeout(5)
            self.server.upload_reports.put(('dispatch', self.server.role, self.command, self.path))
        return accepted

    def observe_upload(self):
        reports = self.server.upload_reports
        digest = hashlib.sha256()
        received = 0
        chunked = self.headers.get('Transfer-Encoding') == 'chunked'
        size = 0 if chunked else int(self.headers.get('Content-Length', '0'))
        while True:
            if chunked:
                line = self.rfile.readline(16)
                if not line.endswith(b'\r\n'):
                    raise ValueError('incomplete fixture chunk line')
                size = int(line[:-2], 16)
            if size == 0:
                if chunked and self.rfile.read(2) != b'\r\n':
                    raise ValueError('incomplete fixture chunk trailer')
                break
            if received + size > 64:
                raise ValueError('test upload exceeds its fixture bound')
            while size:
                block = self.rfile.read(min(7, size))
                if not block:
                    raise ValueError('incomplete fixture upload')
                digest.update(block)
                if received == 0:
                    reports.put(('first', block))
                received += len(block)
                size -= len(block)
            if chunked and self.rfile.read(2) != b'\r\n':
                raise ValueError('incomplete fixture chunk terminator')
        reports.put(('complete', received, digest.hexdigest()))
        self.send_reply(200, b'upload fixture accepted\n', 'text/plain', 'no-store')

    def handle_expect_100(self):
        if self.headers.get('Content-Length') == str(513 * 1048576):
            self.send_reply(409, b'cap accepted at the front', 'text/plain', 'no-store')
            return False
        return super().handle_expect_100()

    def send_reply(self, status, body, media, cache):
        self.send_response(status)
        self.send_header('Content-Type', media)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', cache)
        self.send_header('Connection', 'close')
        for field in ('Cookie', 'CF-Connecting-IP', 'Fly-Client-IP', 'X-Real-IP', 'X-Forwarded-For'):
            if field in self.headers:
                self.send_header(f'X-Seen-{field}', self.headers[field])
        if self.path == '/e/' + '1' * 64:
            self.send_header('Set-Cookie', 'sid=fixture')
        if self.path == '/log/checkpoint':
            self.send_header('ETag', '"cp1"')
        if self.server.upload_reports is not None and self.path == '/v1/submit':
            self.send_header('X-Fixture-Result', 'first')
            self.send_header('X-Fixture-Result', 'second')
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)
        self.close_connection = True

    def route(self):
        role = self.server.role
        if role == 'discovery':
            media = 'text/html' if self.path in ('/', '/search') else 'application/json'
            body = {'/': HOME, '/v1/discovery/ready': b'true'}.get(self.path, self.path.encode())
            self.send_reply(200, body, media, 'no-store')
            return
        if role == 'mcp':
            if self.command == 'GET':
                self.send_response(200)
                self.send_header('Content-Type', 'text/event-stream')
                self.send_header('Cache-Control', 'no-store')
                self.send_header('Transfer-Encoding', 'chunked')
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(b'd\r\ndata: ready\n\n\r\n0\r\n\r\n')
                self.close_connection = True
            else:
                self.send_reply(200, b'mcp-ok', 'application/json', 'no-store')
            return
        status = 200
        cache = 'public, max-age=31536000, immutable'
        body = b'writer-ok'
        if self.path == '/log/checkpoint':
            body, cache = b'log-cp\n', 'public, max-age=5, must-revalidate'
        elif self.path.endswith(('/index.json', '/metadata.json', '/overview.md')):
            body, cache = b'doc', 'public, max-age=5, stale-while-revalidate=30'
        elif self.path == '/cacheable-503':
            status, body, cache = 503, b'busy', 'public, max-age=5, stale-while-revalidate=30'
        elif self.path == '/status/checkpoint':
            body, cache = b'status-cp\n', 'no-store'
        elif self.path.startswith('/c/410'):
            status, body = 410, b'["takedown"]'
        elif self.path.startswith('/c/'):
            cache = 'public, max-age=0, must-revalidate, s-maxage=31536000'
            body = b'frame-ok'
        elif self.path == '/v1/submit':
            if self.server.upload_reports is not None:
                self.observe_upload()
                return
            body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
        self.send_reply(status, body, 'text/plain', cache)

    do_GET = route
    do_HEAD = route
    do_POST = route
    do_DELETE = route


@contextlib.contextmanager
def upstream(role, port, upload_reports=None):
    with ThreadingHTTPServer(('127.0.0.1', port), Upstream) as server:
        server.role = role
        server.upload_reports = upload_reports
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield
        finally:
            server.shutdown()
            thread.join()


class FrontTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scratch = tempfile.TemporaryDirectory()
        cls.addClassCleanup(scratch.cleanup)
        cls.work = Path(scratch.name)
        cls.work.chmod(0o711)
        cls.tunnel = cls.work / 'tunnel'
        cls.tunnel.mkdir()
        subprocess.run(['sudo', '-n', 'chown', f'{os.getuid()}:{CLOUDFLARED}', cls.tunnel],
                       check=True)
        subprocess.run(['sudo', '-n', 'chmod', '2710', cls.tunnel], check=True)
        cls.origin = cls.tunnel / 'origin.sock'
        cls.health = ('127.0.0.1', free_port())
        controls = registry_config.read(DEPLOY / 'config')
        ports = {role: free_port() for role in ('writer', 'mcp', 'discovery')}
        controls['writer_port'], controls['mcp_port'], controls['json_port'] = ports.values()
        cls.ports = ports
        cls.config = cls.work / 'config'
        registry_config.write_front(cls.config, controls)
        conf = cls.config / 'front.json'
        conf.write_text(json.dumps({**json.loads(conf.read_text()), 'ready_port': cls.health[1]}))
        accepts = f'Listen 127.0.0.1/32 {cls.health[1]}-{cls.health[1]};Listen ::/0 {cls.health[1]}-{cls.health[1]};Listen 0.0.0.0/0 {cls.health[1]}-{cls.health[1]}'
        connects = ';'.join(f'Connect 127.0.0.1/32 {p}-{p}' for p in ports.values())
        cls.executable = cls.work / 'registry_front'
        subprocess.run([
            HIRSEL, 'build', str(ROOT), '--frozen', '--package-store', str(ROOT / 'core/vendor'),
            '--entry', 'hirsel.ai/registry@1/front/main', '--set', 'build.root_limit=2147483648',
            '--grant', 'Stderr', '--grant', 'Clock', '--grant', 'Tasks',
            '--grant', f'ReadOnlyDir={cls.config}', '--grant', f'ReadOnlyDir={DEPLOY / "assets"}',
            '--grant', f'Net=UnixRoot tunnel {cls.tunnel};UnixListen tunnel origin.sock;{accepts};{connects}',
            '--output', cls.executable,
        ], check=True)

    @contextlib.contextmanager
    def front(self):
        with (self.work / 'front.log').open('w+') as log:
            proc = subprocess.Popen([HIRSEL, 'launcher', 'run', self.executable],
                                    stderr=log, umask=0o007, start_new_session=True)
            try:
                end = time.monotonic() + 10
                while not self.origin.exists() and proc.poll() is None and time.monotonic() < end:
                    time.sleep(.025)
                if not self.origin.exists() or proc.poll() is not None:
                    log.seek(0)
                    self.fail(f'Registry front failed to start: {log.read()}')
                yield
            except BaseException:
                log.seek(0)
                print(log.read(), file=sys.stderr)
                raise
            finally:
                if proc.poll() is None:
                    name = Path(f'/proc/{proc.pid}/comm').read_text().strip()
                    self.assertIn(name, ('hirsel', 'registry_front'))
                    os.killpg(proc.pid, signal.SIGTERM)
                    proc.wait(timeout=10)
                deadline = time.monotonic() + 5
                while True:
                    try:
                        with connect(self.origin):
                            pass
                    except (FileNotFoundError, ConnectionRefusedError):
                        break
                    if time.monotonic() >= deadline:
                        self.fail('the front process group kept its origin listener')
                    time.sleep(.025)
                # The fixture has already confirmed that no listener survived.
                if self.origin.exists():
                    info = self.origin.lstat()
                    self.assertTrue(stat.S_ISSOCK(info.st_mode))
                    self.assertEqual((info.st_uid, info.st_gid), (os.getuid(), CLOUDFLARED))
                    self.origin.unlink()

    def assert_origin_permissions(self):
        for uid, expected in ((CLOUDFLARED, 0), (DISCOVERY, 13)):
            check = subprocess.run([
                'sudo', '-n', 'setpriv', f'--reuid={uid}', f'--regid={uid}', '--clear-groups',
                sys.executable, '-c',
                'import errno, socket, sys\n'
                'sock = socket.socket(socket.AF_UNIX)\n'
                'try: sock.connect(sys.argv[1])\n'
                'except PermissionError: sys.exit(errno.EACCES)\n',
                self.origin,
            ], capture_output=True)
            self.assertEqual(check.returncode, expected, check.stderr.decode())

    def assert_outage(self):
        for method in ('GET', 'HEAD'):
            status, headers, body = raw_response(self.origin, '/', method)
            self.assertEqual(status, 503)
            self.assertEqual(headers['cache-control'], 'no-store')
            self.assertRegex(headers['retry-after'], r'^[1-9][0-9]*$')
            self.assertEqual(body, b'' if method == 'HEAD' else
                             b'The package directory is temporarily unavailable.\n')
        self.assertEqual(raw_status(self.origin, '/v1/discovery/ready'), 503)
        self.assertEqual(raw_status(self.health, '/v1/discovery/ready'), 503)
        self.edge_root(503)

    def edge_root(self, expected):
        subprocess.run(['node', ROOT / 'tools/edge-origin.mjs', self.origin, str(expected)],
                       check=True)

    def test_outage_restart_assets_and_dispatch(self):
        with self.front():
            self.assert_origin_permissions()
            self.assert_outage()
            with upstream('discovery', self.ports['discovery']):
                self.assertEqual(raw_status(self.origin, '/v1/discovery/ready'), 200)
                self.assertEqual(raw_status(self.health, '/v1/discovery/ready',
                                            client_ip='invalid'), 200)
                self.assertEqual(raw_response(self.origin, '/')[2], HOME)
                self.assertEqual(raw_response(self.origin, '/', 'HEAD')[2], b'')
                self.edge_root(200)
                status, fields, compressed = raw_response(
                    self.origin, '/', extra_headers={'Accept-Encoding': 'gzip'})
                self.assertEqual(status, 200)
                self.assertEqual(fields['content-encoding'], 'gzip')
                self.assertIn('Accept-Encoding', fields['vary'])
                self.assertEqual(gzip.decompress(compressed), HOME)
                self.assertNotIn('content-encoding', raw_response(self.origin, '/',
                    extra_headers={'Accept-Encoding': 'gzip;q=0'})[1])
                for path in ('/index.json?limit=1&after=cursor',
                             '/p/hirsel.ai/pkg@1/1.0.0/metadata.json',
                             '/p/hirsel.ai/pkg@1/1.0.0/overview.md'):
                    status, headers, body = raw_response(self.origin, path)
                    self.assertEqual((status, body), (200, path.encode()))
                    self.assertEqual(headers['cache-control'], 'no-store')
            self.assert_outage()
            with upstream('discovery', self.ports['discovery']):
                self.edge_root(200)
                self.assertEqual(raw_status(self.origin, '/v1/discovery/ready'), 200)

            for path, mime in (('/assets/favicon.svg', 'image/svg+xml'),
                               ('/assets/fonts/inter-latin.woff2', 'font/woff2')):
                status, headers, body = raw_response(self.origin, path)
                self.assertEqual(status, 200)
                self.assertEqual(headers['content-type'], mime)
                self.assertEqual(headers['x-content-type-options'], 'nosniff')
                self.assertEqual(body, (DEPLOY / path.removeprefix('/')).read_bytes())
            status, headers, enrollment = raw_response(self.origin, '/.well-known/hirsel-registry.json')
            self.assertEqual(status, 200)
            self.assertEqual(headers['content-type'], 'application/json')
            self.assertEqual(enrollment, (self.config / 'enrollment.json').read_bytes())

            with upstream('mcp', self.ports['mcp']):
                self.assertEqual(raw_response(self.origin, '/mcp')[2], b'data: ready\n\n')
                self.assertEqual(raw_response(self.origin, '/mcp', 'DELETE')[2], b'mcp-ok')

        with self.front():
            self.assertEqual(raw_status(self.origin, '/.well-known/hirsel-registry.json'), 200)

    def test_staging_response_receipts(self):
        manifest = self.config / 'front.json'
        original = manifest.read_text()
        manifest.write_text(json.dumps({**json.loads(original), 'qualification': True}))
        try:
            with self.front(), upstream('discovery', self.ports['discovery']), \
                    upstream('mcp', self.ports['mcp']):
                expected = []
                paths = ['/', '/assets/favicon.svg', '/.well-known/hirsel-registry.json', '/mcp']
                for index, path in enumerate(paths):
                    request_id = f'fixture-{index}'
                    status, _, body = raw_response(self.origin, path, extra_headers={
                        'CF-Ray': 'a000d-FRA', 'X-Hirsel-Qualification-Id': request_id,
                        'Accept-Encoding': 'gzip',
                    })
                    self.assertEqual(status, 200)
                    expected.append({'ray': 'a000d-FRA', 'id': request_id, 'status': 200,
                                     'bytes': None if path == '/mcp' else len(body)})
            actual = [json.loads(line) for line in (self.work / 'front.log').read_text().splitlines()
                      if line.startswith('{')]
            self.assertEqual(actual, expected)
        finally:
            manifest.write_text(original)

    def read_finite_reply_head(self, reader, status):
        self.assertEqual(reader.readline(64).split(maxsplit=2)[:2],
                         [b'HTTP/1.1', str(status).encode()])
        return http.client.parse_headers(reader)

    def test_finite_unix_uploads(self):
        # nginx-tests b588d2053a92475b8c2379429d531dbbbb443c43:
        # http_expect_100_continue.t (expect 100 continue),
        # proxy_request_buffering.t (body in two buffers),
        # proxy_request_buffering_chunked.t (no preread and chunks),
        # http_header_buffers.t (long header and request line), http_host.t (virtual host),
        # http_keepalive.t (keepalive request).
        reports = Queue()
        first, rest = b'a\x00bcdef', b'\xffxyz\r\n'
        body = first + rest
        expected = ('complete', len(body), hashlib.sha256(body).hexdigest())
        cases = ('fixed-whole', 'fixed-paused', 'chunked-whole', 'chunked-paused')
        completed = []
        with self.front(), upstream('writer', self.ports['writer'], reports):
            for i, case in enumerate(cases, 1):
                with self.subTest(case=case), connect(self.origin) as wire:
                    chunked = case.startswith('chunked')
                    paused = case.endswith('paused')
                    framing = 'Transfer-Encoding: chunked' if chunked else f'Content-Length: {len(body)}'
                    expect = 'Expect: 100-continue\r\n' if paused else ''
                    head = (f'POST /v1/submit HTTP/1.1\r\nHost: {HOST}\r\n'
                            f'CF-Connecting-IP: 198.18.30.{i}\r\nConnection: close\r\n'
                            f'{framing}\r\n{expect}\r\n').encode()
                    start = b'7\r\n' + first + b'\r\n' if chunked else first
                    end = b'6\r\n' + rest + b'\r\n0\r\n\r\n' if chunked else rest
                    if paused:
                        wire.sendall(head[:19])
                        wire.sendall(head[19:])
                        # Read only the interim response before making any body available.
                        with wire.makefile('rb', buffering=0) as reader:
                            self.assertEqual(reader.readline(64), b'HTTP/1.1 100 Continue\r\n')
                            self.assertEqual(reader.readline(2), b'\r\n')
                        wire.sendall(start)
                    else:
                        wire.sendall(head + start + end)
                    self.assertEqual(reports.get(timeout=5), ('dispatch', 'writer', 'POST', '/v1/submit'))
                    self.assertEqual(reports.get(timeout=5), ('first', first))
                    if paused:
                        wire.sendall(end)
                    self.assertEqual(reports.get(timeout=5), expected)
                    with wire.makefile('rb') as reader:
                        fields = self.read_finite_reply_head(reader, 200)
                        self.assertEqual(fields.get_all('X-Fixture-Result'), ['first', 'second'])
                        reply = b'upload fixture accepted\n'
                        self.assertEqual(fields.get_all('Content-Length'), [str(len(reply))])
                        self.assertEqual(reader.read(64), reply)
                    completed.append(case)
            refusals = (
                ('pre-body-refusal', '/v1/submit', 413, {'method': 'POST', 'length': 513 * 1048576 + 1}),
                ('host-policy', '/log/checkpoint', 421, {'host': 'other.example'}),
                ('head-bound', '/log/checkpoint', 431, {'extra_headers': {'X-Fixture': 'a' * 32768}}),
                ('target-bound', '/' + 'a' * 32768, 414, {}),
            )
            for i, (case, target, status, options) in enumerate(refusals, 5):
                with self.subTest(case=case):
                    actual, _, response = raw_response(self.origin, target, client_ip=f'198.18.30.{i}',
                                                       **options)
                    self.assertEqual((actual, response), (status, b''))
                    with self.assertRaises(Empty):
                        reports.get_nowait()
                    completed.append(case)
            # After the refusal, an ordinary connection still dispatches and shuts down
            # cleanly. The writer route sees both requests on one client connection.
            with connect(self.origin) as wire, wire.makefile('rb') as reader:
                for connection in ('keep-alive', 'close'):
                    wire.sendall((f'GET /log/checkpoint HTTP/1.1\r\nHost: {HOST}\r\n'
                                  f'CF-Connecting-IP: 198.18.30.5\r\n'
                                  f'Connection: {connection}\r\n\r\n').encode())
                    fields = self.read_finite_reply_head(reader, 200)
                    if connection == 'close':
                        self.assertEqual(fields.get_all('Connection'), ['close'])
                    else:
                        self.assertIn(fields.get_all('Connection'), (None, ['keep-alive']))
                    self.assertEqual(fields.get_all('Content-Length'), ['7'])
                    self.assertEqual(reader.read(7), b'log-cp\n')
                    self.assertEqual(reports.get(timeout=5),
                                     ('dispatch', 'writer', 'GET', '/log/checkpoint'))
                    completed.append(connection)
                self.assertEqual(reader.read(1), b'')
        with self.assertRaises(Empty):
            reports.get_nowait()
        self.assertEqual(completed, [*cases, 'pre-body-refusal', 'host-policy', 'head-bound',
                                     'target-bound', 'keep-alive', 'close'])

    def test_admission_cache_and_upload(self):
        with self.front(), upstream('writer', self.ports['writer']):
            self.assertEqual(raw_status(self.origin, '/log/checkpoint', host='other.example'), 421)
            self.assertEqual(raw_status(self.origin, '/', client_ip=''), 400)
            self.assertEqual(raw_status(self.origin, '/', client_ip='192.0.2.1, 192.0.2.2'), 400)
            self.assertEqual(raw_status(self.origin, '/', client_ip='192.0.2.1',
                extra_headers={'cf-connecting-ip': '192.0.2.2'}), 400)
            self.assertEqual(raw_status(self.health, '/log/checkpoint'), 404)
            # Front liveness answers on the health port without asking Discovery.
            status, fields, response = raw_response(self.health, '/healthz')
            self.assertEqual((status, response), (200, b'ok\n'))
            self.assertEqual(fields['cache-control'], 'no-store')
            self.assertEqual(raw_status(self.health, '/healthz?x=1'), 400)
            self.assertEqual(raw_status(self.health, '/healthz', 'POST', length=0), 405)
            self.assertEqual(raw_status(self.origin, '/v1/submit'), 405)
            self.assertEqual(raw_status(self.origin, '/v1/discovery/packages'), 405)
            self.assertEqual(raw_status(self.origin, '/v1/discovery/extra/path', 'POST'), 404)
            for path in ('/p/../log/checkpoint', '/p//a', '/p/a/', '/p/%61',
                         '/log/checkpoint?x', '/index.json?surprise=1'):
                self.assertEqual(raw_status(self.origin, path), 400, path)
            status, headers, response = raw_response(self.origin, '/log/checkpoint',
                extra_headers={'Cookie': 'secret', 'X-Real-IP': '192.0.2.1',
                               'X-Forwarded-For': '192.0.2.2', 'Fly-Client-IP': '192.0.2.3'})
            self.assertEqual((status, response), (200, b'log-cp\n'))
            self.assertFalse(any(key.startswith('x-seen-') for key in headers))
            self.assertEqual(headers['cache-control'], 'public, max-age=5, must-revalidate')
            for path in ('/c/' + 'a' * 64 + '.zst', '/log/tile/0/000'):
                _, fields, _ = raw_response(self.origin, path)
                self.assertEqual(fields['cache-control'], 'public, max-age=0, must-revalidate')
                self.assertEqual(fields['cloudflare-cdn-cache-control'],
                                 'public, max-age=31536000, must-revalidate')
            for path, extras, expected in (('/e/' + '1' * 64, {}, 200),
                    ('/c/410' + '0' * 61 + '.zst', {}, 410),
                    ('/log/checkpoint', {'Authorization': 'Bearer fixture'}, 200),
                    ('/log/checkpoint', {'Mcp-Session-Id': 'fixture'}, 200),
                    # Live package documents and a 503 stay no-store even when marked cacheable.
                    ('/w/a/index.json', {}, 200), ('/w/a/metadata.json', {}, 200),
                    ('/w/a/overview.md', {}, 200), ('/cacheable-503', {}, 503)):
                status, fields, _ = raw_response(self.origin, path, extra_headers=extras)
                self.assertEqual(status, expected)
                self.assertEqual(fields['cache-control'], 'no-store')
                self.assertEqual(fields['cloudflare-cdn-cache-control'], 'no-store')
            # Docs resolve on the writer, not through Discovery's generated overviews.
            docs = '/p/hirsel.ai/pkg@1/1.0.0/README.md'
            status, fields, response = raw_response(self.origin, docs)
            self.assertEqual((status, response), (200, b'writer-ok'))
            self.assertEqual(fields['cache-control'], 'no-store')
            self.assertEqual(fields['cloudflare-cdn-cache-control'], 'no-store')
            self.assertEqual(raw_status(self.origin, docs + '?preview=1'), 400)
            self.assertEqual(raw_status(self.origin, docs, 'POST', length=0), 405)
            for route, limit in (('/mcp', 65536), ('/v1/discovery/packages', 65536),
                                 ('/v1/submit', 513 * 1048576)):
                self.assertEqual(raw_status(self.origin, route, 'POST', length=limit + 1), 413)
            self.assertEqual(raw_status(self.origin, '/v1/submit', 'POST',
                                        length=513 * 1048576), 409)
            with contextlib.ExitStack() as uploads:
                held = []
                for address in ('192.0.2.31', '192.0.2.31', '192.0.2.32', '192.0.2.33'):
                    wire = uploads.enter_context(connect(self.origin))
                    reader = uploads.enter_context(wire.makefile('rb'))
                    wire.sendall((
                        'POST /v1/submit HTTP/1.1\r\n'
                        f'Host: {HOST}\r\n'
                        f'CF-Connecting-IP: {address}\r\n'
                        'Expect: 100-continue\r\nContent-Length: 1\r\nConnection: close\r\n\r\n'
                    ).encode())
                    self.assertRegex(reader.readline(), br'^HTTP/1.1 100 ')
                    self.assertEqual(reader.readline(), b'\r\n')
                    held.append((wire, reader))
                    if len(held) == 2:
                        self.assertEqual(raw_status(self.origin, '/v1/submit', 'POST',
                                                   client_ip=address), 429)
                self.assertEqual(raw_status(self.origin, '/v1/submit', 'POST',
                                            client_ip='192.0.2.34'), 429)
                for wire, reader in held:
                    wire.sendall(b'x')
                    self.assertRegex(reader.readline(), br'^HTTP/1.1 200 ')
                    self.assertTrue(reader.read().endswith(b'\r\n\r\nx'))
            self.assertEqual(raw_status(self.origin, '/v1/submit', 'POST',
                                        client_ip='192.0.2.34'), 200)

            for _ in range(7):
                status, fields, response = raw_response(self.origin, '/v1/submit', 'POST',
                    client_ip='192.0.2.1', body=b'fixture upload')
                self.assertEqual((status, response), (200, b'fixture upload'))
                self.assertEqual(fields['cache-control'], 'no-store')
            self.assertEqual(raw_status(self.origin, '/v1/submit', 'POST', client_ip='192.0.2.1',
                                        fly_client_ip='192.0.2.88'), 429)
            self.assertEqual(raw_status(self.origin, '/v1/submit', 'POST', client_ip='192.0.2.2'), 200)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--hirsel', required=True, type=lambda s: Path(s).resolve())
    args, unittest_args = parser.parse_known_args()
    HIRSEL = args.hirsel
    unittest.main(argv=[sys.argv[0], *unittest_args])
