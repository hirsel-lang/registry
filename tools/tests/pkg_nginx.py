#!/usr/bin/env python3
"""Verify deploy/pkg/nginx.conf syntax and dot-segment misrouting refusal.

Runs `nginx -t` and launches a throwaway nginx container with a Unix origin socket (the
nginx version the deploy image's Ubuntu 24.04 `nginx-core` ships),
sending raw HTTP/1.1 request targets (unnormalized by any HTTP client) to verify
that literal and percent-encoded dot-segments are refused with 400 across every
location while legitimate registry routes still reach their configured handlers.
"""

from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
NGINX_CONF = ROOT / 'deploy/pkg/nginx.conf'
NGINX_IMAGE = 'nginx:1.24.0-alpine'


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def wait_socket(origin, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            raw_status(origin, '/')
            return
        except (OSError, AssertionError):
            time.sleep(0.05)
    raise AssertionError(f'nginx did not respond on {origin} within {timeout}s')


def raw_status(endpoint, target, method='GET', length=None, client_ip=None,
               fly_client_ip=None, host='pkg.hirsel.ai'):
    headers = ''
    if length is not None:
        headers += f'Content-Length: {length}\r\n'
    if client_ip is not None:
        headers += f'CF-Connecting-IP: {client_ip}\r\n'
    if fly_client_ip is not None:
        headers += f'Fly-Client-IP: {fly_client_ip}\r\n'
    request = (
        f'{method} {target} HTTP/1.1\r\n'
        f'Host: {host}\r\n'
        'Connection: close\r\n'
        f'{headers}'
        '\r\n'
    ).encode('ascii')
    if isinstance(endpoint, int):
        connection = socket.create_connection(('127.0.0.1', endpoint), timeout=5.0)
    else:
        connection = socket.socket(socket.AF_UNIX)
        connection.settimeout(5.0)
        try:
            connection.connect(str(endpoint))
        except OSError:
            connection.close()
            raise
    with connection as sock:
        sock.sendall(request)
        chunks = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
            if b'\r\n' in data:
                break
    status_line = b''.join(chunks).split(b'\r\n', 1)[0].decode('latin1')
    parts = status_line.split(' ', 2)
    if len(parts) < 2 or not parts[1].isdigit():
        raise AssertionError(f'unexpected status line for {target!r}: {status_line!r}')
    return int(parts[1])


class PkgNginxMisrouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # A skipped run checks nothing; a host without docker fails this gate.
        assert shutil.which('docker'), 'docker is required to test deploy/pkg/nginx.conf'
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.origin = Path(directory.name) / 'origin.sock'
        cls.health = free_port()
        cls.container = subprocess.check_output(
            [
                'docker', 'run', '--rm', '-d',
                '-p', f'127.0.0.1:{cls.health}:8081',
                '-v', f'{directory.name}:/run/registry-tunnel',
                '-v', f'{NGINX_CONF}:/etc/nginx/nginx.conf:ro',
                NGINX_IMAGE, 'nginx', '-g', 'daemon off;',
            ],
            text=True,
        ).strip()
        try:
            wait_socket(cls.origin)
        except Exception:
            subprocess.run(['docker', 'rm', '-f', cls.container], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            raise

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, 'container', None):
            subprocess.run(['docker', 'rm', '-f', cls.container], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def test_nginx_config_syntax_is_valid(self):
        result = subprocess.run(
            [
                'docker', 'run', '--rm',
                '-v', f'{NGINX_CONF}:/etc/nginx/nginx.conf:ro',
                NGINX_IMAGE, 'sh', '-ec', 'mkdir -p /run/registry-tunnel; nginx -t',
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_refuses_dot_segment_and_encoded_misroutes(self):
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
        ]
        for target in refused_targets:
            with self.subTest(target=target):
                self.assertEqual(raw_status(self.origin, target), 400)

    def test_allows_legitimate_registry_paths(self):
        allowed_cases = [
            ('/', 200),
            ('/search', 503),
            ('/search?q=..', 503),
            ('/p/hirsel.ai/std@1.0.0', 503),
            ('/s/hirsel.ai', 503),
            ('/s/hirsel.ai/feed.atom', 503),
            ('/enroll', 503),
            ('/policy', 503),
            ('/mcp', 503),
            ('/v1/discovery/packages', 503),
            ('/v1/submit', 502),
            ('/.well-known/hirsel-registry.json', 404),
            ('/assets/app.v1.2.js', 404),
        ]
        for target, expected in allowed_cases:
            with self.subTest(target=target):
                self.assertEqual(raw_status(self.origin, target), expected)

    def test_submit_budget_is_per_client_and_discovery_has_its_own_budget(self):
        for _ in range(7):
            self.assertEqual(raw_status(self.origin, '/v1/submit', 'POST', 0, '192.0.2.1'), 502)
        self.assertEqual(raw_status(self.origin, '/v1/submit', 'POST', 0, '192.0.2.1', '192.0.2.3'), 429)
        self.assertEqual(raw_status(self.origin, '/v1/submit', 'POST', 0, '192.0.2.2'), 502)
        self.assertEqual(raw_status(self.origin, '/v1/discovery/ready', client_ip='192.0.2.1'), 503)

    def test_body_budgets_are_scoped_to_the_route(self):
        for path in ('/search', '/p/example', '/s/example', '/enroll', '/policy', '/mcp', '/v1/discovery/ready'):
            with self.subTest(path=path):
                self.assertEqual(raw_status(self.origin, path, 'POST', 65537), 413)
        self.assertEqual(raw_status(self.origin, '/log/checkpoint', 'POST', 1048577), 413)
        self.assertEqual(raw_status(self.origin, '/v1/submit', 'POST', 513 * 1048576 + 1), 413)

    def test_only_the_unix_socket_serves_registry_routes(self):
        self.assertEqual(raw_status(self.origin, '/log/checkpoint'), 502)
        self.assertEqual(raw_status(self.health, '/log/checkpoint', client_ip='192.0.2.3'), 404)
        self.assertEqual(raw_status(self.health, '/v1/submit', 'POST', 0, '192.0.2.3'), 404)
        # A connection reaches the readiness upstream even though it is absent in this image.
        self.assertEqual(raw_status(self.health, '/v1/discovery/ready'), 502)


if __name__ == '__main__':
    unittest.main()
