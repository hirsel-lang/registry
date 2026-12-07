import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import sys
import threading
import time
import unittest
from urllib.parse import urlsplit


CANARY = Path(__file__).with_name('canary.py')


class Stub(BaseHTTPRequestHandler):
    delays = {}
    suppressed_no_store = ()

    def do_GET(self):
        path = urlsplit(self.path).path
        delay = self.delays.get(self.path, self.delays.get(path, 0.0))
        if delay:
            time.sleep(delay)
        body = b'true' if path == '/v1/discovery/ready' else b'ok'
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        if path not in self.suppressed_no_store:
            self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class CanaryTest(unittest.TestCase):
    def stub(self, delays=None, suppressed_no_store=()):
        handler = type('Handler', (Stub,), {
            'delays': delays or {},
            'suppressed_no_store': tuple(suppressed_no_store),
        })
        server = ThreadingHTTPServer(('127.0.0.1', 0), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    def canary(self, port, p99_seconds='30'):
        return subprocess.run(
            [sys.executable, CANARY, '--base', f'http://127.0.0.1:{port}',
             '--mode', 'scheduled', '--window-seconds', '0', '--interval', '0',
             '--slow-seconds', '0.8', '--p99-seconds', p99_seconds, '--timeout', '5',
             '--package', 'hirsel.ai/decimal'],
            capture_output=True, text=True, timeout=60,
        )

    def records(self, result):
        return [json.loads(line) for line in result.stdout.splitlines()]

    def test_single_stalled_request_turns_the_window_red(self):
        port = self.stub(delays={'/search': 1.0})
        result = self.canary(port)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        failed = [row for row in self.records(result) if 'reasons' in row]
        self.assertEqual([(row['path'], row['reasons']) for row in failed],
                         [('/search?q=parse', ['slow'])])

    def test_missing_no_store_turns_the_window_red(self):
        port = self.stub(suppressed_no_store=('/v1/discovery/ready',))
        result = self.canary(port)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        failed = [row for row in self.records(result) if 'reasons' in row]
        self.assertEqual([(row['path'], row['reasons']) for row in failed],
                         [('/v1/discovery/ready', ['cache-control'])])

    def test_p99_failure_reports_connection_and_response_timings(self):
        readiness = '/v1/discovery/ready'
        port = self.stub(delays={readiness: 0.4})
        result = self.canary(port, p99_seconds='0.3')
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        records = self.records(result)
        self.assertTrue(any(row.get('reasons') == ['p99'] for row in records))
        timing, = [row for row in records
                   if row.get('probe') == 'p99-outlier' and row['path'] == readiness]
        self.assertEqual(timing['status'], 200)
        self.assertLess(timing['connect_seconds'], timing['headers_seconds'])
        self.assertGreaterEqual(timing['headers_seconds'], 0.4)
        self.assertGreaterEqual(timing['body_seconds'], 0.0)
        self.assertGreaterEqual(
            timing['seconds'],
            timing['connect_seconds'] + timing['headers_seconds'] + timing['body_seconds'],
        )

    def test_fast_responses_with_no_store_are_green(self):
        port = self.stub()
        result = self.canary(port)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        summary = [row for row in self.records(result) if 'window' in row][-1]
        self.assertEqual(summary['failures'], 0)
        self.assertEqual(summary['rounds'], 1)
        self.assertEqual(summary['requests'], 6)


if __name__ == '__main__':
    unittest.main()
