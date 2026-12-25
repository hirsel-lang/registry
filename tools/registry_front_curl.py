#!/usr/bin/env python3
"""Exercise the Registry fixture's restricted Unix origin with curl."""

import argparse
import hashlib
import json
from pathlib import Path
from queue import Empty, Queue
import shutil
import subprocess
import unittest

import registry_front as fixture


class CurlSmoke(fixture.FrontTest):
    def test_curl_unix(self):
        curl = shutil.which('curl')
        self.assertIsNotNone(curl, 'curl is required for the Registry Unix smoke')
        connector = fixture.CLOUDFLARED
        payload = b'curl fixture upload\n'
        expected = b'upload fixture accepted\n'
        upload_digest = hashlib.sha256(payload).hexdigest()
        reports = Queue()
        with self.front(), fixture.upstream('writer', self.ports['writer'], reports):
            result = subprocess.run([
                'sudo', '-n', 'setpriv', f'--reuid={connector}', f'--regid={connector}', '--clear-groups',
                curl, '--disable', '--silent', '--show-error', '--noproxy', '*',
                '--proto', '=http', '--http1.1', '--max-time', '10', '--unix-socket', self.origin,
                '--header', 'CF-Connecting-IP: 192.0.2.1', '--data-binary', '@-', '--output', '-',
                '--write-out', '%{stderr}%{http_version} %{http_code} %{size_download}\n',
                f'http://{fixture.HOST}/v1/submit',
            ], input=payload, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            stderr = result.stderr.decode(errors='replace')
            lines = [line for line in stderr.splitlines() if not line.startswith('sudo: ')]
            self.assertEqual(len(lines), 1, stderr)
            version, status, size = lines[0].split()
            self.assertEqual((version, int(status), int(size)), ('1.1', 200, len(expected)))
            self.assertEqual(result.stdout, expected)
            self.assertEqual(reports.get(timeout=5), ('dispatch', 'writer', 'POST', '/v1/submit'))
            self.assertEqual(reports.get(timeout=5)[0], 'first')
            event, received, received_digest = reports.get(timeout=5)
            self.assertEqual((event, received, received_digest), ('complete', len(payload), upload_digest))
        with self.assertRaises(Empty):
            reports.get_nowait()

        print(json.dumps({
            'protocol': f'HTTP/{version}',
            'status': int(status),
            'bytes': int(size),
            'sha256': hashlib.sha256(result.stdout).hexdigest(),
            'writer_received': {'bytes': received, 'sha256': received_digest},
        }), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--hirsel', type=Path, required=True)
    fixture.HIRSEL = parser.parse_args().hirsel.resolve()
    fixture.isolate()
    suite = unittest.TestSuite([CurlSmoke('test_curl_unix')])
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
