#!/usr/bin/env python3
"""Probe the read-only registry canary host and the live package-manager flow.

A window samples every probe route once per interval for its whole duration.
Post-deploy runs one 30-minute window (60 s interval). Scheduled runs five
60-second windows (5 s interval), or twenty spaced windows with --watch.

Live routes were checked read-only on 2026-12-05: /p/<identity>@1,
/versions/<identity> and /status/checkpoint are the served shapes, and
/versions/<identity> is a cacheable short-TTL route (public, max-age=5), while
/status/checkpoint and /v1/discovery/ready are no-store.
"""

import argparse
from collections import defaultdict, deque
import http.client
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit


# Use an exact release so the post-deploy check can run during the registry's adoption wait.
DEFAULT_PACKAGE = 'hirsel.ai/bitpack@1.0.1'
PACKAGE = re.compile(r'[a-z0-9][a-z0-9.-]*\.[a-z]{2,}/[a-z0-9][a-z0-9_]*(?:@[0-9]+\.[0-9]+\.[0-9]+)?')
SLOW_SECONDS = 5.0
P99_SECONDS = 1.0
P99_WINDOWS = 5
WINDOW_REQUESTS = 60
NO_STORE = ('/v1/discovery/ready', '/status/checkpoint')
LOOPBACK = ('127.0.0.1', '::1', 'localhost')


def base_url(value):
    """Return (scheme, host, port, host_header) for a canary base URL or bare host."""
    if '://' not in value:
        value = 'https://' + value
    parts = urlsplit(value)
    if parts.scheme not in ('http', 'https') or not parts.hostname:
        raise ValueError(f'not an http(s) base URL: {value!r}')
    if parts.path not in ('', '/') or parts.query or parts.fragment:
        raise ValueError(f'expected a bare base URL without a path: {value!r}')
    if parts.username or parts.password:
        raise ValueError('the canary base URL must not carry credentials')
    if parts.scheme == 'http' and parts.hostname not in LOOPBACK:
        raise ValueError('plain http is only allowed for a loopback test stub')
    port = parts.port or (443 if parts.scheme == 'https' else 80)
    host_header = parts.hostname if port in (80, 443) else f'{parts.hostname}:{port}'
    return parts.scheme, parts.hostname, port, host_header


def probes(package):
    return [
        '/',
        '/search?q=parse',
        f'/p/{package}@1',
        f'/versions/{package}',
        '/v1/discovery/ready',
        '/status/checkpoint',
    ]


def read(scheme, host, port, path, timeout):
    """One GET. Fresh connection per request so a stalled route cannot poison the next."""
    started_unix_seconds = time.time()
    started = time.monotonic()
    connect_seconds = headers_seconds = body_seconds = None
    error = None
    status = 0
    headers = {}
    connection = None
    try:
        kind = http.client.HTTPSConnection if scheme == 'https' else http.client.HTTPConnection
        connection = kind(host, port, timeout=timeout)
        connection.connect()
        connected = time.monotonic()
        connect_seconds = connected - started
        connection.request('GET', path, headers={'User-Agent': 'hirsel-registry-canary',
                                                  'Accept': '*/*'})
        response = connection.getresponse()
        headers_received = time.monotonic()
        headers_seconds = headers_received - connected
        status = response.status
        headers = {key.lower(): value for key, value in response.getheaders()}
        response.read()
        body_seconds = time.monotonic() - headers_received
    except (OSError, http.client.HTTPException) as failure:
        error = type(failure).__name__
    finally:
        if connection is not None:
            connection.close()
    return {'path': path, 'status': status, 'seconds': time.monotonic() - started,
            'cache_control': headers.get('cache-control'), 'error': error,
            'started_unix_seconds': started_unix_seconds, 'connect_seconds': connect_seconds,
            'headers_seconds': headers_seconds, 'body_seconds': body_seconds}


def window(args, scheme, host, port, paths):
    """Sample every route until the window closes, then return the window's samples."""
    duration = args.window_seconds
    deadline = time.monotonic() + duration
    rounds = 0
    samples = []
    scheduled = args.mode == 'scheduled'
    while True:
        rounds += 1
        for path in paths:
            sample = read(scheme, host, port, path, args.timeout)
            samples.append(sample)
            if scheduled and request_failures(args, sample):
                return rounds, samples
        remaining = deadline - time.monotonic()
        if scheduled and len(samples) < WINDOW_REQUESTS:
            time.sleep(args.interval)
        elif remaining > 0:
            time.sleep(min(args.interval, remaining))
        else:
            break
    return rounds, samples


def percentile(values, quantile):
    ordered = sorted(values)
    if not ordered:
        return 0.0
    return ordered[max(0, math.ceil(quantile * len(ordered)) - 1)]


def request_failures(args, sample):
    reasons = []
    if sample['status'] != 200:
        reasons.append('status')
    if sample['seconds'] >= args.slow_seconds:
        reasons.append('slow')
    if sample['path'] in NO_STORE and 'no-store' not in (sample['cache_control'] or '').lower():
        reasons.append('cache-control')
    return reasons


def failures(args, samples, history):
    failed = [dict(sample, reasons=reasons) for sample in samples
              if (reasons := request_failures(args, sample))]
    timings = [sample['seconds'] for sample in samples]
    if history is not None:
        history.append(timings)
        timings = [seconds for group in history for seconds in group]
        if len(history) < P99_WINDOWS or len(timings) < P99_WINDOWS * WINDOW_REQUESTS:
            return failed, None
    p99 = percentile(timings, 0.99)
    if p99 >= args.p99_seconds:
        failed.append({'path': 'window', 'status': None, 'seconds': p99,
                       'cache_control': None, 'error': None, 'reasons': ['p99'],
                       'limit': args.p99_seconds})
    return failed, p99


def summarize(number, rounds, samples, failed, p99, history):
    routes = defaultdict(list)
    for sample in samples:
        routes[sample['path']].append(sample['seconds'])
    summary = {
        'window': number, 'rounds': rounds, 'requests': len(samples),
        'p99': round(p99, 4) if p99 is not None else None,
        'slowest': round(max(
            (sample['seconds'] for sample in samples), default=0.0), 4),
        'routes': {path: {'max': round(max(seconds), 4),
                          'p99': round(percentile(seconds, 0.99), 4)}
                   for path, seconds in sorted(routes.items())},
        'failures': len(failed),
    }
    if history is not None:
        summary['p99_requests'] = sum(map(len, history))
    print(json.dumps(summary, separators=(',', ':')), flush=True)


def hirsel(args):
    """Run the 5309 stranger flow with the toolchain the deploy job supplies."""
    if not args.hirsel:
        print(json.dumps({'probe': 'hirsel', 'reason': 'skipped', 'detail': 'no --hirsel'},
                         separators=(',', ':')), flush=True)
        return []
    # Each step runs in its own scratch directory, so a relative path would name nothing.
    toolchain = args.hirsel.resolve()
    if not os.access(toolchain, os.X_OK):
        return [{'probe': 'hirsel', 'reason': 'toolchain', 'detail': f'{toolchain} is not executable'}]
    failed = []
    with tempfile.TemporaryDirectory(prefix='hirsel-canary-') as scratch:
        root = Path(scratch)
        home = root / 'home'
        home.mkdir()
        env = os.environ | {
            'HOME': str(home),
            'XDG_CONFIG_HOME': str(home / 'config'),
            'XDG_DATA_HOME': str(home / 'data'),
            'XDG_CACHE_HOME': str(home / 'cache'),
        }
        store = str(root / 'store')
        steps = [
            ('new', [toolchain, 'new', 'app', '--place'], root),
            ('add', [toolchain, 'add', args.package, '--package-store', store], root / 'app'),
            ('check', [toolchain, 'check', '--package-store', store], root / 'app'),
        ]
        for name, command, cwd in steps:
            try:
                completed = subprocess.run(command, cwd=cwd, env=env, text=True,
                                           capture_output=True)
            except OSError as error:
                failed.append({'probe': f'hirsel {name}', 'reason': 'exec',
                               'detail': type(error).__name__})
                break
            if completed.returncode != 0:
                detail = (completed.stderr or completed.stdout).strip().splitlines()
                failed.append({'probe': f'hirsel {name}', 'reason': 'exit',
                               'status': completed.returncode,
                               'detail': detail[-1] if detail else ''})
                break
            print(json.dumps({'probe': f'hirsel {name}', 'status': completed.returncode,
                              'seconds': None}, separators=(',', ':')), flush=True)
    return failed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', help='canary base URL, e.g. https://<CANARY_HOST>')
    parser.add_argument('--mode', choices=('post-deploy', 'scheduled'), default='scheduled')
    parser.add_argument('--watch', action='store_true',
                        help='run 20 scheduled windows with 14 minutes between windows')
    parser.add_argument('--window-seconds', type=float,
                        help='sampling window length (default: 1800 post-deploy, 60 scheduled)')
    parser.add_argument('--interval', type=float,
                        help='seconds between probe rounds (default: 60 post-deploy, 5 scheduled)')
    parser.add_argument('--slow-seconds', type=float, default=SLOW_SECONDS,
                        help='per-request ceiling (default 5)')
    parser.add_argument('--p99-seconds', type=float, default=P99_SECONDS,
                        help='p99 ceiling (default 1)')
    parser.add_argument('--timeout', type=float, default=15.0,
                        help='socket timeout per request (default 15)')
    parser.add_argument('--package', default=DEFAULT_PACKAGE,
                        help=f'package identity with an optional exact version (default {DEFAULT_PACKAGE})')
    parser.add_argument('--hirsel', type=Path,
                        help='released toolchain binary for the 5309 flow')
    args = parser.parse_args()

    if args.watch and args.mode != 'scheduled':
        parser.error('--watch requires scheduled mode')
    if args.window_seconds is None:
        args.window_seconds = 1800.0 if args.mode == 'post-deploy' else 60.0
    if args.interval is None:
        args.interval = 60.0 if args.mode == 'post-deploy' else 5.0
    if args.window_seconds < 0 or args.interval < 0:
        parser.error('--window-seconds and --interval must be non-negative')
    if args.slow_seconds <= 0 or args.p99_seconds <= 0 or args.timeout <= 0:
        parser.error('timing limits must be positive')
    if args.timeout <= args.slow_seconds:
        parser.error('--timeout must exceed --slow-seconds so a stall is measured, not cut short')
    if not PACKAGE.fullmatch(args.package):
        parser.error('--package must be a registry identity such as hirsel.ai/json_value@1.0.4')
    package = args.package.split('@', 1)[0]

    base = args.base or os.environ.get('CANARY_HOST')
    if not base:
        parser.error('pass --base or set CANARY_HOST')
    try:
        scheme, host, port, host_header = base_url(base)
    except ValueError as error:
        parser.error(str(error))

    print(json.dumps({'base': f'{scheme}://{host_header}', 'mode': args.mode,
                      'window_seconds': args.window_seconds, 'interval': args.interval,
                      'slow_seconds': args.slow_seconds, 'p99_seconds': args.p99_seconds,
                      'package': args.package}, separators=(',', ':')), flush=True)

    scheduled = args.mode == 'scheduled'
    windows = 20 if args.watch else P99_WINDOWS if scheduled else 1
    history = deque(maxlen=P99_WINDOWS) if scheduled else None
    for number in range(1, windows + 1):
        if number > 1 and args.watch:
            time.sleep(840)
        rounds, samples = window(args, scheme, host, port, probes(package))
        failed, p99 = failures(args, samples, history)
        for failure in failed:
            print(json.dumps(failure, separators=(',', ':')), flush=True)
        if scheduled or p99 >= args.p99_seconds:
            for sample in samples:
                if sample['seconds'] >= args.p99_seconds:
                    timing = dict(sample, probe='p99-outlier')
                    print(json.dumps(timing, separators=(',', ':')), flush=True)
        summarize(number, rounds, samples, failed, p99, history)
        if failed:
            return 1
        failed = hirsel(args)
        for failure in failed:
            print(json.dumps(failure, separators=(',', ':')), flush=True)
        if failed:
            return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
