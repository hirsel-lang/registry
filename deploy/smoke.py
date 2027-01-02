#!/usr/bin/env python3
"""End-to-end package-deployment smoke gate for pkg.hirsel.ai.

Verifies:
1. Live transparency log checkpoint is non-empty (size > 0) and status/readiness are 200.
2. Discovery search indexes core ecosystem packages and /versions/<pkg> returns 200.
3. A clean stranger consumer (fresh HOME/XDG cache) can `hirsel add` core packages,
   `hirsel build --frozen`, and execute a program calling into regex, csv, collections
   (lru), bigint, markdown, and math.
"""

import argparse
import http.client
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit


CORE_PACKAGES = (
    'hirsel.ai/bitpack@1',
    'hirsel.ai/unicode@1',
    'hirsel.ai/regex@2',
    'hirsel.ai/csv@1',
    'hirsel.ai/collections@1',
    'hirsel.ai/markdown@1',
    'hirsel.ai/bigint@1',
    'hirsel.ai/math@1',
)

CONSUMER_MANIFEST = """pkg_v1.Package(
    name: "local/pkg_smoke",
    version: "1.0.0",
    min_hirsel: "0.7.0",
    sources: [("main.hirsel", "main")],
    dependencies: [("std", Toolchain(package: "std", major: 1, authority: []))],
    program: Some(Program(grants: Some([Stdout]))),
)
"""

CONSUMER_MAIN = """pub fn main(out: Stdout) -> Result[(), WriteError] {
    let re = result.unwrap(regex.new("[a-z]+[0-9]+@[a-z]+\\\\.(?:com|org|net)"))
    let mut rc = regex.cache(re)
    let matched = option.unwrap(regex.find(re, mut rc, "hi bob42@example.org ok", 0))

    let d = csv.Dialect(delimiter: b',', crlf: false)
    let rows = result.unwrap(csv.rows(b"k,v\\na,\\"1,2\\"\\n", d, csv.default_limits()))
    let csv_val = rows[1].cells[1].value

    let mut lru: collections.lru.Lru[u32, u32] = collections.lru.with_capacity(2)
    let _ = collections.lru.put(mut lru, 7u32, 99u32)
    let lru_val = match option.copied(collections.lru.get(mut lru, 7u32)) {
        Some(v) => v,
        None => 0u32,
    }

    let prod = bigint.biguint.mul(bigint.biguint.from_u64(1000000000), bigint.biguint.from_u64(1000000000))
    let big_str = bigint.biguint.to_decimal(prod)

    let mut html_out: Bytes = list.new()
    let budget = markdown.ParseBudget(source_bytes: 4096, work_items: 4096, nesting: 64)
    result.unwrap(markdown.html(mut html_out, "# hi", markdown.CommonMark, budget, markdown.Omit))
    let md_str = option.unwrap(string.view_utf8(html_out))

    let dot = math.vec2.dot(math.vec2.new(3.0, 4.0), math.vec2.new(2.0, 5.0))

    let mut line = string.new()
    string.push(mut line, "regex=")
    string.push_radix(mut line, matched.start, 10, 1, '0')
    string.push(mut line, "..")
    string.push_radix(mut line, matched.end, 10, 1, '0')
    string.push(mut line, " csv=")
    string.push(mut line, csv_val)
    string.push(mut line, " lru=")
    string.push_radix(mut line, int.widen(lru_val), 10, 1, '0')
    string.push(mut line, " bigint=")
    string.push(mut line, big_str)
    string.push(mut line, " md=")
    string.push(mut line, std.string.trim(md_str))
    string.push(mut line, " dot=")
    string.push(mut line, if float.eq(dot, 26.0) { "26" } else { "bad" })
    stdout.write_line(out, line)
}
"""

EXPECTED_OUTPUT = 'regex=3..20 csv=1,2 lru=99 bigint=1000000000000000000 md=<h1>hi</h1> dot=26'


def request(base, method, path, body=None, headers=None, timeout=15.0):
    parts = urlsplit(base)
    port = parts.port or (443 if parts.scheme == 'https' else 80)
    kind = http.client.HTTPSConnection if parts.scheme == 'https' else http.client.HTTPConnection
    conn = kind(parts.hostname, port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, data
    finally:
        conn.close()


def check_http(base):
    status, _, body = request(base, 'GET', '/log/checkpoint')
    if status != 200:
        raise RuntimeError(f'GET /log/checkpoint returned HTTP {status}')
    lines = body.decode('utf-8').splitlines()
    if len(lines) < 3:
        raise RuntimeError(f'malformed checkpoint: {lines!r}')
    log_size = int(lines[1].strip())
    if log_size <= 0:
        raise RuntimeError(f'registry log is empty (size {log_size})')
    print(json.dumps({'check': 'checkpoint', 'status': status, 'log_size': log_size}), flush=True)

    status, headers, _ = request(base, 'GET', '/status/checkpoint')
    if status != 200 or 'no-store' not in headers.get('cache-control', '').lower():
        raise RuntimeError(f'GET /status/checkpoint failed: HTTP {status} {headers.get("cache-control")!r}')

    status, _, body = request(base, 'GET', '/v1/discovery/ready')
    if status != 200 or body.strip() != b'true':
        raise RuntimeError(f'GET /v1/discovery/ready failed: HTTP {status} {body!r}')

    status, _, body = request(
        base,
        'POST',
        '/v1/discovery/search',
        body=b'{"query":"","limit":50}',
        headers={'Content-Type': 'application/json'},
    )
    if status != 200:
        raise RuntimeError(f'POST /v1/discovery/search failed: HTTP {status}')
    items = json.loads(body.decode('utf-8'))
    indexed = {row['identity']: row['version'] for row in items}
    missing = [pkg for pkg in CORE_PACKAGES if pkg not in indexed]
    if missing:
        raise RuntimeError(f'core packages missing from discovery search: {missing}')
    print(json.dumps({'check': 'discovery', 'indexed_count': len(indexed), 'core_present': len(CORE_PACKAGES)}), flush=True)

    for pkg in CORE_PACKAGES:
        name = pkg.split('@', 1)[0]
        status, _, _ = request(base, 'GET', f'/versions/{name}')
        if status != 200:
            raise RuntimeError(f'GET /versions/{name} returned HTTP {status}')
    print(json.dumps({'check': 'versions', 'checked': len(CORE_PACKAGES), 'status': 200}), flush=True)
    return indexed


def run_step(name, cmd, cwd, env):
    done = subprocess.run(cmd, cwd=cwd, env=env, text=True, capture_output=True)
    if done.returncode != 0:
        detail = (done.stderr or done.stdout).strip()
        raise RuntimeError(f'{name} failed (exit {done.returncode}):\n{detail}')
    return done.stdout


def check_consumer(hirsel_path, indexed):
    toolchain = Path(hirsel_path).resolve()
    if not os.access(toolchain, os.X_OK):
        raise RuntimeError(f'hirsel binary is not executable: {toolchain}')
    with tempfile.TemporaryDirectory(prefix='hirsel-pkg-smoke-') as scratch:
        root = Path(scratch)
        home = root / 'home'
        app = root / 'app'
        home.mkdir()
        app.mkdir()
        env = os.environ | {
            'HOME': str(home),
            'XDG_CONFIG_HOME': str(home / 'config'),
            'XDG_DATA_HOME': str(home / 'data'),
            'XDG_CACHE_HOME': str(home / 'cache'),
        }
        (app / 'hirsel.hdata').write_text(CONSUMER_MANIFEST)
        (app / 'main.hirsel').write_text('pub fn main(out: Stdout) -> Result[(), WriteError] { stdout.write_line(out, "init") }\n')

        add_identities = [
            'hirsel.ai/regex@2',
            'hirsel.ai/csv@1',
            'hirsel.ai/collections@1',
            'hirsel.ai/bigint@1',
            'hirsel.ai/markdown@1',
            'hirsel.ai/math@1',
        ]
        add_pkgs = [f"{ident.split('@', 1)[0]}@{indexed[ident]}" for ident in add_identities]
        for pkg in add_pkgs:
            run_step(f'hirsel add {pkg}', [str(toolchain), 'add', pkg], app, env)
        print(json.dumps({'check': 'consumer_add', 'packages': add_pkgs, 'status': 0}), flush=True)

        (app / 'main.hirsel').write_text(CONSUMER_MAIN)
        run_step('hirsel build --frozen', [str(toolchain), 'build', '--frozen', '-o', 'smoke_bin', '--no-debug-bundle'], app, env)
        out = run_step('run smoke_bin', [str(app / 'smoke_bin')], app, env).strip()
        if out != EXPECTED_OUTPUT:
            raise RuntimeError(f'consumer output mismatch:\n  got:  {out!r}\n  want: {EXPECTED_OUTPUT!r}')
        print(json.dumps({'check': 'consumer_build_run', 'output': out, 'status': 0}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', default='https://pkg.hirsel.ai')
    parser.add_argument('--hirsel', default=shutil.which('hirsel') or '')
    args = parser.parse_args()
    indexed = check_http(args.base.rstrip('/'))
    if not args.hirsel:
        raise SystemExit('pass --hirsel /path/to/hirsel')
    check_consumer(args.hirsel, indexed)
    print(json.dumps({'smoke': 'pass', 'base': args.base.rstrip('/')}), flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
