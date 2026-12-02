#!/usr/bin/env python3
"""Prepare a staging registry, sign staging intents, and measure its edge reads."""

import argparse
import base64
from collections import Counter
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import uuid


BUCKET = 'divine-glitter-523'
STAGING = re.compile(r'pkg-staging-[a-z0-9-]+\.hirsel\.ai')
ROOT = re.compile(r'[0-9a-f]{64}')
RUN = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
RAY = re.compile(r'([0-9a-f]+)-([A-Z]{3})')
EVIDENCE_TTL_SECONDS = 60
WARM_MIN_READS = 1000
MIN_POPS = 3
MCP_VERSION = '2026-07-28'
LOG_FORMAT = r'''    log_format qualify escape=json '{"ray":"$http_cf_ray","id":"$http_x_hirsel_qualification_id","status":$status,"bytes":$body_bytes_sent}';
    map $http_x_hirsel_qualification_id $qualification_request {
        "" 0;
        default 1;
    }
    access_log /var/log/nginx/qualification.jsonl qualify if=$qualification_request;'''


def canonical(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode()


def b64(value):
    return base64.b64encode(value).decode()


def openssl(*args):
    return subprocess.check_output(['openssl', *map(str, args)])


def public_key(path):
    der = openssl('pkey', '-in', path, '-pubout', '-outform', 'DER')
    if len(der) != 44 or not der.startswith(bytes.fromhex('302a300506032b6570032100')):
        raise ValueError(f'{path.name} must be an Ed25519 key')
    return der[-32:]


def note_key(name, path):
    raw = b'\x01' + public_key(path)
    key_id = hashlib.sha256(name.encode() + b'\n' + raw).hexdigest()[:8]
    return f'{name}+{key_id}+{b64(raw)}'


def grant_set(keys):
    return json.loads((keys / 'grants.json').read_text())


def build(args):
    validate_staging(args)
    script = Path(__file__).with_name('build.sh')
    with tempfile.NamedTemporaryFile(dir=script.parent, suffix='.sh') as staging:
        staging.write(script.read_text().replace('pkg.hirsel.ai', args.host).encode())
        staging.flush()
        subprocess.run(['sh', staging.name, args.toolchain, args.runtime, args.image],
                       stdout=sys.stderr, check=True)
    configure(args)


def validate_staging(args):
    image, keys, client, host = args.image, args.keys, args.client, args.host
    if (not STAGING.fullmatch(host) or not RUN.fullmatch(args.run)
            or not re.fullmatch(r'hirsel-pkg-stage-[a-z0-9-]+', args.app)):
        raise ValueError('expected a staging app and a unique run ID')
    if image.resolve().is_relative_to(Path(__file__).resolve().parents[2]):
        raise ValueError('use a staging image directory outside the checkout')
    if any(p.resolve().is_relative_to(image.resolve()) for p in (keys, client)):
        raise ValueError('keep keys and client state outside the image')


def configure(args):
    """Edit only the staging image's copied config and write CLI trust outside it."""
    validate_staging(args)
    image, keys, client, host = args.image, args.keys, args.client, args.host
    keys.mkdir(mode=0o700)
    for key in ('log', 'status', 'legal', 'publisher'):
        openssl('genpkey', '-algorithm', 'ED25519', '-out', keys / (key + '.pem'))
    hirsel = args.toolchain / 'hirsel' if args.command == 'build' else args.hirsel
    owner = json.loads(subprocess.check_output([
        hirsel.resolve(), 'registry', 'keygen', keys / 'owner.pem', '--json',
    ]))['subject']
    publisher = ['ed25519', b64(public_key(keys / 'publisher.pem'))]
    grants = [['publisher', publisher, None, ['publish']], ['owner', owner]]
    (keys / 'grants.json').write_bytes(canonical(grants))
    log = note_key(f'{host}/log', keys / 'log.pem')
    status = note_key(f'{host}/status', keys / 'status.pem')
    legal = b64(public_key(keys / 'legal.pem'))
    origin = f'https://{host}'
    prefix = f'or-qualify-5198/{args.run}/'
    config = image / 'config'
    registry = json.loads((config / 'registry.json').read_text())
    if len(registry) != 12:
        raise ValueError('unexpected registry config version')
    registry[:4] = [origin, legal, log, status]
    registry[6][2:] = [BUCKET, prefix + 'registry/']
    registry[7] = []
    registry[9] = [f'{host}/*']
    registry[11] = []
    (config / 'registry.json').write_bytes(canonical(registry))
    discovery = json.loads((config / 'discovery.json').read_text())
    discovery.update(origin=origin, release_key=log, status_key=status, legal_key=legal,
                     allowed_origins=[origin])
    (config / 'discovery.json').write_bytes(canonical(discovery))
    snapshots = json.loads((config / 'snapshots.json').read_text())
    snapshots.update(bucket=BUCKET, prefix=prefix + 'snapshots/')
    (config / 'snapshots.json').write_bytes(canonical(snapshots))
    enrollment = canonical(['hirsel-enroll-v1', origin, host, grant_set(keys)])
    (config / 'enrollment.json').write_bytes(enrollment)
    config_path = client / 'hirsel' / 'config.hcfg'
    config_path.parent.mkdir(parents=True, mode=0o700)
    config_path.write_text(
        f'user_v1.Config(contexts: [], routes: [Route(prefix: HostPrefix("{host}"), '
        f'url: "{origin}", release_key: "{log}", status_key: "{status}", '
        f'legal_key: "{legal}", quorum: Preview)])\n'
    )
    fly = image / 'fly.toml'
    text = fly.read_text()
    if 'app = "hirsel-pkg"' not in text:
        raise ValueError('expected an untouched image template')
    text = text.replace('app = "hirsel-pkg"', f'app = "{args.app}"', 1)
    text = re.sub(r'\n\[\[files\]\]\nguest_path = "[^"\n]+/github-read-token"\n'
                  r'secret_name = "REGISTRY_GITHUB_READ_TOKEN"\n', '\n', text)
    fly.write_text(text)
    nginx = image / 'nginx.conf'
    text = nginx.read_text().replace('pkg.hirsel.ai', host)
    access_log = '    access_log off;'
    edge = '    map "$uri|$registry_public_cache" $registry_public_edge_cache {'
    if access_log not in text or edge not in text:
        raise ValueError('the staging nginx instrumentation needs the current cache maps')
    text = text.replace(access_log, LOG_FORMAT, 1)
    evidence = (f'\n        "~^/e/[0-9a-f]{{64}}\\|" '
                f'"public, max-age={EVIDENCE_TTL_SECONDS}, must-revalidate";')
    text = text.replace(edge, edge + evidence, 1)
    nginx.write_text(text)
    startup = image / 'start.py'
    instrumented = startup.read_text().replace('import os\n', 'import os\nimport resource\n', 1)
    wait = '    return launch("prepare_directory", DISCOVERY, compiler, snapshot_env()).wait()'
    if wait not in instrumented:
        raise ValueError('the staging RSS instrumentation needs the current prepare path')
    instrumented = instrumented.replace(wait, '''    prepare_started = time.monotonic()
    status = launch("prepare_directory", DISCOVERY, compiler, snapshot_env()).wait()
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    print(f"qualification prepare_seconds={time.monotonic() - prepare_started:.3f} "
          f"child_peak_rss_kib={usage.ru_maxrss} status={status}", file=sys.stderr, flush=True)
    return status''')
    startup.write_text(instrumented)
    proof = base64.b32encode(hashlib.sha256(enrollment).digest()).decode().rstrip('=').lower()
    print(json.dumps({'bucket': BUCKET, 'prefix': prefix, 'enrollment_txt': f'hirsel-enroll={proof}'}))


def get_response(host, path, *, data=None, headers=None):
    conn = http.client.HTTPSConnection(host, timeout=30)
    try:
        conn.request('POST' if data is not None else 'GET', path, data, headers or {})
        response = conn.getresponse()
        return response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()
    finally:
        conn.close()


def intent(args):
    """Submit a signed intent to the public endpoint using only a throwaway key."""
    if args.command == 'enroll':
        key = args.keys / 'publisher.pem'
        root, body = None, grant_set(args.keys)
    else:
        if not ROOT.fullmatch(args.root):
            raise ValueError('expected a bare SHA-256 frame root')
        key = args.keys / 'legal.pem'
        root, body = args.root, [None, ['legal', 'Staging qualification withdrawal']]
    value = ['hirsel-intent-v1', f'https://{args.host}', args.command, args.host, '0', root, body]
    with tempfile.NamedTemporaryFile(dir=args.keys) as message:
        message.write(canonical(value))
        message.flush()
        signature = openssl('pkeyutl', '-sign', '-rawin', '-inkey', key, '-in', message.name)
    subject = ['ed25519', b64(public_key(key))]
    metadata = canonical([value, subject, b64(signature), [], []])
    status, headers, response = get_response(
        args.host, '/v1/submit', data=len(metadata).to_bytes(4, 'big') + metadata,
        headers={'Content-Type': 'application/octet-stream'},
    )
    print(json.dumps({'status': status, 'ray': headers.get('cf-ray'), 'body': response.decode()}))
    return 0 if 200 <= status < 300 else 1


def package(path, name, version, expression, dependencies=''):
    path.mkdir(parents=True)
    (path / 'hirsel.hcfg').write_text(
        f'pkg_v1.Package(name: "{name}", version: "{version}", min_hirsel: "0.4.4", '
        f'charge: ChargeV1, sources: [("lib.hirsel", "lib")], dependencies: [{dependencies}])\n'
    )
    (path / 'lib.hirsel').write_text(f'pub fn value() -> u64 {{ {expression} }}\n')


def hirsel(args, cwd, store, *command):
    env = os.environ | {'XDG_CONFIG_HOME': str(args.client.resolve()),
                        'XDG_DATA_HOME': str((args.client / 'data').resolve()),
                        'XDG_CACHE_HOME': str((args.scratch / 'cache').resolve())}
    return subprocess.check_output(
        [args.hirsel.resolve(), *command, '--package-store', store.resolve()],
        cwd=cwd, env=env, text=True,
    )


def publish(args):
    releases = []
    catalog = [('base', '1.0.0', '11u64'), ('base', '1.1.0', '12u64'),
               ('dependent', '1.0.0', 'base.lib.value() + 1u64'),
               ('withdraw', '1.0.0', '21u64'), ('repeat', '1.0.0', '22u64')]
    for name, version, expression in catalog:
        identity = f'{args.host}/{name}'
        path = args.scratch / f'{name}-{version}'
        dependency = ''
        if name == 'dependent':
            dependency = (f'("base", Published(package: "{args.host}/base", major: 1, '
                          f'root: "sha256:{releases[-1]["root"]}", '
                          f'locator: Registry("https://{args.host}"), authority: []))')
        package(path, identity, version, expression, dependency)
        receipt = hirsel(args, path, args.scratch / 'publish-store', 'publish', '.',
                         '--key', str((args.keys / 'publisher.pem').resolve()))
        match = re.search(rf'^{re.escape(identity)}@1 {re.escape(version)} sha256:([a-f0-9]{{64}}) ',
                          receipt, re.MULTILINE)
        if not match:
            raise ValueError(f'no verified publication receipt for {identity} {version}: {receipt}')
        print(receipt.strip(), flush=True)
        releases.append({'identity': identity, 'version': version, 'root': match[1]})
        args.catalog.write_bytes(canonical(releases))


def install(args):
    for index, row in enumerate(json.loads(args.catalog.read_text())):
        identity, version, root = row['identity'], row['version'], row['root']
        if not identity.startswith(args.host + '/') or not ROOT.fullmatch(root):
            raise ValueError('catalog contains a release outside the staging scope')
        path = args.scratch / f'install-{index}'
        package(path, 'local/check', '1.0.0', '1u64')
        store = path / 'store'
        result = hirsel(args, path, store, 'add', f'{identity}@{version}')
        if f'sha256:{root}' not in (path / 'hirsel.lock').read_text():
            raise ValueError(f'{identity}@{version} did not lock the published root')
        print(result.strip(), flush=True)
        print(hirsel(args, path, store, 'check', '--frozen').strip(), flush=True)


def workload(args):
    releases = json.loads(args.catalog.read_text())
    if not releases or any(not row['identity'].startswith(args.host + '/') or
                           not ROOT.fullmatch(row['root']) for row in releases):
        raise ValueError('expected a populated staging catalog')
    bypass = {'Cache-Control': 'no-cache'}
    code, _, checkpoint = get_response(args.host, '/log/checkpoint', headers=bypass)
    if code != 200 or not checkpoint.startswith(f'{args.host}/log\n'.encode()):
        raise ValueError('could not read the staging release checkpoint')
    size = int(checkpoint.splitlines()[1])
    if not 0 < size < 256:
        raise ValueError('expected a partial tile for the rehearsal catalog')
    entries = f'/log/tile/entries/000.p/{size}'
    code, _, bundle = get_response(args.host, entries, headers=bypass)
    if code != 200 or len(bundle) < 2:
        raise ValueError('could not read the scope enrollment entry')
    first = json.loads(bundle[2:2 + int.from_bytes(bundle[:2], 'big')])
    if first[:2] != ['scope-bind', args.host] or not ROOT.fullmatch(first[3]):
        raise ValueError('expected an enrollment evidence digest for this staging scope')
    cacheable = [f'/c/{row["root"]}.zst' for row in releases]
    cacheable.append(f'/e/{first[3]}')
    reads = ['/log/checkpoint', '/status/checkpoint', f'/log/tile/0/000.p/{size}',
             entries, f'/log/heads/{size}',
             '/assets/favicon.svg', '/.well-known/hirsel-registry.json', '/p/datastar-rocket.js',
             '/p/register.js', '/enroll', '/policy', '/search?q=base', f'/s/{args.host}',
             f'/s/{args.host}/feed.atom',
             f'/p/{args.host}/dependent@1/1.0.0', '/v1/discovery/ready']
    reads.extend(f'/versions/{name}' for name in sorted({row['identity'] for row in releases}))
    if args.extended_cache_rules:
        cacheable.extend(path for path in reads if path.startswith((
            '/log/', '/versions/', '/assets/', '/.well-known/')) or path in (
                '/p/datastar-rocket.js', '/p/register.js', '/enroll', '/policy'))
    routes = [{'path': path, 'eligible': path in cacheable} for path in dict.fromkeys(cacheable + reads)]
    routes.append({'path': '/mcp', 'eligible': False, 'rpc': {
        'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
        'params': {'name': 'search', 'arguments': {'query': 'base'}, '_meta': {
            'io.modelcontextprotocol/protocolVersion': MCP_VERSION,
            'io.modelcontextprotocol/clientInfo': {'name': 'hirsel-staging-qualification', 'version': '1'},
            'io.modelcontextprotocol/clientCapabilities': {},
        }},
    }})
    print(json.dumps(routes, indent=2))


def probe(args):
    routes = json.loads(args.routes.read_text())
    for _ in range(args.rounds):
        for route in routes:
            request_id = f'{args.run}-{uuid.uuid4().hex}'
            path = route['path']
            if not path.startswith('/') or path.startswith('//'):
                raise ValueError(f'not a registry path: {path!r}')
            rpc = route.get('rpc')
            headers = {'X-Hirsel-Qualification-Id': request_id}
            if rpc is not None:
                headers.update({'Content-Type': 'application/json',
                                'Accept': 'application/json, text/event-stream',
                                'Mcp-Protocol-Version': MCP_VERSION, 'Mcp-Method': rpc['method'],
                                'Mcp-Name': rpc['params']['name']})
            started = time.monotonic()
            transport_error = None
            try:
                status, received, body = get_response(
                    args.host, path, data=canonical(rpc) if rpc is not None else None,
                    headers=headers,
                )
            except (OSError, http.client.HTTPException) as error:
                status, received, body = 0, {}, b''
                transport_error = type(error).__name__
            ray = received.get('cf-ray')
            match = RAY.fullmatch(ray or '')
            rpc_failed = False
            if rpc is not None and status == 200:
                payload = body
                if received.get('content-type', '').startswith('text/event-stream'):
                    payload = next((line[6:] for line in body.splitlines() if line.startswith(b'data: ')), b'')
                try:
                    result = json.loads(payload).get('result') if payload else None
                except (json.JSONDecodeError, UnicodeError):
                    result = None
                rpc_failed = not isinstance(result, dict) or result.get('isError', False)
            print(json.dumps({
                'id': request_id, 'phase': args.phase, 'path': path, 'status': status,
                'eligible': route['eligible'], 'bytes': len(body), 'ray': ray,
                'pop': match[2] if match else None, 'cache': received.get('cf-cache-status'),
                'age': received.get('age'), 'cache_control': received.get('cache-control'),
                'cdn_cache_control': received.get('cloudflare-cdn-cache-control'),
                'etag': received.get('etag'),
                'mitigated': received.get('cf-mitigated'),
                'rpc_failed': rpc_failed,
                'transport_error': transport_error,
                'seconds': round(time.monotonic() - started, 4),
            }), flush=True)


def rows(path):
    return [json.loads(row) for row in path.read_text().splitlines() if row.strip()]


def summarize(args):
    edge = [row for file in args.edge for row in rows(file)]
    by_id = {row['id']: row for row in edge}
    if len(by_id) != len(edge):
        raise ValueError('duplicate client request IDs')
    origin = [row for row in rows(args.origin) if row['id'].startswith(args.run + '-')]
    origin_ids = {row['id'] for row in origin}
    orphaned = sorted(origin_ids - by_id.keys())
    ray_differences = []
    origin_missing_ray = []
    for row in origin:
        if row['id'] not in by_id:
            continue
        client_ray = by_id[row['id']]['ray']
        if not RAY.fullmatch(row['ray']):
            origin_missing_ray.append(row['id'])
        elif not client_ray or row['ray'].split('-')[0] != client_ray.split('-')[0]:
            ray_differences.append({'id': row['id'], 'origin': row['ray'], 'client': client_ray})
    refusals = [row for row in edge if row['id'] not in origin_ids and
                (row['mitigated'] or row['status'] in (403, 429))]
    refused_ids = {row['id'] for row in refusals}
    unmatched = [row['id'] for row in edge if (
        not row['pop'] or (row['id'] not in origin_ids and row['id'] not in refused_ids and
                           row['cache'] not in ('HIT', 'STALE', 'UPDATING'))
    )]
    failures = [row['id'] for row in edge if (not 200 <= row['status'] < 400 or row['rpc_failed'])
                and row['id'] not in refused_ids]
    print(json.dumps({
        'origin_reads': len(origin), 'origin_bytes': sum(row['bytes'] for row in origin),
        'edge_refusals': len(refusals), 'orphaned_origin_ids': orphaned,
        'unmatched_edge_ids': unmatched, 'origin_missing_ray_ids': origin_missing_ray,
        'ray_differences': ray_differences, 'failed_reads': failures,
    }))
    phases = {row['phase'] for row in edge}
    passed = {'cold', 'warm', 'expiry'} <= phases and not (
        orphaned or unmatched or refusals or failures or origin_missing_ray
    )
    cold_keys = {(row['path'], row['pop']) for row in edge if row['phase'] == 'cold'}
    for phase in [*sorted(phases), 'total']:
        phase_rows = edge if phase == 'total' else [row for row in edge if row['phase'] == phase]
        for population, selected in (
            ('all_public_reads', phase_rows),
            ('cacheable_objects', [row for row in phase_rows if row['eligible']]),
        ):
            ids = {row['id'] for row in selected} - refused_ids
            reached = ids & origin_ids
            reached_requests = [row for row in origin if row['id'] in ids]
            per_1000 = len(reached_requests) * 1000 / len(ids) if ids else None
            pops = sorted({row['pop'] for row in selected if row['pop']})
            summary = {
                'phase': phase, 'population': population, 'pops': pops,
                'reads': len(selected), 'edge_refusals': len(selected) - len(ids),
                'origin_reads': len(reached_requests), 'origin_reads_per_1000': per_1000,
                'offload_pct': 100 * (1 - len(reached) / len(ids)) if ids else None,
                'response_bytes': sum(row['bytes'] for row in selected),
                'origin_bytes': sum(row['bytes'] for row in reached_requests),
            }
            if population == 'cacheable_objects' and phase in ('cold', 'warm', 'expiry'):
                passed &= len(pops) >= MIN_POPS
            if phase == 'warm' and population == 'cacheable_objects':
                origin_edge = [by_id[row['id']] for row in reached_requests]
                summary.update(
                    origin_reads_by_cache=dict(Counter(row['cache'] or 'unknown' for row in origin_edge)),
                    origin_reads_on_new_pop=sum((row['path'], row['pop']) not in cold_keys for row in origin_edge),
                    min_reads=WARM_MIN_READS,
                    target_met=len(ids) >= WARM_MIN_READS and len(reached_requests) * 1000 <= len(ids),
                )
                passed &= summary['target_met']
            print(json.dumps(summary))
    return 0 if passed else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    for action in (build, configure):
        stage = commands.add_parser(action.__name__)
        if action == build:
            stage.add_argument('toolchain', type=Path)
            stage.add_argument('runtime', type=Path)
        else:
            stage.add_argument('hirsel', type=Path)
        for name in ('image', 'keys', 'client'):
            stage.add_argument(name, type=Path)
        stage.add_argument('--app', required=True)
        stage.add_argument('--run', required=True)
        stage.set_defaults(call=action)
    for name in ('enroll', 'takedown'):
        signed = commands.add_parser(name)
        signed.add_argument('keys', type=Path)
        if name == 'takedown':
            signed.add_argument('root')
        signed.set_defaults(call=intent)
    for action in (publish, install):
        client = commands.add_parser(action.__name__)
        for name in ('hirsel', 'client', 'scratch', 'catalog'):
            client.add_argument(name, type=Path)
        if action == publish:
            client.add_argument('keys', type=Path)
        client.set_defaults(call=action)
    mix = commands.add_parser('workload')
    mix.add_argument('catalog', type=Path)
    mix.add_argument('--extended-cache-rules', action='store_true')
    mix.set_defaults(call=workload)
    read = commands.add_parser('probe')
    read.add_argument('routes', type=Path)
    read.add_argument('--run', required=True)
    read.add_argument('--phase', required=True)
    read.add_argument('--rounds', type=int, default=1)
    read.set_defaults(call=probe)
    tally = commands.add_parser('summarize')
    tally.add_argument('origin', type=Path)
    tally.add_argument('edge', nargs='+', type=Path)
    tally.add_argument('--run', required=True)
    tally.set_defaults(call=summarize)
    for name, command in commands.choices.items():
        if name == 'summarize':
            continue
        command.add_argument('--host', required=True)
    args = parser.parse_args()
    if hasattr(args, 'host') and not STAGING.fullmatch(args.host):
        parser.error('expected a unique pkg-staging-*.hirsel.ai hostname')
    if hasattr(args, 'run') and not RUN.fullmatch(args.run):
        parser.error('expected a unique run ID with lowercase letters, digits and hyphens')
    if args.command == 'probe':
        if args.rounds < 1:
            parser.error('--rounds must be positive')
        if args.phase == 'total':
            parser.error('total is reserved for the aggregate')
    return args.call(args)


if __name__ == '__main__':
    raise SystemExit(main())
