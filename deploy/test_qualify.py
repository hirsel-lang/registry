import argparse
import base64
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import unittest


DEPLOY = Path(__file__).resolve().parent
QUALIFY = Path(__file__).with_name('qualify.py')
sys.path.insert(0, str(Path(__file__).resolve().parent))
import qualify
import registry_config


class OffloadTest(unittest.TestCase):
    def run_summarize(self, origin, edge_files, run='offload-test'):
        with tempfile.TemporaryDirectory() as directory:
            origin_path = Path(directory) / 'origin.jsonl'
            origin_path.write_text(''.join(json.dumps(row) + '\n' for row in origin))
            edge_paths = []
            for idx, edge_rows in enumerate(edge_files):
                path = Path(directory) / f'edge-{idx}.jsonl'
                path.write_text(''.join(json.dumps(row) + '\n' for row in edge_rows))
                edge_paths.append(path)
            result = subprocess.run(
                [sys.executable, QUALIFY, 'summarize', origin_path, *edge_paths, '--run', run],
                check=False, capture_output=True, text=True,
            )
        return result.returncode, [json.loads(line) for line in result.stdout.splitlines()]

    def summarize(self, warm_reads, warm_origin_reads):
        run = 'offload-test'
        edge, origin = [], []
        for phase, count in (('cold', 3), ('warm', warm_reads), ('expiry', 3)):
            for index in range(count):
                pop = ('ATL', 'FRA', 'SIN')[index % 3]
                ray = f'{len(edge):016x}-{pop}'
                row = dict(id=f'{run}-{len(edge)}', phase=phase, path='/frame', eligible=True,
                           status=200, bytes=50, ray=ray, pop=pop, mitigated=None, rpc_failed=False)
                reached = phase != 'warm' or index < warm_origin_reads
                row['cache'] = ('REVALIDATED' if phase != 'cold' else 'MISS') if reached else 'HIT'
                edge.append(row)
                if reached:
                    origin.append(dict(id=row['id'], ray=ray, bytes=50))
                edge.append(dict(row, id=row['id'] + '-dynamic', path='/mcp', eligible=False, cache='DYNAMIC'))
                origin.append(dict(id=row['id'] + '-dynamic', ray=ray, bytes=50))
        return self.run_summarize(origin, [edge], run=run)

    def make_5222_capture(
        self,
        *,
        immutable_warm_origin=0,
        immutable_warm_cache='REVALIDATED',
        immutable_warm_origin_status=304,
        short_5s_revals_per_route=None,
        short_60s_revals_per_route=None,
        short_miss=False,
        short_full_200=False,
    ):
        """Synthesize a 3-PoP capture matching the 5222 staging workload (1,080 warm cacheable reads)."""
        run = 'r5222-test'
        pops = (('FRA', 29.67), ('LHR', 34.66), ('SJC', 62.38))
        short_5s_revals = short_5s_revals_per_route or {'FRA': 5, 'LHR': 6, 'SJC': 10}
        short_60s_revals = short_60s_revals_per_route or {'FRA': 0, 'LHR': 0, 'SJC': 1}
        immutable_routes = [
            (f'/c/{i:064x}.zst', 'public, max-age=0, must-revalidate', 120) for i in range(5)
        ] + [
            ('/log/tile/0/000.p/6', 'public, max-age=0, must-revalidate', 200),
            ('/log/tile/entries/000.p/6', 'public, max-age=0, must-revalidate', 300),
        ]
        short_60s_routes = [
            (f'/e/{"a" * 64}', 'public, max-age=31536000, immutable', 180),
            ('/assets/favicon.svg', 'public, max-age=60, must-revalidate', 400),
            ('/.well-known/hirsel-registry.json', 'public, max-age=60, must-revalidate', 140),
            ('/p/datastar-rocket.js', 'public, max-age=60, must-revalidate', 70000),
            ('/p/register.js', 'public, max-age=60, must-revalidate', 1450),
            ('/enroll', 'public, max-age=60, must-revalidate', 2500),
            ('/policy', 'public, max-age=60, must-revalidate', 2500),
        ]
        short_5s_routes = [
            ('/log/checkpoint', 'public, max-age=5, must-revalidate', 170),
            ('/log/heads/6', 'public, max-age=5, must-revalidate', 90),
            ('/versions/pkg-staging-r.hirsel.ai/base', 'public, max-age=5, must-revalidate', 120),
            ('/versions/pkg-staging-r.hirsel.ai/dependent', 'public, max-age=5, must-revalidate', 120),
            ('/versions/pkg-staging-r.hirsel.ai/repeat', 'public, max-age=5, must-revalidate', 120),
            ('/versions/pkg-staging-r.hirsel.ai/withdraw', 'public, max-age=5, must-revalidate', 120),
        ]
        all_cacheable = immutable_routes + short_60s_routes + short_5s_routes
        origin = []
        edge_files = []
        seq = 0

        def add_row(bucket, phase, path, cc, size, pop, cache, *, eligible=True,
                    hit_origin=False, origin_status=200, origin_bytes=None, seconds=0.0):
            nonlocal seq
            seq += 1
            req_id = f'{run}-{seq:06d}'
            ray = f'{seq:016x}-{pop}'
            bucket.append({
                'id': req_id, 'phase': phase, 'path': path, 'status': 200,
                'eligible': eligible, 'bytes': size, 'ray': ray, 'pop': pop,
                'cache': cache, 'cache_control': cc, 'cdn_cache_control': None,
                'mitigated': None, 'rpc_failed': False, 'seconds': seconds,
            })
            if hit_origin:
                origin.append({
                    'id': req_id, 'ray': ray, 'status': origin_status,
                    'bytes': size if origin_bytes is None else origin_bytes,
                })

        for pop, window_s in pops:
            bucket = []
            # Cold (1 round)
            for path, cc, size in all_cacheable:
                add_row(bucket, 'cold', path, cc, size, pop, 'MISS', hit_origin=True, origin_status=200)
            # Warm (18 rounds = 360 eligible reads per PoP, 1,080 total)
            rounds = 18
            per_req_sec = round(window_s / (rounds * (len(all_cacheable) + 1)), 6)
            imm_hits_left = immutable_warm_origin if pop == 'FRA' else 0
            short_miss_done = False
            short_200_done = False
            for rnd in range(rounds):
                for path, cc, size in immutable_routes:
                    if imm_hits_left > 0:
                        imm_hits_left -= 1
                        add_row(bucket, 'warm', path, cc, size, pop, immutable_warm_cache,
                                hit_origin=True, origin_status=immutable_warm_origin_status,
                                origin_bytes=size if immutable_warm_origin_status == 200 else 0,
                                seconds=per_req_sec)
                    else:
                        add_row(bucket, 'warm', path, cc, size, pop, 'HIT', seconds=per_req_sec)
                for path, cc, size in short_60s_routes:
                    if rnd < short_60s_revals[pop]:
                        add_row(bucket, 'warm', path, cc, size, pop, 'REVALIDATED',
                                hit_origin=True, origin_status=304, origin_bytes=0, seconds=per_req_sec)
                    else:
                        add_row(bucket, 'warm', path, cc, size, pop, 'HIT', seconds=per_req_sec)
                for path, cc, size in short_5s_routes:
                    if rnd < short_5s_revals[pop]:
                        if short_miss and pop == 'FRA' and not short_miss_done:
                            short_miss_done = True
                            add_row(bucket, 'warm', path, cc, size, pop, 'MISS',
                                    hit_origin=True, origin_status=200, origin_bytes=size, seconds=per_req_sec)
                        elif short_full_200 and pop == 'FRA' and not short_200_done:
                            short_200_done = True
                            add_row(bucket, 'warm', path, cc, size, pop, 'REVALIDATED',
                                    hit_origin=True, origin_status=200, origin_bytes=size, seconds=per_req_sec)
                        else:
                            add_row(bucket, 'warm', path, cc, size, pop, 'REVALIDATED',
                                    hit_origin=True, origin_status=304, origin_bytes=0, seconds=per_req_sec)
                    else:
                        add_row(bucket, 'warm', path, cc, size, pop, 'HIT', seconds=per_req_sec)
                add_row(bucket, 'warm', '/mcp', 'no-store', 500, pop, 'DYNAMIC',
                        eligible=False, hit_origin=True, origin_status=200, seconds=per_req_sec)
            # Expiry (1 round)
            for path, cc, size in all_cacheable:
                add_row(bucket, 'expiry', path, cc, size, pop, 'REVALIDATED',
                        hit_origin=True, origin_status=304, origin_bytes=0)
            edge_files.append(bucket)
        return self.run_summarize(origin, edge_files, run=run)

    def test_warm_target_counts_revalidation_and_keeps_cold_and_dynamic_traffic_visible(self):
        code, records = self.summarize(warm_reads=1000, warm_origin_reads=1)
        self.assertEqual(code, 0)
        rows = {(row['phase'], row['population']): row for row in records if 'phase' in row}
        self.assertEqual(rows['warm', 'cacheable_objects']['origin_reads_per_1000'], 1)
        self.assertEqual(rows['warm', 'all_public_reads']['origin_reads'], 1001)
        self.assertEqual(rows['cold', 'cacheable_objects']['origin_reads'], 3)
        self.assertEqual(rows['expiry', 'cacheable_objects']['origin_reads'], 3)

    def test_target_rejects_small_samples_and_too_many_origin_transactions(self):
        for reads, origin_reads in ((999, 0), (1000, 2)):
            with self.subTest(reads=reads, origin_reads=origin_reads):
                code, _ = self.summarize(warm_reads=reads, warm_origin_reads=origin_reads)
                self.assertEqual(code, 1)

    def test_5222_ttl_aware_scenario_passes_with_bounded_short_ttl_revalidations(self):
        code, records = self.make_5222_capture()
        self.assertEqual(code, 0)
        rows = {(row['phase'], row['population']): row for row in records if 'phase' in row}
        warm = rows['warm', 'cacheable_objects']
        self.assertTrue(warm['target_met'])
        self.assertEqual(warm['reads'], 1080)
        self.assertEqual(warm['origin_bytes'], 0)
        self.assertEqual(warm['byte_offload_pct'], 100.0)
        self.assertEqual(warm['immutable']['reads'], 378)
        self.assertEqual(warm['immutable']['origin_reads'], 0)
        self.assertEqual(warm['immutable']['offload_pct'], 100.0)
        self.assertTrue(warm['immutable']['target_met'])
        self.assertEqual(warm['short_ttl']['reads'], 702)
        self.assertEqual(warm['short_ttl']['misses'], 0)
        self.assertEqual(warm['short_ttl']['full_origin_reads'], 0)
        self.assertEqual(warm['short_ttl']['byte_offload_pct'], 100.0)
        self.assertEqual(warm['short_ttl']['over_budget'], [])
        self.assertTrue(warm['short_ttl']['target_met'])

    def test_ttl_aware_gate_rejects_real_regressions(self):
        cases = [
            ('short_ttl_cache_miss', dict(short_miss=True)),
            ('short_ttl_full_200_origin_read', dict(short_full_200=True)),
            ('immutable_origin_hit_above_1_per_1000', dict(immutable_warm_origin=1)),
            ('immutable_cache_miss', dict(immutable_warm_origin=1, immutable_warm_cache='MISS',
                                          immutable_warm_origin_status=200)),
            ('excessive_short_ttl_revalidations', dict(
                short_5s_revals_per_route={'FRA': 7, 'LHR': 6, 'SJC': 10},
            )),
            ('excessive_60s_revalidations', dict(
                short_60s_revals_per_route={'FRA': 2, 'LHR': 0, 'SJC': 1},
            )),
        ]
        for name, kwargs in cases:
            with self.subTest(case=name):
                code, records = self.make_5222_capture(**kwargs)
                self.assertEqual(code, 1)
                rows = {(row['phase'], row['population']): row for row in records if 'phase' in row}
                self.assertFalse(rows['warm', 'cacheable_objects']['target_met'])

    def test_dockerfile_pins_base_images(self):
        path = Path(__file__).with_name('Dockerfile')
        for line in path.read_text().splitlines():
            fields = line.split()
            if fields and fields[0].upper() == 'FROM' and fields[1] != 'scratch':
                self.assertRegex(fields[1], r'@sha256:[0-9a-f]{64}$', line)

    def test_native_image_and_release_command(self):
        import tomllib
        dockerfile = (DEPLOY / 'Dockerfile').read_text()
        stages = dockerfile.split('FROM ')[1:]
        self.assertEqual(stages[-2].split()[0], stages[-1].split()[0])
        self.assertIn('RUN python3 -I /tmp/glibc_gate.py /opt/hirsel /opt/registry', stages[-2])
        self.assertNotIn('python', stages[-1])
        self.assertIn('COPY --from=checked /opt/ /opt/', stages[-1])
        self.assertIn('CMD ["/opt/registry/registry-init"]', stages[-1])
        fly = tomllib.loads((DEPLOY / 'fly.toml').read_text())
        self.assertEqual(fly['deploy']['release_command'], '/opt/registry/registry-init release')
        allow = (DEPLOY / '.dockerignore').read_text().splitlines()
        for binary in ('supervisor', 'registry-init', 'registry_front'):
            self.assertIn('!' + binary, allow)
            self.assertIn(binary, stages[-2])



class RegistryConfigTest(unittest.TestCase):
    def test_image_projects_named_host_ports_and_enrollment_keys(self):
        with tempfile.TemporaryDirectory() as work:
            source = Path(work) / 'source'
            image = Path(work) / 'image'
            (source / 'config').mkdir(parents=True)
            image.mkdir()
            deploy = registry_config.read(DEPLOY / 'config')
            deploy['trust']['origin'] = 'https://registry.fixture'
            deploy['writer_port'], deploy['mcp_port'], deploy['json_port'] = 9201, 9202, 9203
            deploy['enrollment'] = {'KeyList': ['fixture-key']}
            (source / 'config/registry.json').write_text(json.dumps(deploy, indent=2) + '\n')
            subprocess.run([sys.executable, DEPLOY / 'registry_config.py', source, image],
                           capture_output=True, check=True)
            config = image / 'config'
            front = image / 'front_config'
            self.assertEqual((front / 'enrollment.json').read_bytes(),
                             b'["hirsel-enroll-v1","https://registry.fixture","registry.fixture",'
                             b'[["ed25519","fixture-key"]]]')
            self.assertEqual(json.loads((config / 'builtin-route.json').read_bytes()),
                             deploy['trust'])
            self.assertEqual(json.loads((front / 'front.json').read_bytes()), {
                'host': 'registry.fixture', 'writer': 9201, 'mcp': 9202,
                'discovery': 9203, 'qualification': False, 'ready_port': 8081,
            })

    def test_app_grants_the_ports_and_snapshot_host_of_the_config(self):
        """A service is denied any other port or bucket host, and no build compares the two files."""
        app = (DEPLOY.parent / 'app.hirsel').read_text()
        deploy = registry_config.read(DEPLOY / 'config')
        granted = dict(re.findall(r'^    let (writer|mcp|json): u64 = (\d+)$', app, re.M))
        self.assertEqual({f'{name}_port': int(port) for name, port in granted.items()},
                         {key: deploy[key] for key in ('writer_port', 'mcp_port', 'json_port')})
        # Requests name the bucket as a subdomain of the endpoint.
        self.assertEqual(re.findall(r'\breads\("([^"{]+)"\)', app),
                         ['*.' + registry_config.hostname(deploy['storage']['endpoint'])])

    def test_configure_projects_a_staging_enrollment(self):
        with tempfile.TemporaryDirectory() as work:
            base = Path(work)
            image = base / 'image'
            config = image / 'config'
            config.mkdir(parents=True)
            shutil.copyfile(DEPLOY / 'config/registry.json', config / 'registry.json')
            deploy = registry_config.read(config)
            (config / 'builtin-route.json').write_bytes(qualify.canonical(deploy['trust']))
            shutil.copyfile(DEPLOY / 'fly.toml', image / 'fly.toml')
            host = 'pkg-staging-config.hirsel.ai'
            owner = base64.b64encode(bytes(1952)).decode()
            driver = base / 'hirsel'
            keygen = json.dumps({'v': 2, 'result': {'subject': ['ml-dsa-65', owner]}})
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
            front = image / 'front_config'
            front_settings = json.loads((front / 'front.json').read_bytes())
            self.assertTrue(front_settings['qualification'])
            self.assertEqual(front_settings['host'], host)
            publisher = qualify.b64(qualify.public_key(args.keys / 'publisher.pem'))
            grants = [['publisher', ['ed25519', publisher], None, ['publish']],
                      ['owner', ['ml-dsa-65', owner]]]
            self.assertEqual(qualify.grant_set(args.keys), grants)
            self.assertEqual(
                json.loads((front / 'enrollment.json').read_bytes()),
                ['hirsel-enroll-v1', 'https://' + host, host, grants],
            )
            body = (front / 'enrollment.json').read_bytes()
            digest = base64.b32encode(hashlib.sha256(body).digest()).decode().rstrip('=').lower()
            self.assertEqual(json.loads(receipt.getvalue())['enrollment_txt'],
                             'hirsel-enroll=' + digest)


# The fixture replaces only the service binaries. The image's actual PID 1,
# policy, privilege changes, signer FIFOs, mkfs and loop mount all run.
SERVICE = r'''#!/usr/bin/python3 -I
import json, os, signal, socket, stat, sys, time
from pathlib import Path
name = Path(sys.argv[3]).name if len(sys.argv) > 3 and sys.argv[1] == "launcher" else "cloudflared"
uid = dict(writer=11001, discovery=11002, prepare_directory=11002, snapshot_length=11002,
           cloudflared=11003, registry_front=11004)[name]
assert os.getresuid() == os.getresgid() == (uid, uid, uid)
assert os.getgroups() == [] and os.getsid(0) == os.getpid()
assert not any(p.is_symlink() and int(p.name) > 2 for p in Path('/proc/self/fd').iterdir() if p.exists())
assert Path.cwd() == Path('/tmp/registry-' + name)
assert stat.S_IMODE(Path.cwd().stat().st_mode) == 0o700
allowed = {'PATH', 'LANG', 'HOME'}
if name == 'writer':
    allowed.update(['AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY'])
elif name in ('snapshot_length', 'prepare_directory'):
    allowed.update(['SNAPSHOT_ACCESS_KEY_ID', 'SNAPSHOT_SECRET_ACCESS_KEY'])
elif name == 'cloudflared':
    allowed = {'PATH', 'LANG', 'TUNNEL_TOKEN'}
    assert os.getenv('TUNNEL_TOKEN') == 'test-connector'
assert set(os.environ) == allowed
if name not in ('cloudflared', 'registry_front'):
    leaf = Path('/sys/fs/cgroup/registry-' + name + '/service/cgroup.procs')
    assert leaf.read_text() == '0'
    assert ('--hirsel-compiler-settings=/etc/hirsel/registry/settings.hdata' in sys.argv) == (name != 'snapshot_length')
    assert ('--hirsel-registry-host-settings=/etc/hirsel/host.hdata' in sys.argv) == (name == 'discovery')
    options = sys.argv[sys.argv.index('--') + 1:]
    snapshot = ['--hirsel-secret=snapshot_secret=env:SNAPSHOT_SECRET_ACCESS_KEY']
    secrets = dict(prepare_directory=snapshot, snapshot_length=snapshot, writer=[
        '--hirsel-secret=bucket_secret=env:AWS_SECRET_ACCESS_KEY',
        '--hirsel-secret=release_signer=file:/run/registry-keys/log',
        '--hirsel-secret=status_signer=file:/run/registry-keys/status',
    ]).get(name, [])
    assert options[:len(secrets)] == secrets and 'secret' not in ''.join(options[len(secrets):])
assert not any(value in ' '.join(sys.argv) for value in ('test-writer', 'test-reader', 'test-connector'))
if name == 'writer':
    for key in ['log', 'status']:
        fifo = Path('/run/registry-keys') / key
        assert fifo.is_fifo() and fifo.read_bytes() == key.encode()
    sock = socket.socket()
    sock.bind(('127.0.0.1', 8111))
    sock.listen()
if name == 'registry_front':
    tunnel = Path('/run/registry-tunnel')
    assert stat.S_IMODE(tunnel.stat().st_mode) == 0o2710 and tunnel.stat().st_gid == 11003
    sock = socket.socket(socket.AF_UNIX)
    sock.bind(str(tunnel / 'origin.sock'))
    assert (tunnel / 'origin.sock').stat().st_gid == 11003
print('separated', name, uid, file=sys.stderr, flush=True)
if name == 'snapshot_length':
    if Path('/critical').exists():
        with socket.create_connection(('127.0.0.1', 8111)) as notify:
            notify.sendall(b'exit')
    print(Path('/length').read_text())
    sys.exit(0)
if name == 'prepare_directory':
    config = json.loads(Path('/etc/hirsel/registry/discovery-runtime.json').read_text())
    fs = os.statvfs('/data/projection')
    assert config['projection_volume_bytes'] == fs.f_blocks * fs.f_frsize
    assert config['projection_store_bytes'] == 512 << 20
    assert config['public_reads'] == (Path('/length').read_text() == '0')
    assert stat.S_IMODE(Path('/data/projection').stat().st_mode) == 0o700
    Path('/data/projection/check').write_text('mounted')
    print('funded', config['public_reads'], file=sys.stderr)
    sys.exit(9)
if name == 'discovery':
    assert Path('/data/projection/check').read_text() == 'mounted'
    print('attempt', time.monotonic(), file=sys.stderr)
    sys.exit(17)
def shutdown(sig, frame):
    print('stopped', name, sig, file=sys.stderr, flush=True)
    sys.exit(0)
signal.signal(signal.SIGTERM, shutdown)
if name == 'writer' and Path('/critical').exists():
    while True:
        with sock.accept()[0] as notify:
            if notify.recv(4) == b'exit':
                sys.exit(23)
signal.pause()
'''


def guest(root, binaries, mode):
    assert os.getpid() == 1
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    os.chdir(root)
    root.chmod(0o755)
    for path in ('opt/registry', 'opt/hirsel', 'etc/hirsel/registry', 'usr/local/bin', 'dev',
                 'tmp', 'var/cache', 'var/lib/registry', 'run', 'data', 'sys/fs/cgroup'):
        Path(path).mkdir(parents=True, exist_ok=True)
    for path in ('usr/lib', 'usr/lib64', 'usr/bin', 'usr/sbin', 'proc'):
        Path(path).mkdir()
        subprocess.run(['mount', '--bind', '/' + path, path], check=True)
        subprocess.run(['mount', '-o', 'remount,bind,ro', path], check=True)
    for name in ('lib', 'lib64', 'bin', 'sbin'):
        Path(name).symlink_to('usr/' + name)
    for name in ('null', 'zero', 'random', 'urandom', 'loop-control'):
        info = Path('/dev', name).stat()
        os.mknod('dev/' + name, info.st_mode, info.st_rdev)
    loop = subprocess.check_output(['losetup', '-f'], text=True).strip()
    os.mknod(loop[1:], stat.S_IFBLK | 0o600, os.makedev(7, int(loop[9:])))
    for name in ('registry-init', 'supervisor'):
        shutil.copy(binaries / name, 'opt/registry')
    for path in ('opt/hirsel/hirsel', 'usr/local/bin/cloudflared'):
        Path(path).write_text(SERVICE)
        Path(path).chmod(0o755)
    Path('etc/hirsel/registry/registry.json').write_text('{"writer_port":8111}')
    Path('etc/hirsel/registry/settings.hdata').touch()
    Path('etc/hirsel/host.hdata').touch()
    Path('length').write_text('0' if mode == 'release' else '10485760')
    group = Path('sys/fs/cgroup')
    (group / 'cgroup.controllers').write_text('memory pids')
    (group / 'cgroup.subtree_control').touch()
    for name in ('writer', 'discovery', 'snapshot_length', 'prepare_directory'):
        pool = group / ('registry-' + name)
        (pool / 'service').mkdir(parents=True)
        for file in ('cgroup.subtree_control', 'cgroup.threads', 'cgroup.procs', 'service/cgroup.procs'):
            (pool / file).touch()
    if mode == 'critical':
        Path('critical').touch()
    if mode in ('symlink', 'critical'):
        Path('data/projection').symlink_to('/tmp')
    if mode == 'writable':
        Path('var/lib/registry').chmod(0o777)
    if mode == 'mounted':
        Path('data/projection').mkdir()
        subprocess.run(['mount', '-t', 'tmpfs', 'tmpfs', 'data/projection'], check=True)
    if mode in ('boot', 'unexpected'):
        tunnel = Path('run/registry-tunnel')
        tunnel.mkdir()
        path = tunnel / 'origin.sock'
        if mode == 'unexpected':
            path.touch()
        else:
            with socket.socket(socket.AF_UNIX) as sock:
                sock.bind(str(path))
            os.chown(path, 11004, 11003)
    os.chroot(root)
    os.chdir('/')
    args = ['/opt/registry/registry-init']
    if mode not in ('boot', 'unexpected', 'critical'):
        args.append('release')
    os.execve(args[0], args, dict(REGISTRY_LOG_DER='bG9n', REGISTRY_STATUS_DER='c3RhdHVz',
                                 AWS_ACCESS_KEY_ID='test-writer', AWS_SECRET_ACCESS_KEY='test-writer',
                                 SNAPSHOT_ACCESS_KEY_ID='test-reader', SNAPSHOT_SECRET_ACCESS_KEY='test-reader',
                                 REGISTRY_TUNNEL_TOKEN='test-connector', EXTRA='must-not-pass'))


def isolated(binaries, mode):
    with tempfile.TemporaryDirectory() as work:
        result = subprocess.run(['unshare', '--mount', '--net', '--pid', '--fork', '--mount-proc',
                                 '--propagation', 'private', sys.executable, '-IB', __file__,
                                 'guest', work, binaries, mode])
        root = Path(work)
        image = root / 'var/lib/registry/search.ext4'
        if mode in ('boot', 'release'):
            size = (4 if mode == 'release' else 2) << 30
            info = image.stat()
            assert info.st_size == size and info.st_blocks * 512 >= size
            assert info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o600
            print('reserved', size)
        else:
            assert not image.exists()
            assert not (root / 'etc/hirsel/registry/discovery-runtime.json').exists()
        return result.returncode


class NativeSupervisorTest(unittest.TestCase):
    def exercise(self, mode, status):
        binaries = Path(os.environ['REGISTRY_SUPERVISOR_BIN']).resolve()
        result = subprocess.run(['sudo', '-n', '/usr/bin/python3', '-IB', __file__,
                                 'isolated', binaries, mode], capture_output=True, text=True)
        self.assertEqual(result.returncode, status, result.stderr)
        self.assertNotIn('Traceback', result.stderr)
        return result.stdout + result.stderr

    def test_restart_backoff_and_privilege_separation(self):
        log = self.exercise('boot', 1)
        self.assertIn('reserved 2147483648', log)
        self.assertIn('funded False', log)
        for name, uid in [('writer', 11001), ('registry_front', 11004), ('cloudflared', 11003)]:
            self.assertIn(f'separated {name} {uid}', log)
            self.assertIn(f'stopped {name} 15', log)
        self.assertEqual(log.count('separated discovery 11002'), 4)
        times = [float(line.split()[1]) for line in log.splitlines() if line.startswith('attempt ')]
        self.assertEqual(len(times), 4)
        for index, delay in enumerate((1, 2, 4)):
            self.assertGreaterEqual(times[index+1] - times[index], delay)
        self.assertEqual([line for line in log.splitlines() if line.startswith('discovery ')], [
            'discovery exited with 17', 'discovery restarting in 1s',
            'discovery exited with 17', 'discovery restarting in 2s',
            'discovery exited with 17', 'discovery restarting in 4s',
            'discovery exited with 17', 'discovery restart budget exhausted',
        ])

    def test_bounded_release_storage_and_public_reads(self):
        log = self.exercise('release', 9)
        self.assertIn('reserved 4294967296', log)
        self.assertIn('funded True', log)
        self.assertIn('separated prepare_directory 11002', log)
        self.assertRegex(log, r'qualification prepare_seconds=\d+\.\d{3} child_peak_rss_kib=[1-9]\d* status=9')
        self.assertNotIn('separated writer', log)

    def test_invalid_volume_refused(self):
        for mode in ('symlink', 'writable', 'mounted'):
            with self.subTest(mode=mode):
                log = self.exercise(mode, 1)
                self.assertIn('projection image or mount point refused', log)
                self.assertNotIn('prepare_directory', log)
                self.assertNotIn('separated discovery', log)

    def test_bad_volume_keeps_discovery_offline_until_critical_exit(self):
        log = self.exercise('critical', 1)
        self.assertIn('discovery unavailable: projection image or mount point refused', log)
        self.assertIn('critical service 11001 exited with 23', log)
        self.assertIn('stopped registry_front 15', log)
        self.assertIn('stopped cloudflared 15', log)
        self.assertNotIn('prepare_directory', log)
        self.assertNotIn('separated discovery', log)

    def test_refuse_unexpected_origin(self):
        log = self.exercise('unexpected', 1)
        self.assertIn('refusing unexpected or live tunnel origin', log)
        self.assertNotIn('separated', log)


if __name__ == '__main__':
    if sys.argv[1:2] == ['guest']:
        guest(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4])
    if sys.argv[1:2] == ['isolated']:
        sys.exit(isolated(Path(sys.argv[2]), sys.argv[3]))
    unittest.main()
