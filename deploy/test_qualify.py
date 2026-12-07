import argparse
import base64
import contextlib
import hashlib
import io
import json
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


DEPLOY = Path(__file__).resolve().parent
QUALIFY = Path(__file__).with_name('qualify.py')
sys.path.insert(0, str(Path(__file__).resolve().parent))
import projection_volume
import qualify
import registry_config
import start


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


class ProjectionVolumeTest(unittest.TestCase):
    def test_prepare_keeps_store_funding_fixed_when_the_volume_grows(self):
        probe = SimpleNamespace(communicate=lambda: (b"0\n", b""), returncode=0)
        preparation = SimpleNamespace(wait=lambda: 0)
        with tempfile.TemporaryDirectory() as directory:
            runtime = Path(directory) / 'discovery-runtime.json'
            for size, public_reads in ((2 << 30, False), (4 << 30, True)):
                with (patch.object(start, 'DISCOVERY_RUNTIME', runtime),
                      patch.object(start, 'snapshot_env', return_value={}),
                      patch.object(start, 'launch', side_effect=[probe, preparation]) as launch,
                      patch.object(projection_volume, 'provision'),
                      patch.object(start.os, 'statvfs', return_value=SimpleNamespace(
                          f_blocks=size // 4096, f_frsize=4096))):
                    self.assertEqual(start.prepare([], public_reads=public_reads), 0)
                self.assertEqual(launch.call_args.args[0], 'prepare_directory')
                self.assertEqual(json.loads(runtime.read_text()), {
                    'projection_volume_bytes': size,
                    'projection_store_bytes': start.PROJECTION_STORE_BYTES,
                    'public_reads': public_reads,
                })

    def test_zero_snapshot_uses_full_allowance(self):
        self.assertEqual(projection_volume.image_bytes(0), projection_volume.MAX_BYTES)

    def test_small_and_medium_zstd_snapshots_provision_headroom(self):
        # Small compressed snapshots stay at the 2 GiB floor (well above 1 GiB head-36 ceiling).
        self.assertEqual(projection_volume.image_bytes(10 << 20), 2 << 30)
        self.assertEqual(projection_volume.image_bytes(50 << 20), 2 << 30)
        # Head-36/50-range compressed snapshots (~80-150 MiB) get 3.25-4 GiB loop images.
        size_80m = projection_volume.image_bytes(80 << 20)
        self.assertEqual(size_80m % projection_volume.ALIGN, 0)
        self.assertGreaterEqual(size_80m, 3 << 30)
        self.assertLessEqual(size_80m, projection_volume.MAX_BYTES)
        # Conservative expansion above MAX_BYTES clamps to MAX_BYTES rather than refusing early
        # when the compressed snapshot itself still fits easily in 4 GiB.
        self.assertEqual(projection_volume.image_bytes(150 << 20), projection_volume.MAX_BYTES)
        self.assertEqual(projection_volume.image_bytes(500 << 20), projection_volume.MAX_BYTES)

    def test_impossible_and_negative_snapshots_refuse(self):
        with self.assertRaises(ValueError):
            projection_volume.image_bytes(-1)
        # A 2 GiB compressed snapshot cannot fit in a 4 GiB image even at 1:1 expansion.
        with self.assertRaises(OSError):
            projection_volume.image_bytes(2 << 30)


class SupervisorTest(unittest.TestCase):
    def service(self, code):
        service = subprocess.Popen([sys.executable, '-c', code], start_new_session=True)
        self.addCleanup(service.wait, timeout=5)
        self.addCleanup(lambda: service.terminate() if service.poll() is None else None)
        return service

    def test_repeated_discovery_exit_exhausts_restarts_and_stops_ingress(self):
        for sig in (signal.SIGINT, signal.SIGTERM):
            self.addCleanup(signal.signal, sig, signal.getsignal(sig))
        writer = self.service('import signal; signal.pause()')
        front = self.service('import signal; signal.pause()')
        runs = []

        def discovery():
            service = self.service('raise SystemExit(17)')
            runs.append(service)
            return service

        with contextlib.redirect_stderr(io.StringIO()) as notice:
            self.assertEqual(start.supervise({'writer': writer, 'front': front}, discovery), 1)
        self.assertEqual([service.returncode for service in runs], [17] * 4)
        self.assertEqual(notice.getvalue().splitlines(), [
            'discovery exited with 17', 'discovery restarting in 1s',
            'discovery exited with 17', 'discovery restarting in 2s',
            'discovery exited with 17', 'discovery restarting in 4s',
            'discovery exited with 17', 'discovery restart budget exhausted',
        ])
        for service in (writer, front):
            self.assertEqual(service.wait(timeout=5), -signal.SIGTERM)


if __name__ == '__main__':
    unittest.main()
