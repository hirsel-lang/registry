import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


QUALIFY = Path(__file__).with_name('qualify.py')


class OffloadTest(unittest.TestCase):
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
        with tempfile.TemporaryDirectory() as directory:
            paths = [Path(directory) / filename for filename in ('origin.jsonl', 'edge.jsonl')]
            for path, rows in zip(paths, (origin, edge)):
                path.write_text(''.join(json.dumps(row) + '\n' for row in rows))
            result = subprocess.run([sys.executable, QUALIFY, 'summarize', *paths, '--run', run],
                                    check=False, capture_output=True, text=True)
        return result.returncode, [json.loads(line) for line in result.stdout.splitlines()]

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


if __name__ == '__main__':
    unittest.main()
