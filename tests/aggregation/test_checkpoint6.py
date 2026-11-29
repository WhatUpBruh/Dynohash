import copy
import json
from pathlib import Path
import shutil
import subprocess
from threading import Thread
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4

from prometheus_client.parser import text_string_to_metric_families

from aggregation.config import load_config
from aggregation.metrics import ControllerMetrics, DetectorMetrics, aggregate_metrics, render, serve_metrics
from aggregation.observations import OBSERVATIONS, Observations
from aggregation.server import make_server
from aggregation.store import Store
from detectors.bucket_hash import bucket_for
from detectors.bucket_state import StateStore, load_state_config
from detectors.statistics import Statistics

VICTIM = '10.0.1.100'
OTHER = '10.0.1.101'
FLOW = ('10.0.0.1', VICTIM, 40009, 9000, 17)
DETECTOR = json.loads(Path('config/checkpoint3.json').read_text())


def row(ip=VICTIM, count=60):
    return dict(victim_ip=ip, packets=count, bytes=count*74, tcp_packets=0, udp_packets=count)


def report(name, window=101, *victims):
    return dict(schema_version=1, detector_id=name, session_id=str(uuid4()), sequence_number=window,
                window_start=window, window_end=window+1, truncated=False, victims=list(victims))


class AggregationTests(unittest.TestCase):
    def setUp(self):
        self.now = 100.5
        self.config = dict(load_config(), threshold_pps=150, retention_windows=4)
        self.store = Store(self.config, lambda: self.now)
        self.now = 102

    def finish(self, now=104):
        self.now = now
        self.store.advance()
        return self.store.history[-1]

    def test_sum_independent_victims_and_empty_report(self):
        self.store.submit(report('d1', 101, row(), row(OTHER, 4)))
        self.store.submit(report('d2', 101, row()))
        self.store.submit(report('d3', 101, row()))
        window = self.finish()
        self.assertTrue(window['complete'])
        self.assertEqual(window['victims'][VICTIM]['packets'], 180)
        self.assertEqual(window['victims'][VICTIM]['bytes'], 13320)
        self.assertEqual(window['victims'][OTHER]['packets'], 4)
        self.assertEqual([a['victim_ip'] for a in self.store.alerts], [VICTIM])

    def test_out_of_order_restart_and_empty_report(self):
        self.now = 103
        for name in self.store.ids:
            self.store.submit(report(name, 102))
            self.store.submit(report(name, 101))
        self.finish(105)
        self.assertEqual([w['window_start'] for w in self.store.history], [101, 102])
        self.assertTrue(all(w['complete'] and not w['victims'] for w in self.store.history))

    def test_duplicates_before_and_after_finalization_and_late(self):
        first = report('d1', 101, row())
        self.assertEqual(self.store.submit(first), 'accepted')
        self.assertEqual(self.store.submit(copy.deepcopy(first)), 'duplicate')
        with self.assertRaises(ValueError):
            self.store.submit(report('d1', 101, row()))
        self.finish()
        self.assertEqual(self.store.submit(first), 'duplicate')
        self.assertEqual(self.store.submit(report('d2', 101)), 'late')
        self.finish(105)
        self.assertEqual(self.store.counts['packets'], 60)
        self.assertEqual(self.store.counts['bytes'], 4440)
        self.assertEqual(self.store.counts['duplicate'], 2)
        self.assertEqual(self.store.counts['alerts'], 0)

    def test_missing_incomplete_indeterminate_and_freshness(self):
        self.store.submit(report('d1'))
        self.assertFalse(self.store.status()['detectors']['d1']['stale'])
        self.assertTrue(self.store.status()['detectors']['d2']['stale'])
        window = self.finish()
        self.assertFalse(window['complete'])
        self.assertEqual(window['missing_detectors'], ['d2', 'd3'])
        self.assertEqual(window['verdict'], 'indeterminate')
        self.assertFalse(self.store.alerts)
        self.finish(106)
        self.assertTrue(self.store.status()['detectors']['d1']['stale'])

    def test_malformed_invalid_detector_boundaries_and_counts(self):
        valid = report('d1', 101, row())
        for bad in (None, [], {}, dict(valid, schema_version=True), dict(valid, detector_id='d4'),
                    dict(valid, session_id='restart'), dict(valid, window_end=103),
                    dict(valid, sequence_number=0), dict(valid, victims=[row(), row()]),
                    dict(valid, victims=[dict(row(), victim_ip='192.168.01.1')]),
                    dict(valid, victims=[dict(row(), packets=-1)]),
                    dict(valid, victims=[dict(row(), bytes=-1)]),
                    dict(valid, victims=[dict(row(), udp_packets=100)]),
                    report('d1', 102)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.store.submit(bad)
        with self.assertRaises(ValueError):
            self.store.submit(valid, self.config['peers']['d2'])
        self.assertFalse(self.store.open)

    def test_incomplete_positive_cooldown_and_byte_rule(self):
        self.config['threshold_bytes_per_second'] = 1000
        self.store.submit(report('d1', 101, row()))
        self.finish()
        alert, = self.store.alerts
        self.assertFalse(alert['complete'])
        self.assertEqual(alert['rules'], ['byte_rate'])
        self.assertEqual(alert['missing_detectors'], ['d2', 'd3'])
        self.store.submit(report('d1', 103, row()))
        self.finish(106)
        self.assertEqual(len(self.store.alerts), 1)
        self.now = 113
        self.store.submit(report('d1', 112, row()))
        self.finish(115)
        self.assertEqual(len(self.store.alerts), 2)

    def test_below_threshold_independent_victims(self):
        self.store.submit(report('d1', 101, row(), row(OTHER)))
        self.store.submit(report('d2', 101, row(), row(OTHER)))
        self.store.submit(report('d3', 101))
        self.assertEqual(self.finish()['verdict'], 'below_threshold')
        self.assertFalse(self.store.alerts)

    def test_distributed_below_local(self):
        for name in self.store.ids:
            stats = Statistics(DETECTOR)
            for _ in range(60):
                stats.observe(FLOW, 74, now=stats.started + 1)
            result = stats.snapshot(name, now=stats.started + 3.5)
            self.assertLess(result['packet_rate_pps'], DETECTOR['threshold_pps'])
            self.assertFalse(result['alerts'])
            self.store.submit(report(name, 101, row(count=result['packets_processed_total'])))
        self.assertEqual(self.finish()['verdict'], 'threshold_exceeded')
        self.assertEqual(len(self.store.alerts), 1)

    def test_retention_and_clock_rollback(self):
        first = report('d1', 101, row())
        self.store.submit(first)
        self.finish(100000)
        self.assertEqual(len(self.store.history), 4)
        self.assertFalse(self.store.open)
        self.assertEqual(self.store.counts['packets'], 60)
        self.assertEqual(self.store.counts['incomplete'], 99897)
        self.now = 102
        self.assertEqual(self.store.submit(first), 'late')
        self.store.advance()
        self.assertEqual(self.store.counts['packets'], 60)

    def test_truncated_reports_cannot_confirm_zero(self):
        self.store.submit(dict(report('d1'), truncated=True))
        self.store.submit(report('d2'))
        self.store.submit(report('d3'))
        window = self.finish()
        self.assertFalse(window['complete'])
        self.assertFalse(window['missing_detectors'])
        self.assertEqual(window['truncated_detectors'], ['d1'])


class ObservationTests(unittest.TestCase):
    def setUp(self):
        self.now = 100.5
        self.config = load_config()
        self.clock = lambda: self.now

    def test_boundaries_retry_identity_and_bounded_buffer(self):
        observations = Observations('d1', self.config, self.clock)
        observations.observe(FLOW, 74)
        self.now = 101
        observations.observe(FLOW, 74)
        self.now = 102
        observations.observe(FLOW, 84)
        first = observations.next_report()
        self.assertIs(first, observations.next_report())
        self.assertEqual(first['victims'], [row(count=1)])
        observations.acknowledge(first)
        self.now = 103
        self.assertEqual(observations.next_report()['victims'][0]['bytes'], 84)
        self.now = 10000
        observations.next_report()
        self.assertEqual(len(observations.pending), self.config['pending_reports'])

    def test_real_import_and_retry_never_report_history(self):
        aggregate = Store(self.config, self.clock)
        source = Observations('d1', self.config, self.clock)
        destination = Observations('d2', self.config, self.clock)
        state = dict(load_state_config(), enabled=True)
        stores = {n: StateStore(n, state, DETECTOR, 'test',
                                 wall=self.clock, monotonic=self.clock) for n in ('d1', 'd2')}
        self.now = 101.1
        for _ in range(10):
            stores['d1'].observe(FLOW, 74)
            source.observe(FLOW, 74)
        self.now = 102.1
        aggregate.submit(source.next_report())
        old = destination.next_report()
        self.assertFalse(old['victims'])
        aggregate.submit(old)
        destination.acknowledge(old)
        common = dict(bucket_id=bucket_for(FLOW), transfer_id=str(uuid4()))
        snapshot = stores['d1'].handle('export', dict(common, server_id='d1', destination='d2'))['snapshot']
        dst = dict(common, server_id='d2')
        stores['d2'].handle('prepare', dict(dst, snapshot=snapshot))
        commit = dict(dst, owner='d2', ownership_digest='0' * 64)
        self.assertEqual(stores['d2'].handle('commit', commit), stores['d2'].handle('commit', commit))
        self.assertEqual(stores['d2'].summary(common['bucket_id'])['packets_total'], 10)
        self.now = 103.1
        imported = destination.next_report()
        self.assertEqual(sum(r['packets'] for r in imported['victims']), 0)
        self.assertEqual(sum(r['bytes'] for r in imported['victims']), 0)
        aggregate.submit(imported)
        destination.acknowledge(imported)
        stores['d2'].observe(FLOW, 74)
        destination.observe(FLOW, 74)
        self.now = 104.1
        aggregate.submit(destination.next_report())
        self.now = 106.1
        aggregate.advance()
        self.assertEqual(aggregate.counts['packets'], 11)
        self.assertEqual(aggregate.counts['bytes'], 814)


class MonitoringTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which('promtool'), 'native promtool unavailable')
    def test_prometheus_config(self):
        subprocess.run(['promtool', 'check', 'config', 'monitoring/prometheus/prometheus.yml'],
                       check=True, capture_output=True, text=True, timeout=10)

    def test_dashboard_metric_contract_and_bounded_cardinality(self):
        config = load_config()
        store = Store(config, lambda: 100)
        registries = [ControllerMetrics(store.ids).registry, DetectorMetrics().registry, aggregate_metrics(store)]
        names = {'up'}
        for registry in registries:
            for family in text_string_to_metric_families(render(registry)[0].decode()):
                names.update(sample.name for sample in family.samples)
        names.add('dynohash_controller_buckets')  # Created on the first verified read.
        dashboard = json.loads(Path('monitoring/grafana/dashboards/dynohash-overview.json').read_text())
        import re
        self.assertGreaterEqual(len(dashboard['panels']), 13)
        for panel in dashboard['panels']:
            for target in panel['targets']:
                self.assertLessEqual(set(re.findall(r'\b(?:dynohash_|process_cpu_)\w+', target['expr'])), names)
        self.assertFalse(any('drop' in name or 'queue' in name for name in names))
        collector = registries[-1]
        initial = render(collector)[0].count(b'\n')
        for i in range(100):
            store.latest['d1'] = 100
            store.last_alert[f'10.1.0.{i}'] = 100
        updated = render(collector)[0]
        self.assertEqual(initial, updated.count(b'\n'))
        self.assertNotIn(b'10.1.0.', updated)

    def test_real_metrics_and_ingestion_endpoints(self):
        config = dict(load_config(), threshold_pps=1)
        config['peers']['d1'] = '127.0.0.1'
        now = [100.5]
        store = Store(config, lambda: now[0])
        aggregator = make_server(('127.0.0.1', 0), store)
        thread = Thread(target=aggregator.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(aggregator.server_close)
        self.addCleanup(aggregator.shutdown)
        detector = DetectorMetrics()
        controller = ControllerMetrics(store.ids)
        detector.packets.inc(3)
        with controller.measure_migration():
            self.assertIn(b'dynohash_controller_migration_active 1.0', render(controller.registry)[0])
        with self.assertRaises(RuntimeError), controller.measure_migration():
            raise RuntimeError('test failure')
        self.assertIn(b'dynohash_controller_migration_active 0.0', render(controller.registry)[0])
        self.assertIn(b'dynohash_controller_migrations_total{outcome="failure"} 1.0',
                      render(controller.registry)[0])
        for metrics, expected in ((detector, 'dynohash_detector_observed_packets_total 3.0'),
                                  (controller, 'dynohash_controller_migrations_total{outcome="success"} 1.0')):
            server = serve_metrics('127.0.0.1', 0, metrics.registry)
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            with urlopen(f'http://127.0.0.1:{server.server_port}/metrics', timeout=2) as response:
                self.assertIn(expected, response.read().decode())
        base = f'http://127.0.0.1:{aggregator.server_port}'
        now[0] = 102
        request = Request(base + OBSERVATIONS, json.dumps(report('d1', 101, row())).encode(),
                          {'Content-Type': 'application/json'})
        for expected in ('accepted', 'duplicate'):
            with urlopen(request, timeout=2) as response:
                self.assertEqual(json.load(response)['status'], expected)
        with self.assertRaises(HTTPError) as error:
            urlopen(Request(base + OBSERVATIONS, b'{', {'Content-Type': 'application/json'}), timeout=2)
        self.assertEqual(error.exception.code, 400)
        error.exception.close()
        now[0] = 104
        with urlopen(base + '/metrics', timeout=2) as response:
            content = response.read().decode()
        self.assertIn('dynohash_aggregator_packets_total 60.0', content)
        self.assertIn('dynohash_aggregator_reports_duplicate_total 1.0', content)
        self.assertIn('dynohash_aggregator_reports_invalid_total 1.0', content)
        self.assertIn('dynohash_aggregator_windows_total{status="incomplete"} 1.0', content)
