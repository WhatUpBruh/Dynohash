"""Offline tests for the controlled CP7 evaluation inputs and evidence checks."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

from aggregation.config import load_config
from aggregation.store import Store
from controller.adaptive import load_settings, select_candidate
from evaluation import handshake
from evaluation.benign import VICTIM, workload
from evaluation.ground_truth import align, join
from evaluation.metrics import DETECTORS, evaluate
from evaluation.observe import observe
from evaluation.verify import verify
from traffic.capture import digest


class BenignEvaluationTests(unittest.TestCase):
    def test_workloads_offer_equal_total_load_and_an_eligible_move(self):
        owners = {b: DETECTORS[b % 3] for b in range(64)}
        for name, expected in (('balanced', (240, 240, 240)), ('imbalanced', (480, 210, 30))):
            fixture = workload(name)
            self.assertEqual(fixture, workload(name))
            rates = dict.fromkeys(owners, 0)
            rates.update({fixture['buckets'][p]: rate for p, rate in fixture['ports'].items()})
            loads = {d: sum(rates[b] for b in owners if owners[b] == d) for d in DETECTORS}
            self.assertEqual(tuple(loads.values()), expected)
            self.assertEqual(sum(loads.values()), 720)
            candidate = select_candidate(loads, rates, owners, load_settings(), 0, {})
            if name == 'balanced':
                self.assertIsNone(candidate)
            else:
                self.assertEqual((candidate['source'], candidate['destination']), ('d1', 'd3'))
                self.assertEqual(candidate['predicted_loads'], {'d1': 240, 'd2': 210, 'd3': 270})

    def test_fixture_reports_drive_real_aggregation_and_scoring(self):
        config = load_config()
        clock = [9.1]
        store = Store(config, clock=lambda: clock[0])
        labels, receipts = [], []
        for i, (label, packets) in enumerate((
                ('attack', 500), ('attack', 499), ('benign', 500), ('benign', 499))):
            start = 10 + i
            clock[0] = start + 1
            flow = ('10.0.0.1', VICTIM, 41000 + i, 9002, 17)
            labels.append(dict(flow=flow, victim_ip=VICTIM, label=label,
                               capture_start_ns=i, capture_end_ns=i + 1))
            receipts.append(dict(flow=flow, capture_ns=i, transmit_ns=start * 10**9))
            for index, detector in enumerate(DETECTORS):
                report = dict(schema_version=1, detector_id=detector,
                              session_id=str(UUID(int=index + 1)), sequence_number=start,
                              window_start=start, window_end=start + 1, truncated=False,
                              victims=[dict(victim_ip=VICTIM, packets=packets, bytes=74 * packets,
                                            udp_packets=packets, tcp_packets=0)])
                self.assertEqual(store.submit(report, config['peers'][detector]), 'accepted')
        clock[0] = 17
        store.advance()
        windows = [w for w in store.history if w['victims']]
        self.assertEqual([w['verdict'] for w in windows],
                         ['threshold_exceeded', 'below_threshold'] * 2)
        result = evaluate(join(windows, align(receipts, labels, config['window_seconds']), config))
        self.assertEqual([result['counts'][key] for key in ('tp', 'tn', 'fp', 'fn')], [1] * 4)
        self.assertEqual(result['f1'], .5)

    def test_combined_evidence_rejects_wrong_readback_and_import_counts(self):
        fixture = workload('imbalanced')
        owners = {str(b): DETECTORS[b % 3] for b in range(64)}
        ports = list(fixture['ports'])
        moved = str(fixture['buckets'][ports[0]])
        before = dict(pid=12, process_start_ticks='10', pipeline='digest', mode='dynohash',
                      assignments=owners)
        after = dict(before, assignments=dict(owners, **{moved: 'd3'}))
        proof = dict(imported_packets_total=4, imported_bytes_total=296, imported_flow_bin_records=1)
        event = dict(bucket_id=int(moved), source='d1', destination='d3', transfer_id='test',
                     outcome='success', p4_modify_calls=1, original_assignments=owners,
                     started_at=5, completed_at=6, exported_flow_bin_records=1,
                     snapshot={'state': {'packets_total': 4, 'bytes_total': 296}},
                     source_boot_id='source', destination_boot_id='destination',
                     verification=dict(ownership=True, state=True, destination={'proof': proof}))
        readers = {name: {'fresh': True} for name in DETECTORS}
        decision = dict(timestamp=5, status='migrated', mode='live', bucket_rates_pps={moved: 1},
                        candidate=dict(bucket=int(moved), source='d1', destination='d3'),
                        detectors=readers, state_transfer={'transfer_id': 'test'})
        state = {'d1': {moved: dict(boot_id='source', state={'packets_total': 5})},
                 'd3': {moved: dict(boot_id='destination', state={'packets_total': 9})}}

        def sample(timestamp, counts):
            return dict(timestamp=timestamp, detectors={
                name: dict(session_id=name, packets=count, ethernet_bytes=74 * count,
                           cpu_seconds=None, resident_memory_bytes=None)
                for name, count in zip(DETECTORS, counts)})

        windows = []
        for start, counts in ((3, (15, 10, 10)), (7, (0, 0, 5))):
            windows.append(dict(window_start=start, window_end=start + 1, complete=True,
                                victims={VICTIM: {'packets': sum(counts)}}, reports={
                                    name: {'victims': [{'packets': count}]}
                                    for name, count in zip(DETECTORS, counts)}))
        record = dict(experiment_id='test', mode='dynohash', repeat=1, workload='imbalanced',
                      origin='synthetic', samples=[sample(1, (0, 0, 0)), sample(10, (15, 10, 15))],
                      windows=windows, successful_transmissions=40, migrations=[event],
                      migration_counters=[dict(name='dynohash_controller_migrations_total',
                                               labels={'outcome': outcome}, delta=count)
                                          for outcome, count in (('attempt', 1), ('success', 1), ('failure', 0))],
                      sender=dict(counts=dict.fromkeys(ports, 10), started_at=2, ended_at=9,
                                  bmv2_pid=12, bucket_state=state))
        self.assertEqual(verify(fixture, record, before, after, [decision])['status'], 'PASSED')
        with self.assertRaisesRegex(ValueError, 'full-table'):
            verify(fixture, record, before, before, [decision])
        corrupted = deepcopy(record)
        corrupted['sender']['bucket_state']['d3'][moved]['state']['packets_total'] += 4
        with self.assertRaisesRegex(ValueError, 'retain history'):
            verify(fixture, corrupted, before, after, [decision])


class BenignHandshakeTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.result = self.root / 'repeat-001'
        live = self.root / 'live-001'
        live.mkdir()
        handshake.publish(live, 'switch-before.json', dict(mode='dynohash', pid=123))
        self.fixture = workload('imbalanced')
        handshake.publish(self.root, 'fixture.json', self.fixture)
        path = self.root / 'fixture.json'
        self.manifest = dict(
            created_at='1970-01-01T00:00:01+00:00', comparison_key='fixture',
            fixture=str(path), configuration=dict(
                experiment_id='dynohash-imbalanced', repeat_count=1, mode='dynohash',
                workload='imbalanced', workload_origin='synthetic', fixture_sha256=digest(path),
                fixture_evidence='oracle', fixture_evidence_sha256='verified',
                warmup_seconds=5, measurement_seconds=34, drain_seconds=3),
            settings={name: dict(path=str(path), sha256=digest(path), settings=settings)
                      for name, settings in {
                          'state_config': dict(enabled=True, port=8094,
                                               journal_directory=str(self.root / 'journal')),
                          'aggregation_config': dict(
                              aggregator_port=8092, detector_metrics_port=9106,
                              controller_metrics_port=9107, grace_seconds=2,
                              window_seconds=2, retention_windows=100),
                      }.items()})
        handshake.publish(self.root, 'manifest.json', self.manifest)
        self.now = 100
        self.tick = lambda: None
        self.clock = SimpleNamespace(time=lambda: self.now, monotonic=lambda: self.now, sleep=self.sleep)

    def sleep(self, seconds):
        self.now += seconds
        self.tick()

    def fetch(self, url):
        if url.endswith('/health'):
            return '{"status":"ok"}'
        if url.endswith('/status'):
            return '{"detectors":{"d1":{"stale":false}},"counts":{"received":0}}'
        if url.endswith(('/alerts', '/windows')):
            return '[]'
        self.assertTrue(url.endswith('/metrics'))
        return ('process_start_time_seconds 5\n'
                'dynohash_detector_observed_packets_total 0\n'
                'dynohash_detector_observed_bytes_total 0\n')

    def run_observer(self):
        with (patch('evaluation.observe.fetch', side_effect=self.fetch),
              patch('evaluation.observe.time', self.clock), patch.object(handshake, 'time', self.clock)):
            return observe(self.root, 1)

    def simulate_sender(self, fault=None):
        attempt = handshake.read(self.result, 'observer-attempt.json')
        if attempt is None:
            return
        attempt_id = attempt['attempt_id']
        if self.now >= 103 and not (self.result / 'sender-ready.json').exists():
            self.assertFalse((self.result / 'measurement-start.json').exists())
            if fault == 'validation':
                handshake.publish(self.result, 'sender-failure.json',
                                  dict(attempt_id=attempt_id, reason='fixture verification failed'))
                return
            handshake.publish(self.result, 'sender-ready.json', dict(
                attempt_id='stale' if fault == 'stale' else attempt_id,
                bmv2_pid=456 if fault == 'pid' else 123))
        release = handshake.read(self.result, 'measurement-start.json')
        if release is None or self.now < release['release_at'] or fault == 'no launch':
            return
        if not (self.result / 'sender-started.json').exists():
            handshake.publish(self.result, 'sender-started.json', dict(
                attempt_id=attempt_id, started_at=release['release_at'],
                launched_at=release['release_at']))
        if fault == 'exit':
            handshake.publish(self.result, 'sender-failure.json',
                              dict(attempt_id=attempt_id, reason='sender child exited'))
        # A receipt may be delayed by DynoHash post-send state reads.
        if self.now >= release['release_at'] + 31 and not (self.result / 'sender.json').exists():
            if fault == 'no receipt':
                return
            if fault == 'receipt syntax':
                (self.result / 'sender.json').write_text('{')
                return
            handshake.publish(self.result, 'sender.json', dict(
                started_at=release['release_at'],
                bmv2_pid=456 if fault == 'receipt identity' else 123, bucket_state={},
                ended_at=release['release_at'] + (40 if fault == 'late receipt' else 24),
                counts={port: rate * (20 if fault == 'count' else 24)
                        for port, rate in self.fixture['ports'].items()}))

    def test_observer_waits_before_warmup_and_preserves_measurement(self):
        self.tick = self.simulate_sender
        self.assertEqual(self.run_observer(), self.result)
        record = handshake.read(self.result, 'record.json')
        first, last = record['samples'][0], record['samples'][-1]
        self.assertGreaterEqual(first['timestamp'], 108)
        self.assertEqual(last['timestamp'] - first['timestamp'], 34)
        self.assertEqual(record['sender']['started_at'] - first['scrape_finished_at'], 2)
        self.assertEqual(record['successful_transmissions'], 720 * 24)
        self.assertEqual(record['finished_at'] - last['timestamp'], 3)
        before = {p.name: p.read_bytes() for p in self.result.iterdir()}
        with self.assertRaises(FileExistsError):
            self.run_observer()
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.result.iterdir()})

    def test_missing_sender_fails_before_baseline(self):
        with self.assertRaisesRegex(TimeoutError, 'sender unavailable'):
            self.run_observer()
        self.assertEqual(self.now, 115)
        self.assertFalse((self.result / 'measurement-start.json').exists())
        failed = (self.result / 'failure.json').read_bytes()
        with self.assertRaises(FileExistsError):
            self.run_observer()
        self.assertEqual((self.result / 'failure.json').read_bytes(), failed)

        archive = self.root / 'failed-attempts'
        self.result.rename(archive)
        self.tick = self.simulate_sender
        self.assertEqual(self.run_observer(), self.result)
        self.assertEqual((archive / 'failure.json').read_bytes(), failed)

    def test_reports_faults_without_success_record(self):
        for fault, reason in (
                ('validation', 'sender failed: fixture verification failed'),
                ('stale', 'does not match the current attempt'),
                ('pid', 'PID differs'),
                ('no launch', 'did not acknowledge launch'),
                ('exit', 'sender failed: sender child exited'),
                ('no receipt', 'sender receipt missing'),
                ('receipt syntax', 'malformed sender.json'),
                ('receipt identity', 'does not match the acknowledged launch'),
                ('late receipt', 'outside the measurement interval'),
                ('count', 'more than 2%')):
            with self.subTest(fault=fault):
                self.tick = lambda: self.simulate_sender(fault)
                with self.assertRaisesRegex((ValueError, RuntimeError, TimeoutError), reason):
                    self.run_observer()
                failure = handshake.read(self.result, 'failure.json')
                self.assertRegex(failure['reason'], reason)
                self.assertFalse((self.result / 'record.json').exists())
                if fault in ('validation', 'stale', 'pid'):
                    self.assertFalse((self.result / 'measurement-start.json').exists())
                if fault in ('no launch', 'exit'):
                    self.assertLess(self.now, 113 + 5)
                self.result.rename(self.root / fault)
                self.now = 100

    def test_atomic_publication_preserves_existing_message(self):
        self.result.mkdir()
        with self.assertRaises(TypeError):
            handshake.publish(self.result, 'test.json', dict(value=object()))
        self.assertEqual(list(self.result.iterdir()), [])
        handshake.publish(self.result, 'test.json', dict(value=1))
        with self.assertRaises(FileExistsError):
            handshake.publish(self.result, 'test.json', dict(value=2))
        self.assertEqual(handshake.read(self.result, 'test.json'), dict(value=1))

    def run_sender(self, host, fetch=None):
        spec = importlib.util.spec_from_file_location(
            'checkpoint7_sender', 'tests/topology/checkpoint7_evaluation.py')
        sender = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sender)
        switch = Mock(pid=123)
        switch.poll.return_value = None
        net = Mock(dynohash_switch=switch)
        net.get.return_value = host
        with (patch.object(sender.os, 'geteuid', return_value=0),
              patch.object(sender, 'check_topology'),
              patch('detectors.bucket_hash.verify_evidence', return_value='verified'),
              patch('evaluation.observe.fetch', side_effect=fetch),
              patch('time.monotonic', self.clock.monotonic), patch('time.time', self.clock.time),
              patch('time.sleep', self.clock.sleep)):
            return sender.send_benign(net, self.root, 1, allow_live=True)

    def publish_attempt(self, repeat=1):
        self.result.mkdir()
        handshake.publish(self.result, 'observer-attempt.json', dict(
            attempt_id='test', experiment_id='dynohash-imbalanced',
            repeat=repeat, bmv2_pid=123, ready_deadline=self.now + 15))

    def release_sender(self):
        if (self.result / 'sender-ready.json').exists() and not (self.result / 'measurement-start.json').exists():
            handshake.publish(self.result, 'measurement-start.json', dict(
                attempt_id='test', release_at=self.now + 2, launch_deadline=self.now + 4))

    def test_sender_queued_first_and_collects_state_after_send(self):
        host = Mock()
        counts = {port: rate * 24 for port, rate in self.fixture['ports'].items()}

        def tick():
            if self.now >= 102 and not self.result.exists():
                self.publish_attempt()
            self.release_sender()

        def spawn(*args, stdout, **kwargs):
            release = handshake.read(self.result, 'measurement-start.json')
            self.assertGreaterEqual(self.now, release['release_at'])
            stdout.write(json.dumps(dict(elapsed_seconds=24, counts=counts)))
            stdout.flush()
            child = Mock(returncode=0)
            child.poll.side_effect = [None, 0, 0]
            child.wait.side_effect = lambda **kwargs: self.sleep(24)
            return child

        def fetch(url):
            self.assertTrue((self.result / 'sender-started.json').exists())
            self.assertFalse((self.result / 'sender.json').exists())
            return '{"state":{}}'

        self.tick = tick
        host.popen.side_effect = spawn
        self.assertEqual(self.run_sender(host, fetch), counts)
        self.assertEqual(len(handshake.read(self.result, 'sender.json')['bucket_state']), 3)
        before = {p.name: p.read_bytes() for p in self.result.iterdir()}
        with self.assertRaisesRegex(TimeoutError, 'readiness window already expired'):
            self.run_sender(host)
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.result.iterdir()})
        host.popen.assert_called_once()

    def test_sender_timeout_waiting_for_observer_and_for_release(self):
        host = Mock()
        with self.assertRaisesRegex(TimeoutError, 'observer unavailable'):
            self.run_sender(host)
        self.assertFalse(self.result.exists())
        self.publish_attempt()
        with self.assertRaisesRegex(TimeoutError, 'did not release'):
            self.run_sender(host)
        host.popen.assert_not_called()
        self.assertEqual(handshake.read(self.result, 'sender-failure.json')['attempt_id'], 'test')

    def test_sender_rejects_wrong_repeat_and_expired_release(self):
        host = Mock()
        self.publish_attempt(repeat=2)
        with self.assertRaisesRegex(ValueError, 'does not match the reservation, repeat or BMv2 PID'):
            self.run_sender(host)
        self.assertFalse((self.result / 'sender-ready.json').exists())
        self.result.rename(self.root / 'wrong-repeat')

        self.publish_attempt()
        handshake.publish(self.result, 'measurement-start.json', dict(
            attempt_id='test', release_at=self.now - 4, launch_deadline=self.now - 2))
        with self.assertRaisesRegex(TimeoutError, 'missed its measurement release window'):
            self.run_sender(host)
        host.popen.assert_not_called()

    def test_sender_duplicate_claim_and_child_cleanup(self):
        host = Mock()
        self.publish_attempt()
        child = host.popen.return_value
        child.poll.return_value = None

        def wait(timeout):
            if timeout <= handshake.POLL_SECONDS:
                handshake.publish(self.result, 'failure.json', dict(reason='observer interrupted'))
                raise subprocess.TimeoutExpired('sender', timeout)
            return -15

        child.wait.side_effect = wait
        self.tick = self.release_sender
        with self.assertRaisesRegex(RuntimeError, 'observer failed: observer interrupted'):
            self.run_sender(host)
        child.terminate.assert_called_once()
        self.assertFalse((self.result / 'sender.json').exists())
        before = {p.name: p.read_bytes() for p in self.result.iterdir()}
        # A duplicate is rejected before it can replace the log even before a terminal failure.
        with patch.object(handshake, 'check_peer'):
            with self.assertRaises(FileExistsError):
                self.run_sender(host)
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.result.iterdir()})
