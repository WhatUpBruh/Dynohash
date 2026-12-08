import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from controller.core import BucketController, ControllerError, load_config
from evaluation.analyze import analyze, summarize
from evaluation.ground_truth import align, join
from evaluation.metrics import evaluate, interval, load_metrics
from evaluation.observe import observe
from evaluation.runner import reserve
from traffic.capture import Capture, classify, digest
from traffic.preprocess import discover, inventory, prepare

FLOW = ('192.0.2.1', '192.0.2.2', 1234, 4321, 17)


def fixture(path):
    ethernet = bytes.fromhex('0200000000010000000000010800')
    ip = bytes.fromhex('4500001c0000000040110000c0000201c0000202')
    udp = struct.pack('!HHHH', 1234, 4321, 8, 0)
    frame = ethernet + ip + udp
    fragmented = frame[:20] + bytes.fromhex('2000') + frame[22:]
    with path.open('wb') as stream:
        stream.write(bytes.fromhex('d4c3b2a1') + struct.pack('<HHIIII', 2, 4, 0, 0, 65535, 1))
        for index, data in enumerate((frame, fragmented, frame[:-1], frame)):
            stream.write(struct.pack('<IIII', 10 + index, 123, len(data), len(frame)))
            stream.write(data)


class CaptureTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        self.pcap = self.root / 'capture-without-extension'
        fixture(self.pcap)

    def test_discover_and_inventory(self):
        (self.root / 'readme.txt').write_text('not a capture')
        self.assertEqual(list(discover(self.root)), [self.pcap])
        result = inventory(self.pcap)
        self.assertEqual(result['dispositions'], {'udp': 2, 'fragmented': 1, 'snaplen_truncated': 1})
        self.assertEqual(result['unique_supported_flows'], 1)
        self.assertEqual(result['supported_flow_size_histogram'], {2: 1})
        self.assertIsNone(result['bucket_packets'])

    def test_prepare_preserves_flow_and_timestamps(self):
        before = digest(self.pcap)
        output = prepare(self.pcap, self.root / 'prepared', max_records=3)
        manifest = json.loads((output / 'manifest.json').read_text())
        prepared = output / 'capture.pcap'
        self.assertEqual(manifest['output_sha256'], digest(prepared))
        self.assertEqual(manifest['input_sha256'], before)
        self.assertEqual(digest(self.pcap), before)
        self.assertEqual(manifest['selected_records'], 3)
        self.assertEqual(manifest['written_packets'], 1)
        with prepared.open('rb') as source:
            capture = Capture(source)
            [packet] = list(capture)
            self.assertEqual(packet.timestamp_ns, 10_000_123_000)
            self.assertEqual(classify(capture, packet)[2], FLOW)

    def test_half_open_interval(self):
        output = prepare(self.pcap, self.root, start_ns=11_000_000_000, end_ns=13_000_123_000)
        manifest = json.loads((output / 'manifest.json').read_text())
        self.assertEqual(manifest['selected_records'], 2)
        self.assertEqual(manifest['written_packets'], 0)

    def test_truncated_record_is_reported(self):
        with self.pcap.open('ab') as stream:
            stream.write(b'\x01')
        self.assertEqual(inventory(self.pcap)['capture_tail_error'], 'partial_record_header')
        with self.assertRaisesRegex(ValueError, 'incomplete input'):
            prepare(self.pcap, self.root)


class EvaluationTests(unittest.TestCase):
    def test_fairness_and_unavailable_values(self):
        self.assertEqual(load_metrics([5, 5, 5])['jain_fairness'], 1)
        self.assertAlmostEqual(load_metrics([5, 0, 0])['jain_fairness'], 1 / 3)
        self.assertIsNone(load_metrics([0, 0, 0])['jain_fairness'])
        self.assertIsNone(evaluate([])['precision'])

    def test_confusion_matrix(self):
        units = [dict(victim_ip=FLOW[1], window_start=i, label=label, decision=decision, complete=complete)
                 for i, (label, decision, complete) in enumerate([
                     ('attack', 'threshold_exceeded', False), ('attack', 'below_threshold', True),
                     ('benign', 'threshold_exceeded', True), ('benign', 'below_threshold', True),
                     ('unknown', 'below_threshold', True), ('benign', 'below_threshold', False),
                     ('ambiguous', 'threshold_exceeded', True)])]
        result = evaluate(units)
        self.assertEqual(result['counts'], dict(tp=1, tn=1, fp=1, fn=1, unknown=1,
                                              ambiguous=1, incomplete=1, excluded=0))
        for metric in ('precision', 'recall', 'f1', 'false_positive_rate'):
            self.assertEqual(result[metric], 0.5)

    def test_ground_truth_uses_direction_and_actual_transmission_time(self):
        labels = [dict(flow=FLOW, label='attack', victim_ip=FLOW[1],
                       capture_start_ns=100, capture_end_ns=200)]
        reverse = (FLOW[1], FLOW[0], FLOW[3], FLOW[2], FLOW[4])
        packets = [dict(flow=FLOW, capture_ns=100, transmit_ns=4_000_000_000),
                   dict(flow=reverse, capture_ns=100, transmit_ns=4_000_000_000),
                   dict(flow=FLOW, capture_ns=200, transmit_ns=6_000_000_000)]
        aligned = align(packets, labels, 2)
        self.assertEqual(aligned, {(FLOW[1], 4): 'attack', (FLOW[0], 4): 'unknown',
                                   (FLOW[1], 6): 'unknown'})
        windows = [dict(window_start=4, window_end=6, complete=True,
                        victims={FLOW[1]: dict(packets=20, bytes=1000)})]
        result = evaluate(join(windows, aligned, dict(window_seconds=2, threshold_pps=10,
                                                      threshold_bytes_per_second=None)))
        self.assertEqual(result['counts']['tp'], 1)
        self.assertEqual(result['counts']['excluded'], 1)

    def test_reset_and_analysis(self):
        def sample(timestamp, packets):
            return dict(timestamp=timestamp, detectors={
                name: dict(session_id=name, packets=packets, ethernet_bytes=42 * packets,
                           cpu_seconds=0, resident_memory_bytes=10)
                for name in ('d1', 'd2', 'd3')})

        samples = [sample(1, 0), sample(3, 2)]
        record = dict(experiment_id='fixture', repeat=1, workload='unit-test', origin='synthetic',
                      mode='static', samples=samples, successful_transmissions=6)
        self.assertEqual(summarize(record)['observed_delivery_ratio'], 1)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'analysis'
            analyze([record], output)
            self.assertTrue((output / 'run-001.svg').is_file())
            self.assertTrue((output / 'comparison-001.svg').is_file())
            self.assertEqual(json.loads((output / 'summary.json').read_text())['groups'][0]['repeats'], 1)
            with self.assertRaises(FileExistsError):
                analyze([record], output)
        samples[1]['detectors']['d2']['session_id'] = 'different'
        with self.assertRaisesRegex(ValueError, 'process reset'):
            interval(*samples)

    def test_no_live_topology_reports_blocked(self):
        spec = importlib.util.spec_from_file_location('checkpoint7', 'tests/topology/checkpoint7_evaluation.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as directory:
            result = module.exercise(None, Path(directory) / 'status.json')
            self.assertEqual(result['topology']['status'], 'BLOCKED')
            self.assertEqual(result['aggregator']['status'], 'SKIPPED')

    def test_runner_does_not_reuse_output_or_enable_state_in_rr(self):
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory) / 'fixture.pcap'
            fixture(capture)
            config = dict(mode='packet-round-robin', experiment_id='test-rr', workload_origin='synthetic',
                          workload='unit-test', warmup_seconds=0, measurement_seconds=1, drain_seconds=1, repeat_count=1,
                          capture=str(capture), capture_sha256=digest(capture), output_root=directory,
                          detector_config='config/checkpoint3.json', controller_config='config/checkpoint4.json',
                          aggregation_config='config/checkpoint6.json', state_config='config/checkpoint5.json')
            output = reserve(config)
            manifest = json.loads((output / 'manifest.json').read_text())
            self.assertFalse(manifest['adaptive'])
            self.assertEqual(manifest['completed_repeats'], 0)
            with self.assertRaises(FileExistsError):
                reserve(config)
            config['mode'] = 'dynohash'
            with self.assertRaisesRegex(ValueError, 'state transfer'):
                reserve(config)

    def test_round_robin_rejects_manual_migration_before_read(self):
        runtime = Mock(packet_round_robin=True)
        with self.assertRaisesRegex(ControllerError, 'requires hash'):
            BucketController(runtime, load_config()).migrate(0, 'd2')
        runtime.read_buckets.assert_not_called()
        runtime.modify_bucket.assert_not_called()

    def test_passive_observer_records_fresh_service_samples(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = dict(created_at='1970-01-01T00:00:01+00:00', comparison_key='fixture',
                            configuration=dict(experiment_id='fixture', mode='static', workload='idle',
                                               workload_origin='synthetic', repeat_count=2, warmup_seconds=0,
                                               measurement_seconds=1, drain_seconds=2),
                            settings={'aggregation_config': {'settings': dict(
                                aggregator_port=8092, detector_metrics_port=9106,
                                grace_seconds=2, window_seconds=1, retention_windows=10)}})
            (root / 'manifest.json').write_text(json.dumps(manifest))
            clock = [10]

            def response(url):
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

            timing = SimpleNamespace(time=lambda: clock[0], monotonic=lambda: clock[0],
                                     sleep=lambda seconds: clock.__setitem__(0, clock[0] + seconds))
            with patch('evaluation.observe.fetch', side_effect=response), patch('evaluation.observe.time', timing):
                output = observe(root, 1)
                with self.assertRaisesRegex(ValueError, 'start fresh services'):
                    observe(root, 2)
            result = summarize(json.loads((output / 'record.json').read_text()))
            self.assertEqual(result['observed_packets'], 0)
            self.assertIsNone(result['observed_delivery_ratio'])


if __name__ == '__main__':
    unittest.main()
