"""Collect passive measurements from a user-started DynoHash lab."""
import argparse
import json
from datetime import datetime
from pathlib import Path
from uuid import uuid4
import time
from urllib.request import ProxyHandler, build_opener

from prometheus_client.parser import text_string_to_metric_families

from . import handshake
from .metrics import DETECTORS
from traffic.capture import digest
from traffic.preprocess import write_json

MANAGEMENT = '172.18.50.1'
HANDLER = build_opener(ProxyHandler({}))
MAX_RESPONSE = 4 * 1024 * 1024
DETECTOR_METRICS = {
    'packets': 'dynohash_detector_observed_packets_total',
    'ethernet_bytes': 'dynohash_detector_observed_bytes_total',
    'session_id': 'process_start_time_seconds',
    'cpu_seconds': 'process_cpu_seconds_total',
    'resident_memory_bytes': 'process_resident_memory_bytes',
}


def fetch(url):
    with HANDLER.open(url, timeout=2) as response:
        data = response.read(MAX_RESPONSE + 1)
    if len(data) > MAX_RESPONSE:
        raise ValueError('management endpoint exceeded response size limit')
    return data.decode()


def metric_values(payload):
    return {sample.name: sample.value
            for family in text_string_to_metric_families(payload)
            for sample in family.samples if not sample.labels}


def counter_deltas(before, after, names):
    def selected(payload):
        return {(sample.name, tuple(sorted(sample.labels.items()))): sample.value
                for family in text_string_to_metric_families(payload)
                for sample in family.samples if sample.name in names}

    start, end = selected(before), selected(after)
    return [dict(name=name, labels=dict(labels), delta=delta)
            for name, labels in sorted(start.keys() & end.keys())
            if (delta := end[name, labels] - start[name, labels]) >= 0]


def detector_sample(payload):
    values = metric_values(payload)
    result = {key: values.get(name) for key, name in DETECTOR_METRICS.items()}
    if any(result[key] is None for key in ('packets', 'ethernet_bytes', 'session_id')):
        raise ValueError('missing detector counters or process start time')
    return result


def observe(directory, repeat):
    directory = Path(directory)
    manifest = json.loads((directory / 'manifest.json').read_text())
    config = manifest['configuration']
    if not 1 <= repeat <= config['repeat_count']:
        raise ValueError('repeat outside reservation')
    settings = manifest['settings']['aggregation_config']['settings']
    fixture = manifest.get('fixture')
    if fixture:
        for snapshot in manifest['settings'].values():
            if digest(snapshot['path']) != snapshot['sha256']:
                raise ValueError(f"reserved settings changed: {snapshot['path']}")
        if digest(fixture) != config['fixture_sha256']:
            raise ValueError('reserved fixture changed')
    base = f"http://{MANAGEMENT}:{settings['aggregator_port']}"
    api = lambda path: json.loads(fetch(base + path))
    if api('/health')['status'] != 'ok':
        raise ValueError('aggregator failed health check')
    if config['mode'] == 'dynohash':
        controller_url = f"http://{MANAGEMENT}:{settings['controller_metrics_port']}/metrics"
        fetch(controller_url)
    else:
        controller_url = None

    def sample():
        started = time.time()
        metrics = {name: fetch(f"http://172.18.50.{11 + index}:{settings['detector_metrics_port']}/metrics")
                   for index, name in enumerate(DETECTORS)}
        controller = fetch(controller_url) if controller_url else None
        ended = time.time()
        return dict(timestamp=started, scrape_finished_at=ended,
                    detectors={name: detector_sample(data) for name, data in metrics.items()},
                    raw_metrics=metrics, controller_metrics=controller)

    earliest = datetime.fromisoformat(manifest['created_at']).timestamp()
    if repeat > 1:
        previous = json.loads((directory / f'repeat-{repeat - 1:03}' / 'record.json').read_text())
        earliest = previous['finished_at']
    first = sample()
    aggregator_metrics = fetch(base + '/metrics')
    identities = [metric_values(aggregator_metrics).get('process_start_time_seconds')]
    identities.extend(row['session_id'] for row in first['detectors'].values())
    if controller_url:
        identities.append(metric_values(first['controller_metrics']).get('process_start_time_seconds'))
    if any(value is None or value < earliest for value in identities):
        raise ValueError('start fresh services after the reservation or previous repeat')
    if config['drain_seconds'] < settings['grace_seconds']:
        raise ValueError('drain must cover the aggregation grace period')
    if (config['measurement_seconds'] + config['drain_seconds']) // settings['window_seconds'] + 1 >= settings['retention_windows']:
        raise ValueError('measurement may exceed aggregator retention')
    result_dir = directory / f'repeat-{repeat:03}'
    result_dir.mkdir(exist_ok=False)
    try:
        attempt_id = None
        if fixture:
            before = handshake.read(directory / f'live-{repeat:03}', 'switch-before.json')
            if (before is None or before.get('mode') != config['mode']
                    or type(before.get('pid')) is not int or before['pid'] <= 0):
                raise ValueError('valid pre-run switch snapshot required for benign observation')
            attempt_id = uuid4().hex
            ready_deadline = time.monotonic() + handshake.READY_TIMEOUT
            handshake.publish(result_dir, 'observer-attempt.json', dict(
                attempt_id=attempt_id, experiment_id=config['experiment_id'],
                repeat=repeat, bmv2_pid=before['pid'], ready_deadline=ready_deadline))
            ready = handshake.wait_for(
                result_dir, 'sender-ready.json', ready_deadline, 'sender',
                'sender unavailable: no readiness acknowledgement within 15 seconds', attempt_id)
            if ready.get('bmv2_pid') != before['pid']:
                raise ValueError('sender readiness BMv2 PID differs from the pre-run snapshot')
        time.sleep(config['warmup_seconds'])
        start_status = api('/api/v1/status')
        if any(detector['stale'] for detector in start_status['detectors'].values()):
            raise ValueError('detector observations are stale after warm-up')
        start_aggregator_metrics = fetch(base + '/metrics')
        samples = [sample()]
        if fixture:
            if any(row['packets'] != 0 for row in samples[0]['detectors'].values()):
                raise ValueError('benign experiment requires an idle, fresh detector baseline')
            handshake.check_peer(result_dir, 'sender', attempt_id)
            # Release the sender only after the observer has recorded its idle baseline.
            release_at = time.monotonic() + handshake.SEND_OFFSET
            launch_deadline = release_at + handshake.LAUNCH_GRACE
            handshake.publish(result_dir, 'measurement-start.json', dict(
                attempt_id=attempt_id, timestamp=samples[0]['timestamp'],
                scrape_finished_at=samples[0]['scrape_finished_at'],
                release_at=release_at, launch_deadline=launch_deadline))
        deadline = time.monotonic() + config['measurement_seconds']
        started = None
        while (remaining := deadline - time.monotonic()) > 0:
            time.sleep(min(1, remaining))
            if fixture:
                handshake.check_peer(result_dir, 'sender', attempt_id)
                if started is None:
                    started = handshake.read(result_dir, 'sender-started.json')
                    if started is not None:
                        handshake.require_attempt(started, 'sender-started.json', attempt_id)
                        launched_at = started.get('launched_at')
                        if (type(launched_at) not in (int, float)
                                or type(started.get('started_at')) not in (int, float)):
                            raise ValueError('malformed sender launch acknowledgement')
                        if not release_at <= launched_at <= launch_deadline:
                            raise ValueError('sender launch acknowledgement was outside the release window')
                    elif time.monotonic() >= launch_deadline:
                        raise TimeoutError('sender did not acknowledge launch after measurement release')
            samples.append(sample())
        expected_sessions = {name: first['detectors'][name]['session_id'] for name in DETECTORS}
        if any(s['detectors'][name]['session_id'] != expected_sessions[name] for s in samples for name in DETECTORS):
            raise ValueError('detector restarted during observation')
        time.sleep(config['drain_seconds'])
        start, end = samples[0]['timestamp'], samples[-1]['timestamp']
        windows = [api(f"/api/v1/windows?start={w['window_start']}")
                   for w in api('/api/v1/windows')
                   if start <= w['window_start'] and w['window_end'] <= end]
        alerts = [a for a in api('/api/v1/alerts') if start <= a['window_start'] and a['window_end'] <= end]
        end_status = api('/api/v1/status')
        end_aggregator_metrics = fetch(base + '/metrics')
        if metric_values(end_aggregator_metrics).get('process_start_time_seconds') != identities[0]:
            raise ValueError('aggregator restarted during observation')
        if controller_url and any(metric_values(s['controller_metrics']).get(
                'process_start_time_seconds') != identities[-1] for s in samples):
            raise ValueError('controller restarted during observation')
        counts = {name: value - start_status['counts'][name]
                  for name, value in end_status['counts'].items()}
        if any(value < 0 for value in counts.values()):
            raise ValueError('aggregator counters reset during the observation')
        control_counts = {name: counter_deltas(
            samples[0]['raw_metrics'][name], samples[-1]['raw_metrics'][name],
            {'dynohash_detector_reports_sent_total', 'dynohash_detector_report_failures_total',
             'dynohash_detector_state_requests_total'}) for name in DETECTORS}
        migration_counters = None
        if controller_url:
            migration_counters = counter_deltas(
                samples[0]['controller_metrics'], samples[-1]['controller_metrics'],
                {'dynohash_controller_migrations_total', 'dynohash_controller_migration_duration_seconds_sum',
                 'dynohash_controller_migration_duration_seconds_count'})
        transmissions = sender = migrations = None
        if fixture:
            handshake.check_peer(result_dir, 'sender', attempt_id)
            sender = handshake.read(result_dir, 'sender.json')
            if sender is None:
                raise TimeoutError('sender receipt missing after measurement and drain')
            if (type(sender.get('started_at')) not in (int, float)
                    or type(sender.get('ended_at')) not in (int, float)
                    or not isinstance(sender.get('counts'), dict)
                    or not isinstance(sender.get('bucket_state'), dict)):
                raise ValueError('malformed sender receipt')
            if (started is None or sender['started_at'] != started['started_at']
                    or sender.get('bmv2_pid') != before['pid']):
                raise ValueError('sender receipt does not match the acknowledged launch')
            if not samples[0]['scrape_finished_at'] <= sender['started_at'] < sender['ended_at'] <= end:
                raise ValueError('benign send was outside the measurement interval')
            workload = json.loads(Path(fixture).read_text())
            ports = workload['ports']
            if set(sender['counts']) != set(ports) or any(
                    type(count) is not int or count <= 0 for count in sender['counts'].values()):
                raise ValueError('benign sender receipt is incomplete')
            duration = workload['duration_seconds']
            if any(abs(sender['counts'][port] - rate * duration) > 0.02 * rate * duration
                   for port, rate in ports.items()):
                raise ValueError('successful sends differ from scheduled workload by more than 2%')
            transmissions = sum(sender['counts'].values())
            migrations = []
            if controller_url:
                journal = Path(manifest['settings']['state_config']['settings']['journal_directory'])
                for path in sorted(journal.glob('*.json')):
                    event = json.loads(path.read_text())
                    if start <= event['started_at'] <= end:
                        event['outcome'] = 'success' if event['status'] == 'complete' else 'failure'
                        if event['outcome'] == 'success':
                            event['duration_seconds'] = event['completed_at'] - event['started_at']
                        migrations.append(event)
        record = dict(experiment_id=config['experiment_id'], repeat=repeat, mode=config['mode'],
                      origin=config['workload_origin'], workload=config['workload'],
                      comparison_key=manifest['comparison_key'],
                      samples=samples, windows=windows, alerts=alerts, aggregation_counts=counts,
                      aggregation_config=settings, finished_at=time.time(), successful_transmissions=transmissions, sender=sender, migrations=migrations,
                      control_counts=control_counts, migration_counters=migration_counters,
                      start_aggregation_status=start_status, end_aggregation_status=end_status,
                      start_aggregator_metrics=start_aggregator_metrics, end_aggregator_metrics=end_aggregator_metrics)
        write_json(result_dir / 'record.json', record)
    except (Exception, KeyboardInterrupt) as exc:
        handshake.publish(result_dir, 'failure.json', dict(status='FAILED', reason=str(exc) or type(exc).__name__))
        raise
    return result_dir


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('reservation', type=Path)
    parser.add_argument('--repeat', type=int, required=True)
    args = parser.parse_args()
    print(observe(args.reservation, args.repeat))


if __name__ == '__main__':
    main()
