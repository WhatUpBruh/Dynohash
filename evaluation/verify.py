"""Capture switch baselines and verify controlled CP7 run evidence."""
import argparse
import json
from pathlib import Path

from controller.core import BucketController, load_config
from controller.state_transfer import validate_live_pipeline
from detectors.bucket_state import digest
from traffic.preprocess import write_json
from .analyze import summarize
from .benign import VICTIM
from .metrics import DETECTORS


def snapshot(mode, pid):
    from controller.runtime import Runtime

    process = Path(f'/proc/{pid}')
    cmd = (process / 'cmdline').read_bytes().split(b'\0')
    if Path(cmd[0].decode()).name != 'simple_switch_grpc':
        raise ValueError('PID is not a simple_switch_grpc process')
    started = (process / 'stat').read_text().rsplit(')', 1)[1].split()[19]
    variant = 'build/checkpoint7/round-robin.json' if mode == 'packet-round-robin' else 'p4/dynohash.json'
    pipeline = digest(json.loads(Path(variant).read_text()))
    with Runtime() as runtime:
        validate_live_pipeline(runtime, pipeline)
        owners = BucketController(runtime, load_config()).assignments()
    return dict(pid=pid, process_start_ticks=started, pipeline=pipeline, mode=mode,
                assignments={str(bucket): name for bucket, name in owners.items()})


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def verify(fixture, record, before, after, controller_rows=()):
    mode = record['mode']
    sender = record['sender']
    sent = sender['counts']
    buckets = fixture['buckets']
    initial = {str(bucket): DETECTORS[bucket % 3] for bucket in range(64)}
    require(before['assignments'] == initial, 'initial table differs')
    for key in ('pid', 'process_start_ticks', 'pipeline', 'mode'):
        require(before[key] == after[key], f'switch {key} changed')
    require(mode == before['mode'] and sender['bmv2_pid'] == before['pid'], 'switch identity differs')

    summary = summarize(record)
    observed = {name: sum(i['detectors'][name]['packets'] for i in summary['intervals'])
                for name in DETECTORS}
    require(sum(observed.values()) == sum(sent.values()), 'capture and sender packet counts differ')
    aggregated = dict.fromkeys(DETECTORS, 0)
    for window in record['windows']:
        rows = window['victims']
        if not rows:
            continue
        require(window['complete'] and set(rows) == {VICTIM}, 'incomplete or unexpected active window')
        window_counts = {name: sum(row['packets'] for row in report['victims'])
                         for name, report in window['reports'].items()}
        require(set(window_counts) == set(DETECTORS)
                and rows[VICTIM]['packets'] == sum(window_counts.values()), 'incorrect global window total')
        for name, count in window_counts.items():
            aggregated[name] += count
    require(aggregated == observed, 'global aggregation does not match fresh captures')

    migrations = record['migrations']
    expect_migration = mode == 'dynohash' and fixture['name'] == 'imbalanced'
    expected = initial.copy()
    if mode == 'dynohash':
        require(controller_rows and all(row['status'] != 'fault' for row in controller_rows),
                'missing or faulted adaptive controller')
        active_rows = [row for row in controller_rows
                       if sender['started_at'] <= row['timestamp'] <= sender['ended_at']]
        require(any(row.get('bucket_rates_pps') and set(row['detectors']) == set(DETECTORS)
                    and all(view['fresh'] for view in row['detectors'].values()) for row in active_rows),
                'no fresh controller telemetry during sending')
        decisions = [row for row in controller_rows if row['status'] == 'migrated']
        outcomes = {row['labels']['outcome']: row['delta'] for row in record['migration_counters']
                    if row['name'] == 'dynohash_controller_migrations_total'}
        count = int(expect_migration)
        require(len(decisions) == count and len(migrations) == count
                and outcomes == dict(attempt=count, success=count, failure=0),
                'unexpected number of adaptive migration decisions, attempts or successes')
    else:
        require(not migrations, 'migration recorded for a fixed forwarding mode')

    if expect_migration:
        [event] = migrations
        [decision] = decisions
        moved = str(event['bucket_id'])
        source, destination = event['source'], event['destination']
        proof = event['verification']
        exported = event['snapshot']['state']['packets_total']
        expected[moved] = destination
        candidate = decision['candidate']
        require(decision['mode'] == 'live' and str(candidate['bucket']) == moved
                and candidate['source'] == source and candidate['destination'] == destination
                and decision['state_transfer']['transfer_id'] == event['transfer_id']
                and event['outcome'] == 'success' and event['p4_modify_calls'] == 1
                and event['original_assignments'] == initial and source == initial[moved]
                and source != destination and proof['ownership'] and proof['state']
                and sender['started_at'] < event['started_at'] <= event['completed_at'] < sender['ended_at'], 'invalid adaptive transaction')
        require(any(w['window_end'] <= event['started_at'] and w['victims'] for w in record['windows'])
                and any(w['window_start'] >= event['completed_at'] and w['victims'] for w in record['windows']),
                'active aggregation did not span the migration')
        require(moved in set(map(str, buckets.values())) and exported > 0
                and event['exported_flow_bin_records'] > 0, 'no relevant source history was exported')
        port = next(port for port, bucket in buckets.items() if str(bucket) == moved)
        state = sender['bucket_state']
        source_state = state[source][moved]
        destination_state = state[destination][moved]
        require(source_state['boot_id'] == event['source_boot_id']
                and destination_state['boot_id'] == event['destination_boot_id'],
                'state agent restarted')
        source_packets = source_state['state']['packets_total']
        destination_packets = destination_state['state']['packets_total']
        require(source_packets >= exported and destination_packets > exported
                and proof['destination']['proof'] == dict(
                    imported_packets_total=exported,
                    imported_bytes_total=event['snapshot']['state']['bytes_total'],
                    imported_flow_bin_records=event['exported_flow_bin_records'])
                and source_packets + destination_packets - exported == sent[port],
                'destination state did not retain history and continue observing the moved flow')
        expected_counts = dict.fromkeys(DETECTORS, 0)
        for port, count in sent.items():
            if str(buckets[port]) != moved:
                expected_counts[initial[str(buckets[port])]] += count
        expected_counts[source] += source_packets
        expected_counts[destination] += destination_packets - exported
        require(observed == expected_counts, 'imported history leaked into fresh observation counts')
    elif mode == 'packet-round-robin':
        total = sum(sent.values())
        require(all(observed[name] == total // 3 + int(index < total % 3)
                    for index, name in enumerate(DETECTORS)), 'packet round-robin totals differ')
    else:
        expected_counts = dict.fromkeys(DETECTORS, 0)
        for port, count in sent.items():
            expected_counts[initial[str(buckets[port])]] += count
        require(observed == expected_counts, 'hash forwarding totals differ')
    require(after['assignments'] == expected, 'full-table readback differs')
    return dict(status='PASSED', observed=observed, aggregated=aggregated, migrations=len(migrations),
                bmv2_pid=before['pid'], pipeline=before['pipeline'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    take = sub.add_parser('snapshot')
    take.add_argument('mode', choices=('static', 'packet-round-robin', 'dynohash'))
    take.add_argument('pid', type=int)
    take.add_argument('output', type=Path)
    check = sub.add_parser('check')
    check.add_argument('reservation', type=Path)
    check.add_argument('--repeat', type=int, required=True)
    args = parser.parse_args()
    if args.command == 'snapshot':
        write_json(args.output, snapshot(args.mode, args.pid))
        return
    root = args.reservation
    attempt = root / f'repeat-{args.repeat:03}'
    load = lambda path: json.loads(path.read_text())
    manifest = load(root / 'manifest.json')
    record = load(attempt / 'record.json')
    live = root / f'live-{args.repeat:03}'
    controller = live / 'controller.jsonl'
    rows = [json.loads(line) for line in controller.read_text().splitlines()] if controller.exists() else []
    result = verify(load(Path(manifest['fixture'])), record, load(live / 'switch-before.json'),
                    load(live / 'switch-after.json'), rows)
    write_json(attempt / 'verification.json', result)
    print(json.dumps(result))


if __name__ == '__main__':
    main()
