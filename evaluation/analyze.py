"""Generate derived summaries and plots from recorded CP7 measurements."""
import argparse
from collections import defaultdict
import csv
import json
from math import ceil, floor
from pathlib import Path
from statistics import mean, stdev

from .ground_truth import align, join
from .metrics import DETECTORS, evaluate, interval, load_metrics, ratio
from traffic.preprocess import write_json


def summarize(record):
    samples = record['samples']
    intervals = [interval(start, end) for start, end in zip(samples, samples[1:])]
    if not intervals:
        raise ValueError('at least two measurement samples are required')
    seconds = intervals[-1]['end'] - intervals[0]['start']
    totals = {}
    for field in ('packets', 'ethernet_bytes'):
        values = [row[field] for block in intervals for row in block['detectors'].values()]
        totals[field] = None if None in values else sum(values)
    per_detector_pps = {}
    for name in DETECTORS:
        counts = [block['detectors'][name]['packets'] for block in intervals]
        per_detector_pps[name] = None if None in counts else sum(counts) / seconds
    rates = list(per_detector_pps.values())
    balance = load_metrics(rates) if None not in rates else None
    sent = record.get('successful_transmissions')
    observed = totals['packets']
    if sent is not None and (type(sent) is not int or sent < 0):
        raise ValueError('successful transmissions must be a nonnegative integer')
    windows = record.get('windows')
    labels = record.get('labels')
    accuracy = None
    notification_delays = None
    if labels is not None and windows is not None and record.get('transmission_receipts') is not None:
        config = record['aggregation_config']
        aligned = align(record['transmission_receipts'], labels, config['window_seconds'])
        accuracy = evaluate(join(windows, aligned, config))
        if record.get('alerts') is not None:
            notification_delays = [
                alert['detected_at'] - alert['window_start'] for alert in record['alerts']
                if aligned.get((alert['victim_ip'], alert['window_start'])) == 'attack']
    migration = record.get('migrations')
    migration_counts = {item['labels']['outcome']: item['delta']
                        for item in record.get('migration_counters') or ()
                        if item['name'] == 'dynohash_controller_migrations_total'}
    succeeded = None if migration is None else [m for m in migration if m['outcome'] == 'success']
    complete = None if windows is None else sum(window['complete'] for window in windows)
    missing_windows = None
    if windows is not None and record.get('aggregation_config'):
        width = record['aggregation_config']['window_seconds']
        expected_windows = max(0, floor(intervals[-1]['end'] / width) - ceil(intervals[0]['start'] / width))
        missing_windows = max(0, expected_windows - len(windows))
    return dict(experiment_id=record['experiment_id'], repeat=record['repeat'],
                workload=record['workload'], origin=record['origin'], mode=record['mode'],
                comparison_key=record.get('comparison_key') or record['experiment_id'],
                seconds=seconds, intervals=intervals, per_detector_pps=per_detector_pps,
                jain_fairness=balance['jain_fairness'] if balance else None,
                maximum_detector_pps=balance['maximum'] if balance else None,
                coefficient_of_variation=balance['coefficient_of_variation'] if balance else None,
                observed_packets=observed, observed_ethernet_bytes=totals['ethernet_bytes'],
                observed_ethernet_bytes_per_second=None if totals['ethernet_bytes'] is None else totals['ethernet_bytes'] / seconds,
                successful_transmissions=sent,
                observed_delivery_ratio=None if sent is None or observed is None else ratio(observed, sent),
                unaccounted_packets=None if sent is None or observed is None else sent - observed,
                accuracy=accuracy, complete_windows=complete,
                attack_window_notification_delay_seconds=notification_delays,
                incomplete_windows=None if windows is None else len(windows) - complete,
                missing_windows=missing_windows, capture_drops=None, queue_utilization=None,
                aggregation_counts=record.get('aggregation_counts'),
                control_counts=record.get('control_counts'),
                migration_attempts=migration_counts.get('attempt') if migration is None else len(migration),
                migration_successes=migration_counts.get('success') if succeeded is None else len(succeeded),
                migration_failures=migration_counts.get('failure') if migration is None else
                sum(m['outcome'] == 'failure' for m in migration),
                successful_migration_timestamps=None if succeeded is None else [
                    m['completed_at'] for m in succeeded if m.get('completed_at') is not None],
                migration_duration_seconds=None if succeeded is None else [
                    m['duration_seconds'] for m in succeeded if m.get('duration_seconds') is not None])


def repeat_summary(rows):
    groups = defaultdict(list)
    for row in rows:
        groups[(row['origin'], row['workload'], row['comparison_key'], row['mode'])].append(row)
    metrics = ('jain_fairness', 'maximum_detector_pps', 'observed_delivery_ratio',
               'observed_ethernet_bytes_per_second')
    for (origin, workload, comparison_key, mode), runs in sorted(groups.items()):
        summary = {}
        for key in metrics:
            values = [run[key] for run in runs if run[key] is not None]
            summary[key] = dict(count=len(values), mean=mean(values) if values else None,
                                sample_sd=stdev(values) if len(values) >= 2 else None)
        yield dict(origin=origin, workload=workload, comparison_key=comparison_key,
                   mode=mode, repeats=len(runs), metrics=summary)


def make_plots(rows, output):
    from matplotlib import pyplot as plt

    def save(fig, filename):
        fig.tight_layout()
        fig.savefig(output / filename)
        plt.close(fig)

    for index, row in enumerate(rows, 1):
        fig, axes = plt.subplots(3, sharex=True, figsize=(8, 7))
        title = f"{row['origin']} / {row['workload']} / {row['mode']} / {row['experiment_id']} / repeat {row['repeat']}"
        fig.suptitle(title)
        for detector in DETECTORS:
            elapsed = [part['end'] - row['intervals'][0]['start'] for part in row['intervals']]
            for ax, key in zip(axes, ('packets_per_second', 'cpu_cores', 'resident_memory_bytes')):
                ax.plot(elapsed, [part['detectors'][detector][key] for part in row['intervals']],
                        marker='.', label=detector)
        for ax, label in zip(axes, ('Observed packets/s', 'CPU cores', 'Resident memory (bytes)')):
            ax.set_ylabel(label)
        origin = row['intervals'][0]['start']
        for timestamp in row['successful_migration_timestamps'] or ():
            if 0 <= timestamp - origin <= row['seconds']:
                axes[0].axvline(timestamp - origin, color='black', linestyle='--')
        axes[0].legend()
        axes[-1].set_xlabel('Seconds from measurement start')
        save(fig, f'run-{index:03}.svg')

    groups = defaultdict(list)
    for row in rows:
        groups[row['origin'], row['workload'], row['comparison_key']].append(row)
    for index, ((origin, workload, comparison_key), runs) in enumerate(sorted(groups.items()), 1):
        specs = {
            'Observer load (packets/s)': lambda r: r['maximum_detector_pps'],
            'Jain fairness': lambda r: r['jain_fairness'],
            'Observer Ethernet bytes/s': lambda r: r['observed_ethernet_bytes_per_second'],
            'Observed delivery ratio': lambda r: r['observed_delivery_ratio'],
            'Aggregation completeness': lambda r: None if r['complete_windows'] is None
            else ratio(r['complete_windows'], r['complete_windows'] + r['incomplete_windows'] + (r['missing_windows'] or 0)),
            'Successful migrations': lambda r: r['migration_successes'],
            'Migration attempts': lambda r: r['migration_attempts'],
            'Mean successful migration duration (s)': lambda r: mean(r['migration_duration_seconds'])
            if r['migration_duration_seconds'] else None,
            'Mean delay from attack window start (s)': lambda r: mean(r['attack_window_notification_delay_seconds'])
            if r['attack_window_notification_delay_seconds'] else None,
        }
        for metric in ('precision', 'recall', 'f1'):
            specs[metric] = lambda r, key=metric: r['accuracy'][key] if r['accuracy'] else None
        modes = sorted({r['mode'] for r in runs})
        panels = []
        for label, extract in specs.items():
            values = [[value for run in runs if run['mode'] == mode
                       if (value := extract(run)) is not None] for mode in modes]
            if any(values):
                panels.append((label, values))
        if not panels:
            continue
        fig, axes = plt.subplots(len(panels), figsize=(8, 2.5 * len(panels)), squeeze=False)
        fig.suptitle(f'{origin} / {workload} / {comparison_key[:12]} — individual repeats')
        for (label, values), axis_row in zip(panels, axes):
            ax = axis_row[0]
            for mode_index, (mode, points) in enumerate(zip(modes, values)):
                ax.scatter([mode_index] * len(points), points)
            ax.set_xticks(range(len(modes)), labels=modes)
            ax.set_ylabel(label)
        save(fig, f'comparison-{index:03}.svg')


def analyze(records, output, *, plots=True):
    rows = [summarize(record) for record in records]
    if not rows:
        raise ValueError('no recorded results')
    identities = {(row['experiment_id'], row['repeat']) for row in rows}
    if len(identities) != len(rows):
        raise ValueError('duplicate experiment repeat')
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    write_json(output / 'summary.json', dict(runs=rows, groups=list(repeat_summary(rows))))
    fields = ['experiment_id', 'repeat', 'origin', 'workload', 'mode', 'seconds',
              'jain_fairness', 'maximum_detector_pps', 'observed_packets', 'successful_transmissions',
              'observed_delivery_ratio', 'observed_ethernet_bytes_per_second', 'unaccounted_packets',
              'coefficient_of_variation', 'complete_windows', 'incomplete_windows', 'missing_windows',
              'migration_attempts', 'migration_successes', 'migration_failures']
    for detector in DETECTORS:
        fields.extend(f'{detector}_{metric}' for metric in ('pps', 'cpu_cores', 'peak_rss_bytes'))
    with (output / 'summary.csv').open('x', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction='ignore')
        writer.writeheader()
        for row in rows:
            flat = dict(row)
            intervals = row['intervals']
            for detector in DETECTORS:
                flat[f'{detector}_pps'] = row['per_detector_pps'][detector]
                cpu = [part['detectors'][detector]['cpu_cores'] for part in intervals]
                if None not in cpu:
                    flat[f'{detector}_cpu_cores'] = sum(value * (part['end'] - part['start'])
                                                       for value, part in zip(cpu, intervals)) / row['seconds']
                rss = [part['detectors'][detector]['resident_memory_bytes'] for part in intervals]
                flat[f'{detector}_peak_rss_bytes'] = max((value for value in rss if value is not None),
                                                        default=None)
            writer.writerow(flat)
    if plots:
        make_plots(rows, output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--no-plots', action='store_true')
    parser.add_argument('records', nargs='+', type=Path)
    args = parser.parse_args()
    analyze((json.loads(path.read_text()) for path in args.records), args.output, plots=not args.no_plots)


if __name__ == '__main__':
    main()
