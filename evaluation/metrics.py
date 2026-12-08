"""Metrics derived from recorded experimental evidence."""
from collections import Counter
from math import isfinite
from statistics import pstdev

DETECTORS = ('d1', 'd2', 'd3')


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def load_metrics(values):
    values = list(values)
    if any(type(v) not in (int, float) or not isfinite(v) or v < 0 for v in values):
        raise ValueError('loads must be finite and nonnegative')
    total = sum(values)
    mean = ratio(total, len(values))
    return dict(maximum=max(values, default=None),
                coefficient_of_variation=ratio(pstdev(values), mean) if values else None,
                jain_fairness=ratio(total**2, len(values) * sum(v**2 for v in values)))


def interval(start, end):
    """Process counter deltas and rate metrics for exactly one recorded interval."""
    seconds = end['timestamp'] - start['timestamp']
    if not isfinite(seconds) or seconds <= 0:
        raise ValueError('sample times must increase')
    result = {}
    for detector in DETECTORS:
        before, after = start['detectors'][detector], end['detectors'][detector]
        if not before.get('session_id') or before['session_id'] != after.get('session_id'):
            raise ValueError(f'{detector}: missing session or process reset inside interval')
        row = {}
        for counter in ('packets', 'ethernet_bytes', 'cpu_seconds'):
            first, last = before.get(counter), after.get(counter)
            if first is None or last is None:
                row[counter] = None
                continue
            if not all(type(value) in (int, float) and isfinite(value) and value >= 0 for value in (first, last)) or last < first:
                raise ValueError(f'{detector}: invalid or decreasing {counter}')
            row[counter] = last - first
        row.update(packets_per_second=ratio(row['packets'], seconds) if row['packets'] is not None else None,
                   ethernet_bytes_per_second=ratio(row['ethernet_bytes'], seconds) if row['ethernet_bytes'] is not None else None,
                   cpu_cores=ratio(row['cpu_seconds'], seconds) if row['cpu_seconds'] is not None else None,
                   resident_memory_bytes=after.get('resident_memory_bytes'))
        result[detector] = row
    rates = [row['packets_per_second'] for row in result.values()]
    return dict(start=start['timestamp'], end=end['timestamp'], detectors=result,
                load=load_metrics(rates) if None not in rates else None)


def evaluate(units):
    """Score explicit victim-window labels against per-victim threshold decisions."""
    counts = Counter(dict.fromkeys(('tp', 'tn', 'fp', 'fn', 'unknown', 'ambiguous',
                                   'incomplete', 'excluded'), 0))
    seen = set()
    for unit in units:
        key = (unit['victim_ip'], unit['window_start'])
        if key in seen:
            raise ValueError(f'duplicate evaluation unit: {key}')
        seen.add(key)
        label, decision = unit['label'], unit['decision']
        if label not in ('attack', 'benign', 'unknown', 'ambiguous') or decision not in (
                'threshold_exceeded', 'below_threshold', 'indeterminate'):
            raise ValueError('invalid ground truth or threshold decision')
        if unit.get('excluded'):
            counts['excluded'] += 1
        elif label in ('unknown', 'ambiguous'):
            counts[label] += 1
        elif decision == 'indeterminate' or (decision == 'below_threshold' and not unit['complete']):
            counts['incomplete'] += 1
        elif label == 'attack':
            counts['tp' if decision == 'threshold_exceeded' else 'fn'] += 1
        else:
            counts['fp' if decision == 'threshold_exceeded' else 'tn'] += 1
    tp, tn, fp, fn = (counts[k] for k in ('tp', 'tn', 'fp', 'fn'))
    return dict(counts=dict(counts), precision=ratio(tp, tp + fp), recall=ratio(tp, tp + fn),
                f1=ratio(2 * tp, 2 * tp + fp + fn), false_positive_rate=ratio(fp, fp + tn))
