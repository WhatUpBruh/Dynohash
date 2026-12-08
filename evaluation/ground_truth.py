"""Join reviewed directional flow labels to actual transmission times."""
from collections import defaultdict
from ipaddress import IPv4Address

from detectors.bucket_hash import flow_key


def align(packets, labels, width):
    """Use one receipt per prepared record, with its actual transmit Unix ns."""
    if type(width) is not int or width <= 0:
        raise ValueError('window width must be a positive integer')
    by_flow = defaultdict(list)
    for label in labels:
        flow = tuple(label['flow'])
        flow_key(flow)
        if (label['label'] not in ('attack', 'benign')
                or label['capture_start_ns'] >= label['capture_end_ns']
                or str(IPv4Address(label['victim_ip'])) != flow[1]):
            raise ValueError('label must give directional capture bounds and destination victim')
        by_flow[flow].append(label)
    units = defaultdict(set)
    for packet in packets:
        flow = tuple(packet['flow'])
        flow_key(flow)
        original, actual = packet['capture_ns'], packet['transmit_ns']
        if type(original) is not int or type(actual) is not int or min(original, actual) < 0:
            raise ValueError('expected nonnegative integer timestamps in nanoseconds')
        key = (flow[1], actual // (10**9 * width) * width)
        hits = {row['label'] for row in by_flow.get(flow, ())
                if row['capture_start_ns'] <= original < row['capture_end_ns']}
        units[key].add('ambiguous' if len(hits) > 1 else next(iter(hits), 'unknown'))
    return {key: ('ambiguous' if 'ambiguous' in labels else 'attack' if 'attack' in labels
                  else 'unknown' if 'unknown' in labels else 'benign')
            for key, labels in units.items()}


def join(windows, labels, config):
    """Reconstruct per-victim decisions with the CP6 threshold settings."""
    remaining = defaultdict(set)
    for victim, start in labels:
        remaining[start].add(victim)
    for window in windows:
        start = window['window_start']
        duration = window['window_end'] - start
        if duration != config['window_seconds']:
            raise ValueError('window width differs from recorded configuration')
        victims = window['victims']
        labeled = remaining.pop(start, set())
        for victim in sorted(victims.keys() | labeled):
            key = (victim, start)
            row = victims.get(victim, {'packets': 0, 'bytes': 0})
            byte_threshold = config['threshold_bytes_per_second']
            exceeds = row['packets'] >= duration * config['threshold_pps'] or (
                byte_threshold is not None and row['bytes'] >= duration * byte_threshold)
            decision = ('threshold_exceeded' if exceeds else 'below_threshold'
                        if window['complete'] else 'indeterminate')
            yield dict(victim_ip=victim, window_start=start, complete=window['complete'],
                       label=labels.get(key, 'unknown'), decision=decision)
    for start, victims in sorted(remaining.items()):
        for victim in sorted(victims):
            yield dict(victim_ip=victim, window_start=start, complete=False, excluded=True,
                       label=labels[victim, start], decision='indeterminate')
