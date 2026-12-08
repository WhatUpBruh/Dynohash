"""Bounded, deadline-finalized global traffic windows."""
from collections import deque
from ipaddress import IPv4Address
import json
import logging
import time
from uuid import UUID, uuid4

from .observations import COUNT_FIELDS


class Store:
    def __init__(self, config, clock=time.time):
        self.config = config
        self.clock = clock
        self.width = config['window_seconds']
        self.grace = config['grace_seconds']
        self.ids = config['expected_detectors']
        self.next_start = (int(clock()) // self.width + 1) * self.width
        self.open = {}
        self.history = deque(maxlen=config['retention_windows'])
        self.alerts = deque(maxlen=1024)
        self.last_alert = {}
        self.latest = {}
        self.now = clock()
        self.counts = dict.fromkeys(('received', 'accepted', 'duplicate', 'invalid', 'late',
                                    'complete', 'incomplete', 'packets', 'bytes', 'alerts'), 0)

    def validate(self, report):
        required = {'schema_version', 'detector_id', 'session_id', 'sequence_number',
                    'window_start', 'window_end', 'victims', 'truncated'}
        if not isinstance(report, dict) or set(report) != required:
            raise ValueError('invalid report fields')
        if type(report['schema_version']) is not int or report['schema_version'] != 1:
            raise ValueError('unsupported schema')
        if report['detector_id'] not in self.ids:
            raise ValueError('unknown detector')
        session = report['session_id']
        if not isinstance(session, str) or len(session) != 36 or str(UUID(session)) != session:
            raise ValueError('invalid session')
        start, end, sequence = (report[k] for k in ('window_start', 'window_end', 'sequence_number'))
        if (any(type(n) is not int or not 0 <= n <= 2**53 for n in (start, end, sequence))
                or start != sequence * self.width or end != start + self.width):
            raise ValueError('invalid window or sequence')
        victims = report['victims']
        if (type(report['truncated']) is not bool or not isinstance(victims, list)
                or len(victims) > self.config['max_victims_per_report']):
            raise ValueError('invalid victims or truncation flag')
        seen = set()
        for row in victims:
            if not isinstance(row, dict) or set(row) != {'victim_ip', *COUNT_FIELDS}:
                raise ValueError('invalid victim fields')
            ip = row['victim_ip']
            if not isinstance(ip, str) or str(IPv4Address(ip)) != ip or ip in seen:
                raise ValueError('invalid or duplicate IPv4 victim')
            seen.add(ip)
            if any(type(row[k]) is not int or not 0 <= row[k] <= 2**53 for k in COUNT_FIELDS):
                raise ValueError('invalid counts')
            if (not row['packets'] or row['bytes'] < row['packets']
                    or row['tcp_packets'] + row['udp_packets'] != row['packets']):
                raise ValueError('inconsistent counts')

    def submit(self, report, peer=None):
        self.advance()
        self.counts['received'] += 1
        try:
            self.validate(report)
            name = report['detector_id']
            if peer is not None and peer != self.config['peers'][name]:
                raise ValueError('source does not match detector management address')
            start = report['window_start']
            if report['window_end'] > self.clock():
                raise ValueError('window has not ended')
        except ValueError:
            self.counts['invalid'] += 1
            raise
        if start >= self.next_start:
            reports = self.open.setdefault(start, {})
        else:
            reports = next((w['reports'] for w in reversed(self.history)
                            if w['window_start'] == start), {})
        prior = reports.get(name)
        if prior == report:
            self.counts['duplicate'] += 1
            return 'duplicate'
        if start < self.next_start:
            self.counts['late'] += 1
            return 'late'
        if prior is not None:
            self.counts['invalid'] += 1
            raise ValueError('conflicting report for detector and window')
        reports[name] = report
        self.latest[name] = max(self.latest.get(name, 0), report['window_end'])
        self.counts['accepted'] += 1
        return 'accepted'

    def advance(self):
        # A backwards wall-clock adjustment cannot reopen finalized windows.
        self.now = max(self.now, self.clock())
        last = (int(self.now - self.grace) // self.width - 1) * self.width
        # Bound catch-up after a long suspension while preserving buffered data.
        cutoff = last - (self.history.maxlen - 1) * self.width
        while self.next_start <= last:
            if self.next_start < cutoff and self.next_start not in self.open:
                following = min((start for start in self.open if start > self.next_start),
                                default=cutoff)
                stop = min(cutoff, following)
                self.counts['incomplete'] += (stop - self.next_start) // self.width
                self.next_start = stop
                continue
            self.finalize(self.next_start)
            self.next_start += self.width

    def finalize(self, start):
        # A missing report differs from a detector reporting an empty window.
        reports = self.open.pop(start, {})
        missing = sorted(set(self.ids) - reports.keys())
        truncated = sorted(name for name, r in reports.items() if r['truncated'])
        complete = not (missing or truncated)
        victims = {}
        for name, report in sorted(reports.items()):
            for row in report['victims']:
                ip = row['victim_ip']
                total = victims.setdefault(ip, dict.fromkeys(COUNT_FIELDS, 0))
                total.setdefault('contributing_detectors', []).append(name)
                for field in COUNT_FIELDS:
                    total[field] += row[field]
        counts = self.counts
        counts['complete' if complete else 'incomplete'] += 1
        window = dict(window_start=start, window_end=start + self.width, reports=reports,
                      missing_detectors=missing, truncated_detectors=truncated,
                      complete=complete, victims=victims)
        end = window['window_end']
        cooldown = self.config['alert_cooldown_seconds']
        self.last_alert = {ip: when for ip, when in self.last_alert.items() if when + cooldown > end}
        verdict = 'below_threshold' if complete else 'indeterminate'
        for ip, row in victims.items():
            counts['packets'] += row['packets']
            counts['bytes'] += row['bytes']
            rules = []
            if row['packets'] >= self.config['threshold_pps'] * self.width:
                rules.append('packet_rate')
            threshold = self.config['threshold_bytes_per_second']
            if threshold is not None and row['bytes'] >= threshold * self.width:
                rules.append('byte_rate')
            if rules:
                verdict = 'threshold_exceeded'
                if ip not in self.last_alert:
                    alert = dict(alert_id=str(uuid4()), victim_ip=ip, detected_at=end + self.grace,
                                 window_start=start, window_end=end, rules=rules, complete=complete,
                                 missing_detectors=missing, truncated_detectors=truncated,
                                 classification='suspected_ddos', **row)
                    self.alerts.append(alert)
                    counts['alerts'] += 1
                    if len(self.last_alert) >= 4096:
                        del self.last_alert[next(iter(self.last_alert))]
                    self.last_alert[ip] = end
                    logging.info(json.dumps(dict(event='global_alert', **alert)))
        window['verdict'] = verdict
        previous = self.history[-1] if self.history else None
        if previous is None or (previous['missing_detectors'], previous['truncated_detectors']) != (missing, truncated):
            logging.info(json.dumps(dict(event='aggregation_coverage', window_start=start,
                                         complete=complete, missing_detectors=missing,
                                         truncated_detectors=truncated)))
        self.history.append(window)

    def status(self):
        self.advance()
        limit = self.width + self.grace
        return dict(expected_detectors=self.ids, next_window_start=self.next_start,
                    detectors={name: dict(last_window_end=self.latest.get(name),
                                          stale=name not in self.latest or self.now - self.latest[name] > limit)
                               for name in self.ids}, counts=dict(self.counts))
