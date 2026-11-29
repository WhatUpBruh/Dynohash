"""Non-overlapping observations owned exclusively by the capture path."""
from collections import deque
import json
import logging
from threading import Lock
import time
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener
from uuid import uuid4

from controller.telemetry_client import NoRedirect

OBSERVATIONS = '/api/v1/observations'
COUNT_FIELDS = ('packets', 'bytes', 'tcp_packets', 'udp_packets')


class Observations:
    def __init__(self, detector_id, config, clock=time.time):
        self.detector_id = detector_id
        self.config = config
        self.clock = clock
        self.session = str(uuid4())
        self.lock = Lock()
        self.width = config['window_seconds']
        # Drop the startup partial window. It cannot prove full coverage.
        self.start = self.aligned() + self.width
        self.pending = deque(maxlen=config['pending_reports'])
        self.victims = {}
        self.truncated = False

    def aligned(self):
        return int(self.clock()) // self.width * self.width

    def rotate(self, current):
        if current <= self.start:
            return
        # A long scheduling gap keeps only the most recent bounded set.
        earliest = max(self.start, current - self.width * self.pending.maxlen)
        for start in range(earliest, current, self.width):
            victims = self.victims if start == self.start else {}
            self.pending.append(dict(
                schema_version=1, detector_id=self.detector_id, session_id=self.session,
                sequence_number=start // self.width, window_start=start, window_end=start + self.width,
                truncated=self.truncated and start == self.start,
                victims=[dict(victim_ip=ip, **dict(zip(COUNT_FIELDS, counts)))
                         for ip, counts in victims.items()]))
        self.start = current
        self.victims = {}
        self.truncated = False

    def observe(self, flow, size):
        with self.lock:
            current = self.aligned()
            self.rotate(current)
            if current != self.start:
                return
            victim = flow[1]
            if victim not in self.victims:
                if len(self.victims) >= self.config['max_victims_per_report']:
                    self.truncated = True
                    return
                self.victims[victim] = [0, 0, 0, 0]
            counts = self.victims[victim]
            counts[0] += 1
            counts[1] += size
            counts[2 if flow[4] == 6 else 3] += 1

    def next_report(self):
        with self.lock:
            self.rotate(self.aligned())
            return self.pending[0] if self.pending else None

    def acknowledge(self, report):
        with self.lock:
            if self.pending and self.pending[0] is report:
                self.pending.popleft()


def publish(observations, stopped, metrics, paused):
    config = observations.config
    url = f"http://{config['bind']}:{config['aggregator_port']}{OBSERVATIONS}"
    opener = build_opener(ProxyHandler({}), NoRedirect())
    last_failed = None
    while not stopped.is_set():
        report = observations.next_report()
        if report is None:
            stopped.wait(.05)
            continue
        if paused.is_set():
            observations.acknowledge(report)
            continue
        request = Request(url, json.dumps(report, allow_nan=False).encode(),
                          {'Content-Type': 'application/json'}, method='POST')
        try:
            with opener.open(request, timeout=config['http_timeout_seconds']):
                metrics.sent.inc()
            observations.acknowledge(report)
        except (URLError, OSError, ValueError) as exc:
            metrics.failures.inc()
            if last_failed is not report:
                logging.warning(json.dumps(dict(event='observation_delivery_failed',
                                                detector_id=report['detector_id'],
                                                window_start=report['window_start'], error=str(exc))))
                last_failed = report
            if isinstance(exc, HTTPError):
                exc.close()
                if 400 <= exc.code < 500:
                    observations.acknowledge(report)
            stopped.wait(.2)
