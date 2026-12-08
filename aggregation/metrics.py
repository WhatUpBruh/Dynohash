"""Process-local Prometheus registries with fixed label sets."""
import time

from prometheus_client import (
    CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Gauge, Histogram,
    ProcessCollector, generate_latest, start_http_server,
)
from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily


def render(registry):
    return generate_latest(registry), CONTENT_TYPE_LATEST


def serve_metrics(address, port, registry):
    return start_http_server(port, addr=address, registry=registry)[0]


class Metrics:
    def __init__(self, prefix):
        self.prefix = 'dynohash_' + prefix + '_'
        self.registry = CollectorRegistry()
        self.metric(Gauge, 'available', 'Process metrics endpoint availability').set(1)

    def metric(self, kind, name, help_text, labels=()):
        return kind(self.prefix + name, help_text, labels, registry=self.registry)


class DetectorMetrics(Metrics):
    def __init__(self):
        super().__init__('detector')
        ProcessCollector(registry=self.registry)
        self.packets = self.metric(Counter, 'observed_packets', 'Accepted captured packets')
        self.bytes = self.metric(Counter, 'observed_bytes', 'Accepted captured Ethernet bytes')
        self.pps = self.metric(Gauge, 'packets_per_second', 'Local rolling observed packets per second')
        self.bps = self.metric(Gauge, 'bytes_per_second', 'Local rolling observed bytes per second')
        self.alerts = self.metric(Counter, 'local_alerts', 'Local detection alerts')
        self.sent = self.metric(Counter, 'reports_sent', 'Acknowledged observation reports')
        self.failures = self.metric(Counter, 'report_failures', 'Failed report delivery attempts')
        self.state = self.metric(Counter, 'state_requests', 'Successful state API requests', ('operation',))
        for operation in ('export', 'prepare', 'status', 'commit', 'finalize', 'abort'):
            self.state.labels(operation)


class ControllerMetrics(Metrics):
    def __init__(self, ids):
        super().__init__('controller')
        ProcessCollector(registry=self.registry)
        self.owners = self.metric(Gauge, 'buckets', 'Verified owned buckets', ('detector',))
        self.load = self.metric(Gauge, 'load_pps', 'Validated detector load', ('detector',))
        self.age = self.metric(Gauge, 'telemetry_age_seconds', 'Telemetry age at decision', ('detector',))
        self.overload = self.metric(Gauge, 'overloaded', 'Current adaptive imbalance source', ('detector',))
        self.migrations = self.metric(Counter, 'migrations', 'Migration invocation and result',
                                      ('outcome',))
        for outcome in ('attempt', 'success', 'failure'):
            self.migrations.labels(outcome)
        self.duration = self.metric(Histogram, 'migration_duration_seconds', 'Migration and verification time')
        self.active = self.metric(Gauge, 'migration_active', 'Migration invocation in progress')
        self.ids = tuple(ids)

    def update(self, adaptive, result):
        for name in self.ids:
            if adaptive.expected is not None:
                self.owners.labels(name).set(sum(owner == name for owner in adaptive.expected.values()))
            reading = result['detectors'].get(name, {})
            self.load.labels(name).set(reading['load_pps'] if reading.get('fresh') else float('nan'))
            self.age.labels(name).set(reading.get('age_seconds', float('nan')))
            self.overload.labels(name).set(int(bool(adaptive.pair and adaptive.pair[0] == name))
                                           if 'gap_pps' in result else float('nan'))

    def measure_migration(self):
        return _MigrationMeasurement(self)


class _MigrationMeasurement:
    def __init__(self, metrics):
        self.metrics = metrics

    def __enter__(self):
        self.started = time.monotonic()
        self.metrics.migrations.labels('attempt').inc()
        self.metrics.active.set(1)

    def __exit__(self, exc_type, *_):
        self.metrics.active.set(0)
        self.metrics.duration.observe(time.monotonic() - self.started)
        self.metrics.migrations.labels('failure' if exc_type else 'success').inc()


class AggregateCollector:
    def __init__(self, store):
        self.store = store

    def collect(self):
        store = self.store
        status = store.status()
        for result in ('received', 'accepted', 'duplicate', 'invalid', 'late'):
            yield CounterMetricFamily('dynohash_aggregator_reports_' + result,
                                      'Observation reports ' + result, value=store.counts[result])
        windows = CounterMetricFamily('dynohash_aggregator_windows', 'Finalized windows', labels=['status'])
        for state in ('complete', 'incomplete'):
            windows.add_metric([state], store.counts[state])
        yield windows
        for key in ('packets', 'bytes', 'alerts'):
            yield CounterMetricFamily('dynohash_aggregator_' + key, 'Finalized aggregate ' + key,
                                      value=store.counts[key])
        yield GaugeMetricFamily('dynohash_aggregator_expected_detectors', 'Expected detectors',
                                value=len(store.ids))
        yield GaugeMetricFamily('dynohash_aggregator_reporting_detectors', 'Detectors with fresh reports',
                                value=sum(not d['stale'] for d in status['detectors'].values()))
        age = GaugeMetricFamily('dynohash_aggregator_report_age_seconds', 'Age of last accepted window end',
                                labels=['detector'])
        for name, data in status['detectors'].items():
            end = data['last_window_end']
            age.add_metric([name], store.now - end if end is not None else float('nan'))
        yield age


def aggregate_metrics(store):
    metrics = Metrics('aggregator')
    ProcessCollector(registry=metrics.registry)
    metrics.registry.register(AggregateCollector(store))
    return metrics.registry
