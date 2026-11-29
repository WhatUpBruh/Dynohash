"""Run Checkpoint 6 against the existing isolated Mininet topology."""
import argparse
from importlib import import_module
import json
import os
from pathlib import Path
import runpy
import signal
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode
from urllib.request import ProxyHandler, build_opener

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from aggregation.config import DEFAULT, load_config
from aggregation.observations import OBSERVATIONS
from controller.adaptive import load_settings
from controller.telemetry_client import TelemetryClient, validate_view
from detectors.bucket_hash import bucket_for

CASES = ('baseline', 'normal', 'distributed', 'duplicate', 'missing',
         'state_migration', 'prometheus', 'grafana')
VICTIM = '10.0.1.100'


class Blocked(RuntimeError):
    pass


def exercise(net, *, state_config=None, aggregation_config=DEFAULT, allow_live=False):
    directory = Path(tempfile.mkdtemp(prefix='checkpoint6-live-', dir=ROOT / 'logs'))
    results = {case: {'status': 'SKIPPED', 'reason': 'prerequisite not reached'} for case in CASES}
    report = dict(status='BLOCKED', scenarios=results, cleanup_errors=[], victim_ip=VICTIM,
                  evidence_directory=str(directory))
    phase = 'baseline'
    opener = build_opener(ProxyHandler({}))
    cp3 = runpy.run_path(str(ROOT / 'tests/topology/checkpoint3_detection.py'))

    def get(url, raw=False):
        with opener.open(url, timeout=2) as response:
            return response.read().decode() if raw else json.load(response)

    def poll(fn, timeout=12):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            value = fn()
            if value:
                return value
            time.sleep(.2)
        raise AssertionError('timed out waiting for ' + phase)

    def case(name, **data):
        results[name] = dict(status='PASSED', **data)

    def windows(start):
        return [get(api + '/windows?' + urlencode({'start': w['window_start']}))
                for w in get(api + '/windows') if w['window_start'] >= start]

    def collect(start, end):
        poll(lambda: get(api + '/status')['next_window_start'] >= end)
        return [w for w in windows(start) if w['window_start'] < end]

    def observed(windows_, owner=None):
        return sum(row['packets'] for w in windows_ for detector, r in w['reports'].items()
                   if owner is None or detector == owner for row in r['victims']
                   if row['victim_ip'] == VICTIM)

    def prove_totals(records):
        for window in records:
            rows = [row for r in window['reports'].values() for row in r['victims']
                    if row['victim_ip'] == VICTIM]
            for field in ('packets', 'bytes'):
                assert sum(row[field] for row in rows) == window['victims'].get(VICTIM, {}).get(field, 0)

    def stream(pattern, duration, name):
        started = int(time.time()) // width * width
        log = directory / (name + '.log')
        with log.open('w') as output:
            child = net.get('h1').popen(['/usr/bin/python3', '-c', cp4['STREAM'], json.dumps(pattern),
                                         str(duration)], stdout=output, stderr=subprocess.STDOUT)
            try:
                if child.wait(timeout=duration + 5):
                    raise RuntimeError('bounded Mininet test sender failed')
            finally:
                if child.poll() is None:
                    child.terminate()
                    child.wait(timeout=3)
        sent = json.loads(log.read_text())
        return started, collect(started, (int(time.time()) // width + 1) * width), sent

    def prometheus_query(metric):
        return get('http://127.0.0.1:9091/api/v1/query?' + urlencode({'query': metric}))

    def scrape_targets():
        payload = get('http://127.0.0.1:9091/api/v1/targets')
        active = [t for t in payload['data']['activeTargets']
                  if t['labels'].get('job', '').startswith('dynohash-')]
        return payload if len(active) == 5 and all(t['health'] == 'up' for t in active) else None

    def sample(metric):
        payload = prometheus_query(metric)
        values = payload['data']['result']
        return float(values[0]['value'][1]) if len(values) == 1 else None

    migration = {}

    def hook(point, data):
        nonlocal phase
        if point == 'ready':
            assert len(data['assignments']) == 64 and data['pipeline_verified']
            assignments = data['assignments']
            endpoints = {n: f"http://{config['peers'][n]}:{config['detector_metrics_port']}/metrics"
                         for n in ids}
            endpoints['controller'] = f"http://{config['bind']}:{config['controller_metrics_port']}/metrics"
            endpoints['aggregator'] = base + '/metrics'
            for name, url in endpoints.items():
                raw = get(url, raw=True)
                assert 'dynohash_' in raw
                (directory / (name + '.prom')).write_text(raw)
            adaptive_settings = load_settings()
            telemetry_client = TelemetryClient(adaptive_settings['collector_url'],
                                               adaptive_settings['http_timeout_seconds'])
            telemetry = validate_view(telemetry_client.read(), adaptive_settings, time.time())
            assert set(telemetry) == set(ids)
            empty = poll(lambda: next((w for w in windows(int(time.time()) - 8)
                                       if w['complete'] and not w['victims']), None))
            case('baseline', assignments=assignments, empty_window=empty, metrics=endpoints,
                 detector_pids=detector_pids, aggregator=get(base + '/health'), telemetry=telemetry)

            prom_metrics = ('sum(dynohash_detector_observed_packets_total)',
                            'dynohash_aggregator_packets_total', 'dynohash_aggregator_alerts_total',
                            'dynohash_controller_migrations_total{outcome="success"}')
            try:
                poll(scrape_targets)
                migration['prom_before'] = {metric: sample(metric) for metric in prom_metrics}
            except (OSError, AssertionError):
                results['prometheus'] = dict(status='BLOCKED', reason='required healthy scrape targets unavailable')

            ports = {}
            for port in range(41000, 42000):
                bucket = bucket_for(('10.0.0.1', VICTIM, port, 9002, 17))
                ports.setdefault(assignments[str(bucket)], str(port))
            assert set(ports) == set(ids)
            phase = 'normal'
            _, normal, sent = stream({ports[ids[0]]: 5}, 1, phase)
            prove_totals(normal)
            count = observed(normal)
            assert normal and count == sum(sent['counts'].values()) and all(w['complete'] for w in normal)
            assert all(w['verdict'] == 'below_threshold' for w in normal)
            case(phase, transmitted=sent, observed=count, windows=normal)

            phase = 'distributed'
            local_before = {name: get(endpoints[name], raw=True) for name in ids}
            start, records, sent = stream({port: 25 for port in ports.values()}, 3, phase)
            prove_totals(records)
            alerts = [a for a in get(api + '/alerts') if a['victim_ip'] == VICTIM
                      and a['window_start'] >= start and a['complete']
                      and set(a['contributing_detectors']) == set(ids)]
            assert alerts and observed(records) == sum(sent['counts'].values())
            readings = validate_view(telemetry_client.read(), adaptive_settings, time.time())
            local_threshold = json.loads((ROOT / 'config/checkpoint3.json').read_text())['threshold_pps']
            assert all(readings[n]['load_pps'] < local_threshold for n in ids)
            local_after = {name: get(endpoints[name], raw=True) for name in ids}
            def local_alerts(raw):
                return next(line for line in raw.splitlines()
                            if line.startswith('dynohash_detector_local_alerts_total '))
            assert all(local_alerts(local_before[n]) == local_alerts(local_after[n]) for n in ids)
            case(phase, transmitted=sent, observed=observed(records), windows=records, alerts=alerts,
                 local_alerts={n: local_alerts(local_after[n]) for n in ids},
                 local_threshold_pps=local_threshold, local_telemetry=readings)

            phase = 'duplicate'
            target = next(w for w in records if w['window_start'] == alerts[0]['window_start'])
            duplicate = target['reports'][ids[0]]
            before_alerts = get(api + '/alerts')
            previous = get(api + '/status')['counts']
            replay = '''import json,sys
from urllib.request import ProxyHandler, Request, build_opener
request = Request(sys.argv[1], sys.argv[2].encode(), {'Content-Type': 'application/json'})
with build_opener(ProxyHandler({})).open(request, timeout=2) as response:
    print(response.read().decode())
'''
            child = net.get(ids[0]).popen(['/usr/bin/python3', '-c', replay, base + OBSERVATIONS,
                                           json.dumps(duplicate)], stdout=subprocess.PIPE)
            try:
                payload = child.communicate(timeout=5)[0]
            finally:
                if child.poll() is None:
                    child.terminate()
                    child.wait(timeout=3)
            assert child.returncode == 0 and json.loads(payload)['status'] == 'duplicate'
            current = get(api + '/status')['counts']
            assert current['duplicate'] == previous['duplicate'] + 1
            assert get(api + '/windows?' + urlencode({'start': target['window_start']})) == target
            assert (current['packets'], current['bytes']) == (previous['packets'], previous['bytes'])
            assert get(api + '/alerts') == before_alerts
            case(phase, replay=duplicate, before=previous, after=current)

            phase = 'missing'
            pid = detector_pids[ids[-1]]
            os.kill(pid, signal.SIGUSR1)
            try:
                start = (int(time.time()) // width + 1) * width
                def missing_window():
                    return next((w for w in windows(start)
                                 if w['missing_detectors'] == [ids[-1]] and not w['complete']
                                 and w['verdict'] == 'indeterminate' and observed([w], ids[0])), None)
                _, partial, sent = stream({ports[ids[0]]: 5}, 2, 'missing')
                missing = next((w for w in partial if w['window_start'] >= start
                                and w['missing_detectors'] == [ids[-1]] and not w['complete']
                                and w['verdict'] == 'indeterminate' and observed([w], ids[0])), None)
                if missing is None:
                    missing = poll(missing_window)
                assert observed(partial, ids[0]) == sum(sent['counts'].values())
                prove_totals(partial)
            finally:
                try:
                    os.kill(pid, signal.SIGUSR1)
                except OSError as exc:
                    report['cleanup_errors'].append(str(exc))
                    raise
            restored = poll(lambda: next((w for w in windows(missing['window_end']) if w['complete']), None))
            case(phase, missing=missing, resumed=restored, transmitted=sent, windows=partial)
            phase = 'state_migration'
        elif point == 'before_send':
            migration['start'] = int(time.time()) // width * width
        elif point == 'before_migration':
            migration['before'] = data
            migration['quiet_start'] = (int(time.time()) // width + 1) * width
        elif point == 'after_send':
            records = collect(migration['restart'], (int(time.time()) // width + 1) * width)
            prove_totals(records)
            assert all(w['complete'] for w in records)
            assert observed(records, data['owner']) == observed(records) == data['packets']
            migration[point] = dict(transmitted=data, windows=records, observed=observed(records))
            if 'prom_before' in migration:
                phase = 'prometheus'
                for metric, before in migration['prom_before'].items():
                    assert before is not None
                    poll(lambda: (sample(metric) or 0) > before)
                payloads = {metric: prometheus_query(metric) for metric in migration['prom_before']}
                dashboard_path = ROOT / 'monitoring/grafana/dashboards/dynohash-overview.json'
                dashboard = json.loads(dashboard_path.read_text())
                dashboard_queries = {p['title']: [prometheus_query(t['expr']) for t in p['targets']]
                                     for p in dashboard['panels']}
                assert all(q['status'] == 'success' for queries in dashboard_queries.values()
                           for q in queries)
                targets = scrape_targets()
                assert targets
                (directory / 'prometheus.json').write_text(json.dumps(dict(targets=targets, queries=payloads,
                                    dashboard_queries=dashboard_queries), indent=2))
                case('prometheus', before=migration['prom_before'], queries=payloads,
                     evidence=str(directory / 'prometheus.json'))
                phase = 'state_migration'
        elif point == 'after_migration':
            end = max(migration['quiet_start'] + width, (int(time.time()) // width + 1) * width)
            records = collect(migration['start'], end)
            prove_totals(records)
            assert records and all(w['complete'] for w in records)
            before = migration['before']
            assert observed(records, before['owner']) == observed(records) == before['packets']
            quiet = [w for w in records if w['window_start'] >= migration['quiet_start']]
            assert quiet and observed(quiet) == 0
            migration['before_and_import_windows'] = records
            migration['restart'] = int(time.time()) // width * width

    try:
        report['environment'] = cp3['environment']()
        report['switch_pids_before'] = report['environment']['switch_pids']
        if report['environment']['status'] != 'READY':
            raise Blocked('; '.join(report['environment']['reasons']))
        if net is None or not allow_live or state_config is None:
            raise Blocked('existing Mininet net, enabled state config and allow_live=True required')
        try:
            import_module('prometheus_client')
        except ImportError as exc:
            raise Blocked(
                f'Mininet CLI Python ({sys.executable}) cannot import prometheus_client. '
                'For Ubuntu system Python, run sudo apt-get install -y '
                'python3-prometheus-client in a regular terminal.'
            ) from exc
        try:
            subprocess.run(
                [str(ROOT / '.venv/bin/python'), '-B', '-c', 'import prometheus_client'],
                check=True, capture_output=True, text=True, timeout=5,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise Blocked(
                'Project virtual environment check failed for prometheus_client. '
                'Set up .venv and run .venv/bin/python -m pip install -r '
                'tools/p4runtime-requirements.txt in a regular terminal.'
            ) from exc
        config = load_config(aggregation_config)
        report['config'] = config
        ids = config['expected_detectors']
        width = config['window_seconds']
        if len(ids) != 3 or width != 1 or (not 30 <= config['threshold_pps'] <= 65 or
                                         config['threshold_bytes_per_second'] is not None):
            raise Blocked('requires 3 detectors, 1-second windows and global threshold 30–65 PPS')
        cp4 = runpy.run_path(str(ROOT / 'tests/topology/checkpoint4_adaptive.py'))
        detector_pids = {}
        for name in ids:
            matches = cp4['detector_processes'](net.get(name), name)
            pids = []
            for pid in matches:
                try:
                    args = Path(f'/proc/{pid}/cmdline').read_bytes().split(bytes(1))
                except OSError:
                    continue
                if b'--allow-observation-test-pause' in args and any(
                        arg == b'--aggregation-config' or arg.startswith(b'--aggregation-config=')
                        for arg in args):
                    pids.append(pid)
            if len(matches) != 1 or len(pids) != 1:
                raise Blocked(name + ': requires one identifiable detector with test pause enabled')
            detector_pids[name] = pids[0]
        base = f"http://{config['bind']}:{config['aggregator_port']}"
        api = base + '/api/v1'
        try:
            get(base + '/health')
        except OSError as exc:
            raise Blocked('aggregator unavailable') from exc
        cp5 = runpy.run_path(str(ROOT / 'tests/topology/checkpoint5_state.py'))
        ownership = cp5['exercise'](net, state_config=state_config, allow_live=True,
                                    observe_phase=hook, aggregation_config=aggregation_config)
        report['migration'] = ownership
        report['migration_observations'] = migration
        if ownership['status'] == 'BLOCKED':
            raise Blocked(ownership.get('error', 'state harness blocked'))
        if ownership['status'] != 'PASSED':
            raise AssertionError(ownership.get('error', 'state harness failed'))
        case('state_migration', observation_evidence=migration, restoration=ownership['restoration'])
        try:
            grafana = get('http://127.0.0.1:3000/api/health')
            (directory / 'grafana-health.json').write_text(json.dumps(grafana, indent=2))
            results['grafana'] = dict(status='SKIPPED', health=grafana,
                                      reason='authenticated browser and panel verification required')
        except OSError as exc:
            results['grafana'] = dict(status='BLOCKED', reason=str(exc))
        report['status'] = 'BLOCKED'
    except Blocked as exc:
        results[phase] = dict(status='BLOCKED', reason=str(exc))
        report.update(status='BLOCKED', error=str(exc))
    except Exception as exc:
        results[phase] = dict(status='FAILED', reason=repr(exc))
        report.update(status='FAILED', error=repr(exc))
    finally:
        report['switch_pids_after'] = cp3['environment']()['switch_pids']
        if report.get('switch_pids_before', []) != report['switch_pids_after']:
            report['cleanup_errors'].append('BMv2 PID set changed')
        if report['cleanup_errors']:
            report['status'] = 'FAILED'
        (directory / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print('Checkpoint 6', report['status'], directory / 'report.json')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check-environment', action='store_true', required=True)
    parser.parse_args()
    result = exercise(None)
    raise SystemExit(2 if result['status'] == 'BLOCKED' else 1)
