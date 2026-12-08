"""Readiness and authorized benign sending from the existing Mininet CLI."""
import json
import os
from pathlib import Path
import subprocess
from urllib.request import urlopen

DETECTORS = ('d1', 'd2', 'd3')


def link(node, name):
    with node.popen(['ip', '-j', '-d', 'link', 'show', 'dev', name],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        stdout, stderr = proc.communicate(timeout=3)
        if proc.returncode:
            raise RuntimeError(stderr.decode(errors='replace').strip())
    [result] = json.loads(stdout)
    return result


def check_topology(net):
    root = os.stat('/proc/self/ns/net').st_ino
    namespaces = set()
    links = {}
    for index, name in enumerate(('h1', *DETECTORS), 1):
        host = net.get(name)
        namespace = os.stat(f'/proc/{host.pid}/ns/net').st_ino
        if namespace == root or namespace in namespaces:
            raise ValueError(f'{name} must occupy its own network namespace')
        namespaces.add(namespace)
        endpoint = f'{name}-eth0'
        if endpoint not in host.intfNames():
            raise ValueError(f'{endpoint} is missing from the expected Mininet host')
        edge = link(host, endpoint)
        [peer] = json.loads(subprocess.check_output(
            ['ip', '-j', '-d', 'link', 'show', 'dev', f's1-eth{index}'], timeout=3))
        if (any(item.get('linkinfo', {}).get('info_kind') != 'veth'
                or 'master' in item or 'UP' not in item.get('flags', [])
                for item in (edge, peer))
                or edge['link_index'] != peer['ifindex']
                or peer['link_index'] != edge['ifindex']):
            raise ValueError(f'{endpoint} is not an up, unbridged veth peer for switch port {index}')
        links[name] = dict(namespace=namespace, endpoint=endpoint, switch_peer=peer['ifname'])
    return links


def exercise(net, output):
    """Record readiness independently of forwarding and traffic verification."""
    path = Path(output)
    with path.open('x') as stream:
        scenarios = {}
        if net is None or os.geteuid() != 0:
            scenarios['topology'] = dict(status='BLOCKED', reason='requires existing root Mininet CLI')
        else:
            try:
                scenarios['topology'] = dict(status='PASSED', links=check_topology(net))
            except (AttributeError, LookupError, OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
                scenarios['topology'] = dict(status='FAILED', reason=str(exc))
        endpoints = {'aggregator': 'http://172.18.50.1:8092/health',
                     **{name: f'http://172.18.50.{11 + index}:9106/metrics'
                        for index, name in enumerate(DETECTORS)}}
        for service, url in endpoints.items():
            if scenarios['topology']['status'] != 'PASSED':
                status = dict(status='SKIPPED', reason='topology readiness required')
            else:
                try:
                    with urlopen(url, timeout=2) as response:
                        status = dict(status='PASSED' if response.status == 200 else 'FAILED',
                                      http_status=response.status, url=url)
                except OSError as exc:
                    status = dict(status='FAILED', reason=str(exc), url=url)
            scenarios[service] = status
        json.dump(dict(schema_version=1, scenarios=scenarios), stream, indent=2)
        stream.write('\n')
    return scenarios


def send_benign(net, reservation, repeat, *, allow_live=False):
    """Send only the reserved built-in workload from the isolated h1 namespace."""
    import runpy
    import time

    from evaluation import handshake
    from evaluation.benign import MEASUREMENT, workload
    from evaluation.observe import fetch
    from detectors.bucket_hash import verify_evidence
    from traffic.capture import digest

    if not allow_live or net is None or os.geteuid() != 0:
        raise ValueError('an authorized root Mininet session is required')
    directory = Path(reservation)
    result_dir = directory / f'repeat-{repeat:03}'
    attempt = handshake.wait_for(
        result_dir, 'observer-attempt.json', time.monotonic() + handshake.OBSERVER_TIMEOUT,
        'observer', 'observer unavailable: no attempt published within 90 seconds')
    attempt_id = attempt['attempt_id']
    if time.monotonic() >= attempt['ready_deadline']:
        raise TimeoutError('observer readiness window already expired')

    # The log is also the exclusive sender claim. A duplicate owns no evidence.
    with (result_dir / 'sender.log').open('x') as output:
        try:
            os.fchmod(output.fileno(), 0o644)
            check_topology(net)
            switch = net.dynohash_switch
            manifest = json.loads((directory / 'manifest.json').read_text())
            config = manifest['configuration']
            fixture = workload(config['workload'])
            if (attempt.get('experiment_id') != config['experiment_id'] or attempt.get('repeat') != repeat
                    or attempt.get('bmv2_pid') != switch.pid):
                raise ValueError('observer attempt does not match the reservation, repeat or BMv2 PID')
            if (config['workload_origin'] != 'synthetic' or 'capture' in config
                    or config['measurement_seconds'] != MEASUREMENT
                    or not 1 <= repeat <= config['repeat_count']
                    or digest(manifest['fixture']) != config['fixture_sha256']
                    or json.loads(Path(manifest['fixture']).read_text()) != fixture
                    or verify_evidence(config['fixture_evidence']) != config['fixture_evidence_sha256']):
                raise ValueError('reservation does not match the verified benign fixture')
            state_config = manifest['settings']['state_config']['settings']
            if switch.poll() is not None:
                raise RuntimeError('topology switch exited before sender readiness')
            stream = runpy.run_path(str(Path(__file__).with_name('checkpoint4_adaptive.py')))['STREAM']
            handshake.check_peer(result_dir, 'observer')
            handshake.publish(result_dir, 'sender-ready.json', dict(
                attempt_id=attempt_id, bmv2_pid=switch.pid))
            release = handshake.wait_for(
                result_dir, 'measurement-start.json', time.monotonic() + handshake.RELEASE_TIMEOUT,
                'observer', 'observer did not release the sender within 30 seconds', attempt_id)
            while (remaining := release['release_at'] - time.monotonic()) > 0:
                handshake.check_peer(result_dir, 'observer')
                time.sleep(min(handshake.POLL_SECONDS, remaining))
            handshake.check_peer(result_dir, 'observer')
            if switch.poll() is not None:
                raise RuntimeError('topology switch exited before sending')
            if time.monotonic() >= release['launch_deadline']:
                raise TimeoutError('sender missed its measurement release window')

            started = time.time()
            child = net.get('h1').popen(['/usr/bin/python3', '-c', stream, json.dumps(fixture['ports']),
                                         str(fixture['duration_seconds'])], stdout=output, stderr=subprocess.STDOUT)
            try:
                launched_at = time.monotonic()
                if launched_at > release['launch_deadline']:
                    raise TimeoutError('sender child launch exceeded the measurement release window')
                handshake.publish(result_dir, 'sender-started.json', dict(
                    attempt_id=attempt_id, started_at=started, launched_at=launched_at))
                child_deadline = launched_at + fixture['duration_seconds'] + 3
                while child.poll() is None:
                    handshake.check_peer(result_dir, 'observer')
                    remaining = child_deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError('benign sender child exceeded its runtime limit')
                    try:
                        child.wait(timeout=min(handshake.POLL_SECONDS, remaining))
                    except subprocess.TimeoutExpired:
                        continue
                if child.returncode:
                    raise RuntimeError(f'benign sender child exited with status {child.returncode}')
                ended = time.time()
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=3)
            if switch.poll() is not None:
                raise RuntimeError('topology switch exited during sending')
            sent = json.loads((result_dir / 'sender.log').read_text())
            if sent['elapsed_seconds'] < fixture['duration_seconds']:
                raise ValueError('sender stopped before the fixture duration')
            bucket_state = {}
            if state_config['enabled']:
                time.sleep(1)
                for index, name in enumerate(DETECTORS, 11):
                    bucket_state[name] = {}
                    for bucket in fixture['buckets'].values():
                        handshake.check_peer(result_dir, 'observer')
                        url = (f'http://172.18.50.{index}:{state_config["port"]}'
                               f'/api/v1/state/buckets/{bucket}')
                        bucket_state[name][str(bucket)] = json.loads(fetch(url))
            receipt = dict(started_at=started, ended_at=ended, counts=sent['counts'],
                           bmv2_pid=switch.pid, bucket_state=bucket_state)
            handshake.check_peer(result_dir, 'observer')
            handshake.publish(result_dir, 'sender.json', receipt)
            return receipt['counts']
        except (Exception, KeyboardInterrupt) as exc:
            handshake.publish(result_dir, 'sender-failure.json', dict(
                attempt_id=attempt_id, status='FAILED', reason=str(exc) or type(exc).__name__))
            raise
