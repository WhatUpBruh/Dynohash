"""Checkpoint 6 configuration and management network discovery."""
import ipaddress
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT = ROOT / 'config/checkpoint6.json'
NETWORK = ROOT / 'config/dynohash.json'


def load_config(path=DEFAULT, network_path=NETWORK):
    config = json.loads(Path(path).read_text())
    network = json.loads(Path(network_path).read_text())
    peers = {d['id']: str(ipaddress.IPv4Address(d['management_ip']))
             for d in network['detectors']}
    ids = config['expected_detectors']
    if not isinstance(ids, list) or not ids or not all(isinstance(n, str) and n in peers for n in ids):
        raise ValueError('expected_detectors must list configured detector IDs')
    if len(set(ids)) != len(ids):
        raise ValueError('duplicate expected detector ID')
    limits = dict(window_seconds=(1, 60), grace_seconds=(1, 30), retention_windows=(1, 300),
                  max_victims_per_report=(1, 1024), pending_reports=(1, 32),
                  alert_cooldown_seconds=(0, 3600))
    ports = ('aggregator_port', 'detector_metrics_port', 'controller_metrics_port')
    limits.update({key: (1024, 65535) for key in ports})
    for key, (minimum, maximum) in limits.items():
        value = config[key]
        if type(value) is not int or not minimum <= value <= maximum:
            raise ValueError(key + ' outside supported range')
    if len({config[k] for k in ports}) != len(ports):
        raise ValueError('Checkpoint 6 ports must be distinct')
    for key, maximum in [('http_timeout_seconds', 5), ('threshold_pps', 10**12),
                         ('threshold_bytes_per_second', 10**15)]:
        value = config[key]
        if key == 'threshold_bytes_per_second' and value is None:
            continue
        if type(value) not in (int, float) or not 0 < value <= maximum:
            raise ValueError(key + ' outside supported range')
    config['bind'] = str(ipaddress.IPv4Address(network['management_bridge_ip']))
    config['peers'] = {name: peers[name] for name in ids}
    return config
