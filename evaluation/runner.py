"""Reserve an immutable provenance record for a manually managed experiment."""
import argparse
import json
from pathlib import Path
import re
from datetime import datetime, timezone
from hashlib import sha256

from aggregation.config import load_config as load_aggregation
from controller.adaptive import load_settings
from detectors.bucket_hash import verify_evidence
from detectors.bucket_state import load_state_config
from detectors.statistics import validate_config as validate_detector
from traffic.capture import digest
from traffic.preprocess import write_json

MODES = {'static': 'hash', 'packet-round-robin': 'packet-round-robin', 'dynohash': 'hash'}


def reserve(config):
    mode = config['mode']
    if mode not in MODES:
        raise ValueError('unknown forwarding mode')
    experiment_id = config['experiment_id']
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,79}', experiment_id):
        raise ValueError('invalid experiment identifier')
    if config['workload_origin'] not in ('dataset', 'synthetic'):
        raise ValueError('invalid workload origin')
    if not isinstance(config['workload'], str) or not config['workload'].strip():
        raise ValueError('workload name is required')
    for key, minimum in (('warmup_seconds', 0), ('measurement_seconds', 1),
                         ('drain_seconds', 0), ('repeat_count', 1)):
        if type(config[key]) is not int or config[key] < minimum:
            raise ValueError(f'invalid {key}')
    fixture = 'fixture' in config
    if fixture and ('capture' in config or config['workload_origin'] != 'synthetic'):
        raise ValueError('the benign fixture is a separate synthetic workload')
    input_key = 'fixture' if fixture else 'capture'
    source = Path(config[input_key]).expanduser().resolve(strict=True)
    if digest(source) != config[input_key + '_sha256']:
        raise ValueError(f'{input_key} checksum differs from configuration')
    if fixture and verify_evidence(config['fixture_evidence']) != config['fixture_evidence_sha256']:
        raise ValueError('fixture attribution evidence changed')
    configs = {key: Path(config[key]).expanduser().resolve(strict=True)
               for key in ('detector_config', 'controller_config', 'aggregation_config', 'state_config')}
    state = load_state_config(configs['state_config'])
    load_aggregation(configs['aggregation_config'])
    load_settings(configs['controller_config'])
    if state['enabled'] != (mode == 'dynohash'):
        raise ValueError('state transfer must be enabled only in DynoHash')
    evidence_digest = verify_evidence(state['attribution_evidence']) if state['enabled'] else None
    snapshots = {key: dict(path=str(path), sha256=digest(path), settings=json.loads(path.read_text()))
                 for key, path in configs.items()}
    validate_detector(snapshots['detector_config']['settings'])
    common = {key: config[key] for key in (input_key + '_sha256', 'warmup_seconds',
                                          'measurement_seconds', 'drain_seconds')}
    common.update({key: snapshot['sha256'] for key, snapshot in snapshots.items() if key != 'state_config'})
    comparison_key = sha256(json.dumps(common, sort_keys=True).encode()).hexdigest()
    output = Path(config['output_root']).expanduser() / experiment_id
    output.mkdir(parents=True, exist_ok=False)
    write_json(output / 'manifest.json', dict(schema_version=1, status='RESERVED',
               created_at=datetime.now(timezone.utc).isoformat(), configuration=config,
               **{input_key: str(source)}, pipeline_mode=MODES[mode], adaptive=mode == 'dynohash',
               hash_evidence_sha256=evidence_digest, settings=snapshots, comparison_key=comparison_key,
               completed_repeats=0))
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config', type=Path)
    args = parser.parse_args()
    print(reserve(json.loads(args.config.read_text())))


if __name__ == '__main__':
    main()
