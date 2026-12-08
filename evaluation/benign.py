"""Reserve deterministic benign CP7 workloads. This module sends no traffic."""
import argparse
import json
from pathlib import Path

from detectors.bucket_hash import bucket_for, verify_evidence
from traffic.capture import digest
from traffic.preprocess import write_json
from .runner import MODES, reserve

VICTIM = '10.0.1.100'
DURATION = 24
MEASUREMENT = 34


def workload(name):
    owners = {
        'balanced': (0, 1, 2),
        'imbalanced': (0, 0, 1, 2),
    }[name]
    ports = {}
    buckets = {}
    for owner, rate in zip(owners, (240, 240, 240) if name == 'balanced' else (240, 240, 210, 30)):
        for port in range(41000, 42000):
            bucket = bucket_for(('10.0.0.1', VICTIM, port, 9002, 17))
            if bucket % 3 == owner and bucket not in buckets.values():
                ports[str(port)] = rate
                buckets[str(port)] = bucket
                break
        else:
            raise RuntimeError('unable to select distinct fixture buckets')
    return dict(schema_version=1, name=name, duration_seconds=DURATION, ports=ports, buckets=buckets)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('mode', choices=MODES)
    parser.add_argument('workload', choices=('balanced', 'imbalanced'))
    parser.add_argument('--evidence', type=Path, required=True)
    parser.add_argument('--state-config', default='config/checkpoint5.json')
    parser.add_argument('--aggregation-config', default='config/checkpoint6.json')
    parser.add_argument('--repeat-count', type=int, default=3)
    args = parser.parse_args()
    args.root = args.root.expanduser().resolve()
    evidence_hash = verify_evidence(args.evidence)
    fixture_path = args.root / ('benign-' + args.workload + '.json')
    args.root.mkdir(parents=True, exist_ok=True)
    fixture = workload(args.workload)
    if fixture_path.exists():
        if json.loads(fixture_path.read_text()) != fixture:
            raise ValueError('existing fixture does not match the deterministic workload')
    else:
        write_json(fixture_path, fixture)
    print(reserve(dict(
        experiment_id=f'{args.mode}-{args.workload}', mode=args.mode,
        workload_origin='synthetic', workload=args.workload,
        fixture=str(fixture_path), fixture_sha256=digest(fixture_path),
        fixture_evidence=str(args.evidence.resolve()), fixture_evidence_sha256=evidence_hash,
        output_root=str(args.root), detector_config='config/checkpoint3.json',
        controller_config='config/checkpoint4.json', aggregation_config=args.aggregation_config,
        state_config=args.state_config, warmup_seconds=5, measurement_seconds=MEASUREMENT,
        drain_seconds=3, repeat_count=args.repeat_count)))


if __name__ == '__main__':
    main()
