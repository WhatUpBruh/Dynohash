"""Inventory and prepare local captures for offline evaluation."""
import argparse
from collections import Counter
from contextlib import ExitStack
import json
from pathlib import Path
import tempfile

from detectors.bucket_hash import bucket_for, verify_evidence
from .capture import MAGIC, Capture, classify, digest

DEFAULT_ROOT = Path.home() / 'dynohash-datasets/cicddos2019'
PCAPNG_MAGIC = bytes.fromhex('0a0d0d0a')


def discover(root):
    for path in sorted(Path(root).rglob('*')):
        if path.is_file():
            with path.open('rb') as stream:
                magic = stream.read(4)
            if magic in MAGIC or magic == PCAPNG_MAGIC:
                yield path


def write_json(path, value):
    with Path(path).open('x') as stream:
        json.dump(value, stream, indent=2, allow_nan=False)
        stream.write('\n')


def inventory(path, *, evidence=None, limit=250_000):
    if type(limit) is not int or limit < 1:
        raise ValueError('distinct limit must be positive')
    path = Path(path)
    evidence_digest = verify_evidence(evidence) if evidence else None
    result = {'path': str(path.resolve()), 'bytes': path.stat().st_size, 'sha256': digest(path)}
    families, dispositions, ipv4_protocols = Counter(), Counter(), Counter()
    flows, sources, destinations = Counter(), Counter(), Counter()
    omitted = Counter()
    buckets = [0] * 64 if evidence_digest else None
    first = last = None
    regressions = 0
    with path.open('rb') as stream:
        if stream.read(4) == PCAPNG_MAGIC:
            return dict(result, format='pcapng', status='SKIPPED', reason='offline conversion required')
        stream.seek(0)
        capture = Capture(stream)
        for packet in capture:
            if first is None:
                first = packet.timestamp_ns
            elif packet.timestamp_ns < last:
                regressions += 1
            last = packet.timestamp_ns
            family, reason, flow = classify(capture, packet)
            families[family] += 1
            dispositions[reason] += 1
            if family == 'ipv4' and len(packet.data) >= 34 and packet.data[14] >> 4 == 4:
                ipv4_protocols[packet.data[23]] += 1
            if flow is None:
                continue
            for name, counter, key in (('flows', flows, flow), ('sources', sources, flow[0]),
                                       ('destinations', destinations, flow[1])):
                if key in counter or len(counter) < limit:
                    counter[key] += 1
                else:
                    omitted[name] += 1
            if buckets is not None:
                buckets[bucket_for(flow)] += 1
    owners = None if buckets is None else {f'd{i+1}': sum(buckets[i::3]) for i in range(3)}
    return dict(result, format='pcap', status='PARTIAL' if capture.tail_error else 'SCANNED',
                link_type=capture.link_type, snaplen=capture.snaplen, packet_count=sum(families.values()),
                first_timestamp_ns=first, last_timestamp_ns=last,
                duration_ns=None if first is None else last - first, timestamp_regressions=regressions,
                network_counts=dict(families), ipv4_protocol_counts=dict(ipv4_protocols),
                dispositions=dict(dispositions),
                capture_tail_error=capture.tail_error,
                unique_supported_flows=len(flows), unique_supported_sources=len(sources),
                unique_supported_destinations=len(destinations), distinct_limit=limit,
                omitted_packets=dict(omitted),
                most_active_supported_destinations=destinations.most_common(10) if not omitted['destinations'] else None,
                supported_flow_size_histogram=dict(sorted(Counter(flows.values()).items())) if not omitted['flows'] else None,
                hash_evidence_sha256=evidence_digest, bucket_packets=buckets, initial_owner_packets=owners)


def prepare(path, output_root, *, start_ns=None, end_ns=None, max_records=None):
    if (start_ns is not None and end_ns is not None and start_ns >= end_ns
            or max_records is not None and max_records < 1):
        raise ValueError('invalid interval or record limit')
    path = Path(path)
    root = Path(output_root)
    root.mkdir(parents=True, exist_ok=True)
    source_digest = digest(path)
    with path.open('rb') as stream, ExitStack() as stack:
        capture = Capture(stream)
        if capture.link_type != 1 or capture.has_link_flags:
            raise ValueError('preparation requires unflagged Ethernet PCAP')
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=root)))
        prepared = work / 'capture.pcap'
        selected = written = 0
        counts = Counter()
        first = last = prior = None
        with prepared.open('wb') as out:
            out.write(capture.header)
            for packet in capture:
                stamp = packet.timestamp_ns
                if prior is not None and stamp < prior and (start_ns is not None or end_ns is not None):
                    raise ValueError('time selection requires monotonic input timestamps')
                prior = stamp
                if (start_ns is not None and stamp < start_ns) or (end_ns is not None and stamp >= end_ns):
                    continue
                selected += 1
                _, reason, flow = classify(capture, packet)
                counts[reason] += 1
                if flow is not None:
                    out.write(packet.record_header)
                    out.write(packet.data)
                    if first is None:
                        first = stamp
                    last = stamp
                    written += 1
                if selected == max_records:
                    break
        if capture.tail_error:
            raise ValueError(f'incomplete input: {capture.tail_error}')
        if digest(path) != source_digest:
            raise ValueError('input changed during preparation')
        manifest = dict(schema_version=1, input=str(path.resolve()), input_sha256=source_digest,
                        capture='capture.pcap', output_sha256=digest(prepared), selected_records=selected,
                        written_packets=written, dispositions=dict(counts), start_ns=start_ns,
                        end_ns=end_ns, max_records=max_records, ethernet='unchanged',
                        timestamp_mapping='identity', first_timestamp_ns=first, last_timestamp_ns=last)
        result = Path(tempfile.mkdtemp(prefix='prepared-', dir=root))
        prepared.rename(result / prepared.name)
        write_json(result / 'manifest.json', manifest)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    scan = sub.add_parser('inventory')
    scan.add_argument('--root', type=Path, default=DEFAULT_ROOT)
    scan.add_argument('--output', type=Path, required=True)
    scan.add_argument('--evidence', type=Path)
    prep = sub.add_parser('prepare')
    prep.add_argument('source', type=Path)
    prep.add_argument('--output-root', type=Path, default=DEFAULT_ROOT / 'prepared')
    for option in ('--start-ns', '--end-ns', '--max-records'):
        prep.add_argument(option, type=int)
    args = parser.parse_args()
    if args.command == 'inventory':
        raw = args.root / 'raw'
        if not raw.is_dir():
            parser.error(f'missing raw directory: {raw}')
        write_json(args.output, {'schema_version': 1,
                                'captures': [inventory(p, evidence=args.evidence) for p in discover(raw)],
                                'label_files': sorted(str(p) for p in (args.root / 'labels').rglob('*') if p.is_file())})
    else:
        print(prepare(args.source, args.output_root, start_ns=args.start_ns, end_ns=args.end_ns,
                      max_records=args.max_records))


if __name__ == '__main__':
    main()
