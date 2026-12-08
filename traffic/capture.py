"""Streaming classic PCAP I/O and DynoHash-compatible packet classification."""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from struct import Struct, unpack_from
from ipaddress import ip_address


MAGIC = {
    bytes.fromhex('d4c3b2a1'): ('<', 1000),
    bytes.fromhex('a1b2c3d4'): ('>', 1000),
    bytes.fromhex('4d3cb2a1'): ('<', 1),
    bytes.fromhex('a1b23c4d'): ('>', 1),
}
MAX_RECORD = 16 * 1024 * 1024


def digest(path):
    result = sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            result.update(block)
    return result.hexdigest()


@dataclass(frozen=True)
class Packet:
    timestamp_ns: int
    wire_length: int
    data: bytes
    record_header: bytes


class Capture:
    def __init__(self, stream):
        self.stream = stream
        self.header = stream.read(24)
        if len(self.header) != 24 or self.header[:4] not in MAGIC:
            raise ValueError('expected classic PCAP (PCAPNG requires offline conversion)')
        endian, self.scale = MAGIC[self.header[:4]]
        major, minor, _, _, self.snaplen, link = unpack_from(endian + 'HHIIII', self.header, 4)
        if (major, minor) != (2, 4) or not 0 < self.snaplen <= MAX_RECORD:
            raise ValueError('unsupported PCAP version or snap length')
        self.link_type = link & 0xFFFF
        self.has_link_flags = link != self.link_type
        self.record = Struct(endian + 'IIII')
        self.tail_error = None

    def __iter__(self):
        while header := self.stream.read(self.record.size):
            if len(header) < self.record.size:
                self.tail_error = 'partial_record_header'
                return
            seconds, fraction, included, wire = self.record.unpack(header)
            if included > self.snaplen or included > wire or fraction * self.scale >= 10**9:
                self.tail_error = 'invalid_record_header'
                return
            data = self.stream.read(included)
            if len(data) != included:
                self.tail_error = 'partial_record_payload'
                return
            yield Packet(seconds * 10**9 + fraction * self.scale, wire, data, header)


def classify(capture, packet):
    """Return network family, disposition and supported directional five-tuple."""
    data = packet.data
    if capture.link_type != 1 or capture.has_link_flags:
        return 'unknown', 'unsupported_link', None
    if len(data) < 14:
        return 'unknown', 'short_ethernet', None
    ethertype = data[12:14]
    family = {b'\x08\x00': 'ipv4', b'\x86\xdd': 'ipv6'}.get(ethertype, 'other')
    if len(data) < packet.wire_length:
        return family, 'snaplen_truncated', None
    if family != 'ipv4':
        reason = 'vlan' if ethertype in (b'\x81\x00', b'\x88\xa8') else family
        return family, reason, None
    if len(data) < 34 or data[14] >> 4 != 4 or data[14] & 15 < 5:
        return family, 'malformed_ipv4', None
    if data[14] & 15 != 5:
        return family, 'ipv4_options', None
    total, _, flags = unpack_from('!HHH', data, 16)
    if total < 20 or flags & 0x8000:
        return family, 'malformed_ipv4', None
    if total + 14 > len(data):
        return family, 'short_ipv4_payload', None
    if flags & 0x3FFF:
        return family, 'fragmented', None
    protocol = data[23]
    length = total - 20
    if protocol == 6:
        if length < 20 or not 20 <= (data[46] >> 4) * 4 <= length:
            return family, 'malformed_tcp', None
    elif protocol == 17:
        if length < 8 or unpack_from('!H', data, 38)[0] != length:
            return family, 'malformed_udp', None
    else:
        return family, 'unsupported_ip_protocol', None
    ports = unpack_from('!HH', data, 34)
    return family, 'tcp' if protocol == 6 else 'udp', (
        str(ip_address(data[26:30])), str(ip_address(data[30:34])), *ports, protocol)
