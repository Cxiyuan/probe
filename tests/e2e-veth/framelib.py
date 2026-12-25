"""Ethernet/IPv4 frame construction and pcap parsing for the veth E2E harness.

Only the Python standard library is used. The helpers here are shared by the
orchestrator and by the stand-in Zeek/Suricata consumers. Frames carry an
``E2E:<tag>`` marker in the UDP payload so a test can tell its own traffic
apart; matching between consumers uses the IPv4 identification field plus the
fragment offset, which survives fragmentation.
"""

from __future__ import annotations

import re
import socket
import struct
from pathlib import Path
from typing import Iterator

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_VLAN = 0x8100
ETHERTYPE_ARP = 0x0806
IPPROTO_TCP = 6
IPPROTO_UDP = 17

PCAP_MAGIC = 0xA1B2C3D4
PCAP_SNAPLEN = 262144
PCAP_LINKTYPE_ETHERNET = 1

ETH_P_ALL = 0x0003

MAC_CLIENT = bytes.fromhex("0200000000a1")
MAC_SERVER = bytes.fromhex("0200000000b2")

_TAG_RE = re.compile(rb"E2E:([ -~]{1,80})")


def checksum(data: bytes) -> int:
    """Internet checksum (RFC 1071)."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for index in range(0, len(data), 2):
        total += (data[index] << 8) | data[index + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_ipv4(
    src_ip: str,
    dst_ip: str,
    proto: int,
    payload: bytes,
    ident: int,
    *,
    frag_off_units: int = 0,
    more_fragments: bool = False,
    ttl: int = 64,
) -> bytes:
    flags_frag = (0x2000 if more_fragments else 0) | (frag_off_units & 0x1FFF)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(payload),
        ident & 0xFFFF,
        flags_frag,
        ttl,
        proto,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return header[:10] + struct.pack("!H", checksum(header)) + header[12:] + payload


def ethernet(src_mac: bytes, dst_mac: bytes, payload: bytes,
             ethertype: int = ETHERTYPE_IPV4) -> bytes:
    return dst_mac + src_mac + struct.pack("!H", ethertype) + payload


def build_udp_frame(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    ident: int,
    tag: str,
    *,
    payload_size: int = 64,
    src_mac: bytes = MAC_CLIENT,
    dst_mac: bytes = MAC_SERVER,
) -> bytes:
    """Build one unfragmented Ethernet/IPv4/UDP frame with an E2E marker."""
    payload = b"E2E:" + tag.encode("ascii") + b"\x00"
    if len(payload) > payload_size:
        raise ValueError("E2E tag does not fit in the configured payload")
    payload += b"P" * (payload_size - len(payload))
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = build_ipv4(src_ip, dst_ip, IPPROTO_UDP, udp, ident)
    return ethernet(src_mac, dst_mac, ip)


def build_udp_fragment_pair(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    ident: int,
    tag: str,
    *,
    payload_size: int = 64,
) -> list[bytes]:
    """Build a non-first + first fragment pair for one UDP datagram.

    The non-first fragment is returned first on purpose: the flow classifier
    must buffer it and release it when the first fragment arrives.
    """
    payload = b"E2E:" + tag.encode("ascii") + b"\x00"
    if len(payload) > payload_size:
        raise ValueError("E2E tag does not fit in the configured payload")
    payload += b"P" * (payload_size - len(payload))
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    # 16 bytes = 8-byte UDP header + 8 bytes of data: both multiples of 8.
    # The fragment offset of the trailing part is therefore 16 / 8 = 2 units.
    first_data = udp[:16]
    rest = udp[16:]
    if not rest or len(first_data) % 8 or len(rest) % 8:
        raise ValueError("fragment split must be 8-byte aligned and leave a tail")
    first = ethernet(
        MAC_CLIENT,
        MAC_SERVER,
        build_ipv4(src_ip, dst_ip, IPPROTO_UDP, first_data, ident,
                   frag_off_units=0, more_fragments=True),
    )
    second = ethernet(
        MAC_CLIENT,
        MAC_SERVER,
        build_ipv4(src_ip, dst_ip, IPPROTO_UDP, rest, ident,
                   frag_off_units=len(first_data) // 8, more_fragments=False),
    )
    return [second, first]


def build_malformed_ipv4_frame(tag: str = "malformed") -> bytes:
    """EtherType says IPv4 but the version nibble is 6: parser must reject it."""
    header = bytearray(20)
    header[0] = 0x60
    header[2:4] = struct.pack("!H", 20 + len(tag))
    return ethernet(MAC_CLIENT, MAC_SERVER, bytes(header) + tag.encode("ascii"))


def extract_tag(data: bytes) -> str | None:
    match = _TAG_RE.search(data)
    if match is None:
        return None
    return match.group(1).decode("ascii", "replace")


def parse_frame(data: bytes) -> dict:
    """Parse Ethernet/IPv4 fields used by the harness; never raises on truncation."""
    info: dict = {"len": len(data), "kind": "unknown", "tag": extract_tag(data)}
    if len(data) < 14:
        info["kind"] = "short"
        return info
    ether_type = struct.unpack("!H", data[12:14])[0]
    offset = 14
    if ether_type == ETHERTYPE_VLAN:
        if len(data) < 18:
            info["kind"] = "short_vlan"
            return info
        info["vlan"] = True
        ether_type = struct.unpack("!H", data[16:18])[0]
        offset = 18
    if ether_type == ETHERTYPE_ARP:
        info["kind"] = "arp"
        return info
    if ether_type != ETHERTYPE_IPV4:
        info["kind"] = "non_ipv4"
        return info
    if len(data) < offset + 20:
        info["kind"] = "malformed"
        return info
    version_ihl = data[offset]
    header_length = (version_ihl & 0x0F) * 4
    if (version_ihl >> 4) != 4 or header_length < 20 or len(data) < offset + header_length:
        info["kind"] = "malformed"
        return info
    total_length = struct.unpack("!H", data[offset + 2:offset + 4])[0]
    if total_length < header_length:
        info["kind"] = "malformed"
        return info
    flags_frag = struct.unpack("!H", data[offset + 6:offset + 8])[0]
    info.update(
        kind="ipv4",
        src=socket.inet_ntoa(data[offset + 12:offset + 16]),
        dst=socket.inet_ntoa(data[offset + 16:offset + 20]),
        proto=data[offset + 9],
        ip_id=struct.unpack("!H", data[offset + 4:offset + 6])[0],
        frag_off=flags_frag & 0x1FFF,
        more_fragments=bool(flags_frag & 0x2000),
    )
    if info["frag_off"] == 0 and info["proto"] in (IPPROTO_TCP, IPPROTO_UDP):
        l4_offset = offset + header_length
        if len(data) >= l4_offset + 4:
            info["sport"], info["dport"] = struct.unpack(
                "!HH", data[l4_offset:l4_offset + 4]
            )
    return info


def frame_key(info: dict) -> tuple[int, int] | None:
    """Identity of an injected frame across consumers: (ip_id, fragment offset)."""
    if info.get("kind") != "ipv4" or "ip_id" not in info:
        return None
    return (int(info["ip_id"]), int(info.get("frag_off", 0)))


def iter_pcap(path: Path | str) -> Iterator[bytes]:
    """Yield raw Ethernet frames from a classic pcap written by the shim."""
    with Path(path).open("rb") as handle:
        header = handle.read(24)
        if len(header) < 24:
            return
        if struct.unpack("<I", header[:4])[0] == PCAP_MAGIC:
            endian = "<"
        elif struct.unpack(">I", header[:4])[0] == PCAP_MAGIC:
            endian = ">"
        else:
            raise ValueError(f"{path}: unsupported pcap magic")
        linktype = struct.unpack(endian + "I", header[20:24])[0]
        if linktype != PCAP_LINKTYPE_ETHERNET:
            raise ValueError(f"{path}: unsupported linktype {linktype}")
        while True:
            record = handle.read(16)
            if len(record) < 16:
                return
            _, _, captured, _ = struct.unpack(endian + "IIII", record)
            data = handle.read(captured)
            if len(data) < captured:
                return
            yield data
