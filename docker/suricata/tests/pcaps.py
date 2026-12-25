#!/usr/bin/env python3
"""Deterministic pcap generation for the probe Suricata sidecar E2E.

Only the Python standard library is used. The generated flows are complete TCP
handshakes carrying an HTTP/1.1 request; `uri == "/etc/passwd"` triggers the
vendored ET Open rule sid 2049400.
"""

from __future__ import annotations

import socket
import struct
import time
from pathlib import Path

MAC_CLIENT = bytes.fromhex("020000000001")
MAC_SERVER = bytes.fromhex("020000000002")
SERVER_IP = "10.0.0.10"  # inside HOME_NET default (10.0.0.0/8)
CLIENT_IP = "192.0.2.10"  # outside HOME_NET -> $EXTERNAL_NET

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10

PCAP_MAGIC = 0xA1B2C3D4
PCAP_SNAPLEN = 262144
PCAP_LINKTYPE_ETHERNET = 1


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for index in range(0, len(data), 2):
        total += (data[index] << 8) | data[index + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _ipv4(src: str, dst: str, payload: bytes, ident: int) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(payload), ident, 0x4000, 64, socket.IPPROTO_TCP, 0,
        socket.inet_aton(src), socket.inet_aton(dst),
    )
    checksum = _checksum(header)
    return header[:10] + struct.pack("!H", checksum) + header[12:] + payload


def _tcp(
    src_ip: str, dst_ip: str, sport: int, dport: int,
    seq: int, ack: int, flags: int, payload: bytes = b"",
) -> bytes:
    header = struct.pack(
        "!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0,
    )
    pseudo = (
        socket.inet_aton(src_ip) + socket.inet_aton(dst_ip)
        + struct.pack("!BBH", 0, socket.IPPROTO_TCP, len(header) + len(payload))
    )
    checksum = _checksum(pseudo + header + payload)
    return (
        struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535,
                    checksum, 0)
        + payload
    )


def _frame(
    src_mac: bytes, dst_mac: bytes, src_ip: str, dst_ip: str,
    sport: int, dport: int, seq: int, ack: int, flags: int,
    payload: bytes, ident: int,
) -> bytes:
    segment = _tcp(src_ip, dst_ip, sport, dport, seq, ack, flags, payload)
    ip = _ipv4(src_ip, dst_ip, segment, ident)
    return dst_mac + src_mac + b"\x08\x00" + ip


def http_flow_frames(
    client_port: int, uri: str, host: str = "probe-e2e.test"
) -> list[bytes]:
    """Complete TCP handshake + one HTTP request/response, in both directions."""
    request = (
        f"GET {uri} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: probe-e2e\r\n"
        f"Accept: */*\r\nConnection: close\r\n\r\n"
    ).encode()
    response = (
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
        b"Content-Length: 2\r\nConnection: close\r\n\r\nOK"
    )
    cseq = 1000 + client_port
    sseq = 900000 + client_port
    frames = [
        _frame(MAC_CLIENT, MAC_SERVER, CLIENT_IP, SERVER_IP, client_port, 80,
               cseq, 0, TCP_SYN, b"", client_port),
        _frame(MAC_SERVER, MAC_CLIENT, SERVER_IP, CLIENT_IP, 80, client_port,
               sseq, cseq + 1, TCP_SYN | TCP_ACK, b"", client_port + 1),
        _frame(MAC_CLIENT, MAC_SERVER, CLIENT_IP, SERVER_IP, client_port, 80,
               cseq + 1, sseq + 1, TCP_ACK, b"", client_port),
        _frame(MAC_CLIENT, MAC_SERVER, CLIENT_IP, SERVER_IP, client_port, 80,
               cseq + 1, sseq + 1, TCP_PSH | TCP_ACK, request, client_port),
        _frame(MAC_SERVER, MAC_CLIENT, SERVER_IP, CLIENT_IP, 80, client_port,
               sseq + 1, cseq + 1 + len(request), TCP_PSH | TCP_ACK, response,
               client_port + 1),
        _frame(MAC_CLIENT, MAC_SERVER, CLIENT_IP, SERVER_IP, client_port, 80,
               cseq + 1 + len(request), sseq + 1 + len(response),
               TCP_FIN | TCP_ACK, b"", client_port),
        _frame(MAC_SERVER, MAC_CLIENT, SERVER_IP, CLIENT_IP, 80, client_port,
               sseq + 1 + len(response), cseq + 2 + len(request),
               TCP_FIN | TCP_ACK, b"", client_port + 1),
    ]
    return frames


def write_pcap(path: Path, frames: list[bytes], start_epoch: float | None = None) -> None:
    """Write a classic little-endian Ethernet pcap; packet timestamps are realtime."""
    if start_epoch is None:
        start_epoch = time.time() - 60.0
    with open(path, "wb") as output:
        output.write(
            struct.pack("<IHHIIII", PCAP_MAGIC, 2, 4, 0, 0, PCAP_SNAPLEN,
                        PCAP_LINKTYPE_ETHERNET)
        )
        for index, frame in enumerate(frames):
            timestamp = start_epoch + index * 0.002
            seconds = int(timestamp)
            micros = int(round((timestamp - seconds) * 1_000_000))
            if micros >= 1_000_000:
                seconds += 1
                micros -= 1_000_000
            output.write(struct.pack("<IIII", seconds, micros, len(frame), len(frame)))
            output.write(frame)


def write_http_pcap(
    path: Path, client_port: int, uri: str, start_epoch: float | None = None
) -> None:
    write_pcap(path, http_flow_frames(client_port, uri), start_epoch)
