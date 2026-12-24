#!/usr/bin/env python3
"""Generate a minimal Ethernet/IPv4/TCP SYN pcap for the M0 smoke test."""

import struct
import sys


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


def build_frame():
    src_mac = bytes.fromhex("020000000001")
    dst_mac = bytes.fromhex("020000000002")
    src_ip = bytes([192, 0, 2, 1])
    dst_ip = bytes([192, 0, 2, 2])

    eth = dst_mac + src_mac + struct.pack("!H", 0x0800)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        40,
        0x1234,
        0,
        64,
        6,
        0,
        src_ip,
        dst_ip,
    )
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]

    tcp = struct.pack("!HHIIBBHHH", 12345, 80, 1, 0, 5 << 4, 0x02, 65535, 0, 0)
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]

    return eth + ip + tcp


def main(path):
    frame = build_frame()
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    record = struct.pack("<IIII", 1, 0, len(frame), len(frame))
    with open(path, "wb") as output:
        output.write(header)
        output.write(record)
        output.write(frame)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "smoke.pcap")
