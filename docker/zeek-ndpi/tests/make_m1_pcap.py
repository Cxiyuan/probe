#!/usr/bin/env python3
"""Generate the M1 pcap: TLS 1.2, TLS 1.3, HTTP and DNS flows."""

import struct
import sys

CLIENT_IP = bytes([192, 0, 2, 10])
SERVER_IP = bytes([198, 51, 100, 20])
CLIENT_MAC = bytes.fromhex("020000000001")
SERVER_MAC = bytes.fromhex("020000000002")


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


class PcapWriter:
    def __init__(self, path):
        self._output = open(path, "wb")
        self._output.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        self._seconds = 1700000000
        self._microseconds = 0
        self._ident = 1

    def close(self):
        self._output.close()

    def write(self, frame):
        self._output.write(
            struct.pack(
                "<IIII",
                self._seconds,
                self._microseconds,
                len(frame),
                len(frame),
            )
        )
        self._output.write(frame)

        self._microseconds += 1000
        if self._microseconds >= 1000000:
            self._microseconds -= 1000000
            self._seconds += 1

    def next_ident(self):
        ident = self._ident
        self._ident = (self._ident + 1) & 0xFFFF
        return ident


def ipv4_packet(writer, src_ip, dst_ip, protocol, payload):
    total_len = 20 + len(payload)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        writer.next_ident(),
        0x4000,
        64,
        protocol,
        0,
        src_ip,
        dst_ip,
    )
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return header + payload


def ethernet_frame(src_mac, dst_mac, payload):
    return dst_mac + src_mac + struct.pack("!H", 0x0800) + payload


def tcp_packet(writer, src_ip, dst_ip, sport, dport, seq, ack, flags, payload=b""):
    tcp = struct.pack(
        "!HHIIBBHHH",
        sport,
        dport,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        5 << 4,
        flags,
        65535,
        0,
        0,
    ) + payload
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
    ip = ipv4_packet(writer, src_ip, dst_ip, 6, tcp)
    src_mac, dst_mac = (CLIENT_MAC, SERVER_MAC) if src_ip == CLIENT_IP else (SERVER_MAC, CLIENT_MAC)
    return ethernet_frame(src_mac, dst_mac, ip)


def udp_packet(writer, src_ip, dst_ip, sport, dport, payload):
    udp = struct.pack("!HHHH", sport, dport, len(payload) + 8, 0) + payload
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 17, len(udp))
    udp_checksum = checksum(pseudo + udp)
    if udp_checksum == 0:
        udp_checksum = 0xFFFF
    udp = udp[:6] + struct.pack("!H", udp_checksum) + udp[8:]
    ip = ipv4_packet(writer, src_ip, dst_ip, 17, udp)
    src_mac, dst_mac = (CLIENT_MAC, SERVER_MAC) if src_ip == CLIENT_IP else (SERVER_MAC, CLIENT_MAC)
    return ethernet_frame(src_mac, dst_mac, ip)


class TcpFlow:
    def __init__(self, writer, client_port, server_port):
        self._writer = writer
        self._client_port = client_port
        self._server_port = server_port
        # Sequence number of the next byte to send in each direction.
        self._client_seq = 1000 + client_port
        self._server_seq = 5000 + server_port

    def _client(self, flags, payload=b"", ack=None):
        ack_value = self._server_seq if ack is None else ack
        frame = tcp_packet(
            self._writer,
            CLIENT_IP,
            SERVER_IP,
            self._client_port,
            self._server_port,
            self._client_seq,
            ack_value,
            flags,
            payload,
        )
        self._writer.write(frame)
        self._client_seq = (
            self._client_seq + len(payload) + (1 if flags & 0x03 else 0)
        ) & 0xFFFFFFFF

    def _server(self, flags, payload=b"", ack=None):
        ack_value = self._client_seq if ack is None else ack
        frame = tcp_packet(
            self._writer,
            SERVER_IP,
            CLIENT_IP,
            self._server_port,
            self._client_port,
            self._server_seq,
            ack_value,
            flags,
            payload,
        )
        self._writer.write(frame)
        self._server_seq = (
            self._server_seq + len(payload) + (1 if flags & 0x03 else 0)
        ) & 0xFFFFFFFF

    def handshake(self):
        self._client(0x02, ack=0)  # SYN
        self._server(0x12)  # SYN-ACK
        self._client(0x10)  # ACK

    def client_data(self, payload):
        self._client(0x18, payload)  # PSH-ACK

    def server_data(self, payload):
        self._server(0x18, payload)  # PSH-ACK

    def close(self):
        self._client(0x11)  # FIN-ACK
        self._server(0x10)  # ACK
        self._server(0x11)  # FIN-ACK
        self._client(0x10)  # ACK


def tls_extension(extension_type, data):
    return struct.pack("!HH", extension_type, len(data)) + data


def tls_client_hello(hostname, tls13):
    name = hostname.encode("ascii")
    sni_data = (
        struct.pack("!H", len(name) + 3)
        + b"\x00"
        + struct.pack("!H", len(name))
        + name
    )
    alpn_protocols = b"\x02h2\x08http/1.1"
    alpn_data = struct.pack("!H", len(alpn_protocols)) + alpn_protocols

    groups = [0x001D, 0x0017, 0x0018]
    group_data = struct.pack("!H", len(groups) * 2)
    group_data += b"".join(struct.pack("!H", group) for group in groups)

    signature_algorithms = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501]
    signature_data = struct.pack("!H", len(signature_algorithms) * 2)
    signature_data += b"".join(struct.pack("!H", alg) for alg in signature_algorithms)

    extensions = [
        tls_extension(0x0000, sni_data),
        tls_extension(0x0010, alpn_data),
        tls_extension(0x000A, group_data),
        tls_extension(0x000B, b"\x01\x00"),
        tls_extension(0x000D, signature_data),
    ]

    versions = [0x0304, 0x0303] if tls13 else [0x0303, 0x0302, 0x0301]
    version_data = bytes([len(versions) * 2]) + b"".join(
        struct.pack("!H", version) for version in versions
    )
    extensions.append(tls_extension(0x002B, version_data))

    cipher_suites = (
        [0x1301, 0x1302, 0x1303, 0xC02F]
        if tls13
        else [0xC02F, 0xC030, 0x009C, 0x009D]
    )

    extension_bytes = b"".join(extensions)
    cipher_bytes = b"".join(struct.pack("!H", cipher) for cipher in cipher_suites)
    body = (
        struct.pack("!H", 0x0303)
        + bytes(range(32))
        + b"\x00"
        + struct.pack("!H", len(cipher_bytes))
        + cipher_bytes
        + b"\x01\x00"
        + struct.pack("!H", len(extension_bytes))
        + extension_bytes
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def tls_server_hello(tls13):
    extensions = b""
    cipher = 0x1301 if tls13 else 0xC02F
    session_id = b""
    if tls13:
        extensions = tls_extension(0x002B, struct.pack("!H", 0x0304))
    body = (
        struct.pack("!H", 0x0303)
        + bytes(range(32, 64))
        + bytes([len(session_id)])
        + session_id
        + struct.pack("!H", cipher)
        + b"\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake


def dns_query():
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    question = b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1)
    return header + question


def dns_response():
    header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    question = b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1)
    answer = b"\xC0\x0C" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([93, 184, 216, 34])
    return header + question + answer


def main(path):
    writer = PcapWriter(path)

    tls12 = TcpFlow(writer, 40001, 443)
    tls12.handshake()
    tls12.client_data(tls_client_hello("www.google.com", tls13=False))
    tls12.server_data(tls_server_hello(tls13=False))
    tls12.close()

    tls13 = TcpFlow(writer, 40002, 443)
    tls13.handshake()
    tls13.client_data(tls_client_hello("www.cloudflare.com", tls13=True))
    tls13.server_data(tls_server_hello(tls13=True))
    tls13.close()

    http = TcpFlow(writer, 40003, 80)
    http.handshake()
    http.client_data(
        b"GET /index.html HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"User-Agent: ndpi-zeek-m1\r\n"
        b"Accept: */*\r\n"
        b"\r\n"
    )
    http.server_data(
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 2\r\n"
        b"Content-Type: text/plain\r\n"
        b"Connection: close\r\n"
        b"\r\n"
        b"OK"
    )
    http.close()

    writer.write(udp_packet(writer, CLIENT_IP, SERVER_IP, 40004, 53, dns_query()))
    writer.write(udp_packet(writer, SERVER_IP, CLIENT_IP, 53, 40004, dns_response()))

    writer.close()


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "m1.pcap")
