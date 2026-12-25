#!/usr/bin/env python3
"""probe-connector mock 端到端 fixture（CI connector-e2e job）。

不依赖真实 Kafka/Suricata/Zeek：
  1. 生成临时配置，启动真实 probe-connector 可执行文件；
  2. 以 SPK-01 帧模拟 Zeek writer，以 NDJSON 模拟 Suricata EVE；
  3. 消费 <mock.dir>/<topic>.ndjson，校验 envelope/topic/分区键；
  4. 通过 mock 探活文件驱动 A -> C -> A，校验 KAFKA_UNAVAILABLE 与“不写缓存”；
  5. SIGTERM 优雅停机，校验 CONNECTOR_STOPPING 与退出码 0。
"""

import argparse
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

PROTOCOL_VERSION = 1
TYPE_DATA = 0x01
TYPE_ACK = 0x02
TYPE_ERROR = 0x03
CODE_OK = 0
CODE_KAFKA_UNAVAILABLE = 1
CODE_BACKPRESSURE = 2
CODE_CONNECTOR_STOPPING = 5


class E2EFailure(Exception):
    pass


def check(condition, message):
    if not condition:
        raise E2EFailure(message)


def encode_request(seq, stream, record):
    stream_bytes = stream.encode("utf-8")
    payload = json.dumps(record, separators=(",", ":")).encode("utf-8")
    body = struct.pack(">BBQH", PROTOCOL_VERSION, TYPE_DATA, seq, len(stream_bytes))
    body += stream_bytes + struct.pack(">I", len(payload)) + payload
    return struct.pack(">I", len(body)) + body


def recv_exact(sock, size):
    chunks = []
    remaining = size
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise EOFError("connector closed the socket while reading a response")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_response(sock):
    length = struct.unpack(">I", recv_exact(sock, 4))[0]
    check(22 <= length <= 8192, "invalid response frame length: %d" % length)
    body = recv_exact(sock, length)
    check(body[0] == PROTOCOL_VERSION, "unexpected response protocol version")
    frame_type = body[1]
    seq = struct.unpack(">Q", body[2:10])[0]
    epoch = struct.unpack(">Q", body[10:18])[0]
    code, message_len = struct.unpack(">HH", body[18:22])
    message = body[22:22 + message_len].decode("utf-8", "replace")
    check(frame_type in (TYPE_ACK, TYPE_ERROR), "unexpected response type")
    check(22 + message_len == len(body), "response message length mismatch")
    return {"type": frame_type, "seq": seq, "epoch": epoch, "code": code, "message": message}


def send_request(sock, seq, stream, record):
    sock.sendall(encode_request(seq, stream, record))


def read_until_seq(sock, seq, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        sock.settimeout(max(0.1, deadline - time.time()))
        try:
            frame = read_response(sock)
        except socket.timeout:
            continue
        if frame["seq"] == seq:
            return frame
    raise E2EFailure("no response frame for seq %d" % seq)


def send_expect_ack(sock, seq, stream, record, attempts=50):
    """SPK-01 §4.1：BACKPRESSURE 后 writer 允许以同一 seq 重发。

    A 刚发布、accepting 尚未打开的极短窗口会回 BACKPRESSURE；fixture 按 writer
    行为重试同一帧，而不是把它当成失败。
    """
    for _ in range(attempts):
        send_request(sock, seq, stream, record)
        frame = read_until_seq(sock, seq)
        if frame["type"] == TYPE_ERROR and frame["code"] == CODE_BACKPRESSURE:
            time.sleep(0.02)
            continue
        return frame
    raise E2EFailure("frame seq %d kept getting BACKPRESSURE" % seq)


def drain_responses(sock):
    sock.settimeout(0.3)
    try:
        while True:
            read_response(sock)
    except (socket.timeout, EOFError):
        pass
    finally:
        sock.settimeout(2.0)


def connect_unix(path, timeout=10.0):
    deadline = time.time() + timeout
    last_error = None
    while time.time() < deadline:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(2.0)
        try:
            client.connect(path)
            return client
        except OSError as exc:
            last_error = exc
            client.close()
            time.sleep(0.02)
    raise E2EFailure("cannot connect to %s: %s" % (path, last_error))


def read_state(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            document = json.load(handle)
        return document.get("state")
    except (OSError, ValueError):
        return None


def wait_state(path, expected, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if read_state(path) == expected:
            return
        time.sleep(0.02)
    raise E2EFailure("state file never reached %s (last=%s)" % (expected, read_state(path)))


def read_records(path):
    records = []
    try:
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.readlines()
    except OSError:
        return records
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except ValueError:
            continue
    return records


def wait_records(path, minimum, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        records = read_records(path)
        if len(records) >= minimum:
            return records
        time.sleep(0.02)
    return read_records(path)


def wait_invalid_timestamp_counts(port, zeek_expected, eve_expected, timeout=5.0):
    """等待 health 的缺时间丢弃计数达到期望值（EVE 无 ACK，读取线程异步）。"""
    deadline = time.time() + timeout
    health = {}
    while time.time() < deadline:
        status, body = http_get(port, "/api/v1/health")
        check(status == 200, "health endpoint status %s" % status)
        health = json.loads(body)
        inputs = health["inputs"]
        if (inputs["zeek"]["invalid_timestamp"] == zeek_expected and
                inputs["suricata"]["invalid_timestamp"] == eve_expected):
            return health
        time.sleep(0.05)
    raise E2EFailure("invalid_timestamp counters did not reach expected values: %r"
                     % health.get("inputs"))


def pick_free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def http_get(port, path):
    url = "http://127.0.0.1:%d%s" % (port, path)
    with urllib.request.urlopen(url, timeout=3) as response:
        return response.status, response.read().decode("utf-8")


def write_config(root, health_port):
    config = {
        "probe_id": "probe-e2e",
        "log": {"level": "error"},
        "inputs": {
            "zeek": {
                "socket": os.path.join(root, "zeek-log.sock"),
                "ack_every_frames": 1,
                "ack_interval_ms": 0,
            },
            "suricata": {"socket": os.path.join(root, "suricata-eve.sock")},
        },
        "queue": {"capacity": 64},
        "kafka": {
            "mode": "mock",
            "mock": {
                "dir": os.path.join(root, "mock-kafka"),
                "partitions": 2,
                "probe_file": os.path.join(root, "mock-kafka.status"),
            },
        },
        "retry": {"max_attempts": 2, "initial_backoff_ms": 5, "max_backoff_ms": 20},
        "control": {
            "state_file": os.path.join(root, "connector-state.json"),
            "socket": os.path.join(root, "connector.ctl"),
            "heartbeat_ms": 200,
        },
        "probe": {
            "interval_ms": 50,
            "failure_threshold": 2,
            "failure_window_ms": 300000,
            "recovery_successes": 2,
            "recovery_stable_ms": 0,
        },
        "health": {"host": "127.0.0.1", "port": health_port},
        "shutdown": {"drain_timeout_ms": 2000},
    }
    path = os.path.join(root, "connector.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(config, handle, indent=2)
        handle.write("\n")
    return config, path


def run_checks(process, config, health_port):
    root = os.path.dirname(os.path.abspath(config["control"]["state_file"]))
    zeek_socket = config["inputs"]["zeek"]["socket"]
    eve_socket = config["inputs"]["suricata"]["socket"]
    state_file = config["control"]["state_file"]
    mock_dir = config["kafka"]["mock"]["dir"]
    probe_file = config["kafka"]["mock"]["probe_file"]
    zeek_sink = os.path.join(mock_dir, "probe.zeek.v1.ndjson")
    eve_sink = os.path.join(mock_dir, "probe.suricata.alert.v1.ndjson")

    wait_state(state_file, "A", timeout=10.0)

    status, body = http_get(health_port, "/api/v1/health")
    check(status == 200, "health endpoint status %s" % status)
    health = json.loads(body)
    check(health["state"] == "A", "health state is not A: %s" % health["state"])
    check(health["last_error"] is None, "unexpected last_error on startup")
    check(health["queue"]["capacity"] == 64, "health queue capacity mismatch")
    check("payload" not in health, "health endpoint leaked payload")
    status, liveness = http_get(health_port, "/healthz")
    check(status == 200 and liveness == "ok\n", "liveness endpoint failed")

    zeek = connect_unix(zeek_socket)
    eve = connect_unix(eve_socket)
    try:
        conn = {"ts": 1798202096.789, "uid": "C1", "community_id": "1:abc"}
        frame = send_expect_ack(zeek, 1, "conn", conn)
        check(frame["type"] == TYPE_ACK and frame["code"] == CODE_OK,
              "conn frame was not ACKed: %r" % frame)

        records = wait_records(zeek_sink, 1)
        check(len(records) >= 1, "no zeek record published")
        wrapper = records[0]
        check(wrapper["topic"] == "probe.zeek.v1", "wrong zeek topic")
        check(wrapper["key"] == "1:abc", "community_id must be the partition key")
        envelope = wrapper["value"]
        check(envelope["probe_id"] == "probe-e2e", "wrong probe_id")
        check(envelope["source"] == "zeek", "wrong source")
        check(envelope["event_type"] == "zeek.conn", "wrong event_type")
        check(envelope["event_version"] == "1.0.0", "wrong event_version")
        check(envelope["observed_at"] == "2026-12-25T12:34:56.789Z",
              "observed_at mismatch: %s" % envelope["observed_at"])
        check(envelope["payload"] is None, "raw fallback must have payload=null")
        check(envelope["raw"]["uid"] == "C1", "raw fallback missing record")

        frame = send_expect_ack(zeek, 2, "http", {"ts": 1798202097.5, "uid": "C2"})
        check(frame["type"] == TYPE_ACK and frame["code"] == CODE_OK,
              "http frame was not ACKed")
        records = wait_records(zeek_sink, 2)
        check(len(records) >= 2, "second zeek record missing")
        key = records[1]["key"]
        check(key.startswith("probe-e2e:"), "partition key fallback mismatch: %s" % key)
        check(records[1]["value"]["event_id"] == key[len("probe-e2e:"):],
              "partition key must embed event_id")

        frame = send_expect_ack(zeek, 3, "weird", {"ts": 1798202098.0})
        check(frame["type"] == TYPE_ACK and frame["code"] == CODE_OK,
              "dropped stream must still be ACKed")
        time.sleep(0.2)
        check(len(read_records(zeek_sink)) == 2, "unregistered stream was published")

        # 缺 ts：FEAT-05 契约要求审计丢弃，不得用接收时刻伪造 observed_at；
        # 帧仍必须 ACK（writer 只有收到 ACK 才前移 seq），且不得进入 mock Kafka sink。
        frame = send_expect_ack(zeek, 4, "conn", {"uid": "C-missing-ts"})
        check(frame["type"] == TYPE_ACK and frame["code"] == CODE_OK,
              "frame without ts must be ACKed but dropped: %r" % frame)
        time.sleep(0.2)
        check(len(read_records(zeek_sink)) == 2,
              "record without ts must not be published (no fabricated observed_at)")

        non_alert = {"timestamp": "2026-12-25T12:34:56.789Z", "event_type": "dns"}
        alert = {
            "timestamp": "2026-12-25T12:34:56.789Z",
            "event_type": "alert",
            "community_id": "1:suricata",
            "flow_id": 7,
            "alert": {"signature_id": 1},
        }
        eve.sendall((json.dumps(non_alert) + "\n" + json.dumps(alert) + "\n").encode())
        records = wait_records(eve_sink, 1)
        check(len(records) == 1, "expected exactly one suricata alert record")
        check(records[0]["topic"] == "probe.suricata.alert.v1", "wrong alert topic")
        check(records[0]["key"] == "1:suricata", "wrong alert partition key")
        check(records[0]["value"]["event_type"] == "suricata.alert", "wrong alert type")

        # 第二条并发 EVE 连接：Suricata autofp 下每个 detect 线程一条 EVE 连接，
        # connector 必须同时 accept/读取多条，不能只服务第一条。
        eve2 = connect_unix(eve_socket)
        try:
            second = dict(alert, community_id="1:suricata-second")
            eve2.sendall((json.dumps(second) + "\n").encode())
            records = wait_records(eve_sink, 2)
            check(len(records) == 2,
                  "expected one published record per EVE connection: %r" % records)
            keys = sorted(record["key"] for record in records)
            check(keys == ["1:suricata", "1:suricata-second"],
                  "concurrent EVE connections were not both consumed: %r" % keys)
            event_ids = {record["value"]["event_id"] for record in records}
            check(len(event_ids) == 2 and all(event_ids),
                  "each EVE event must get its own event_id")
        finally:
            eve2.close()

        # alert 缺 timestamp：同样审计丢弃，不得伪造 observed_at。
        eve.sendall((json.dumps({"event_type": "alert", "community_id": "1:no-ts"}) +
                     "\n").encode())
        time.sleep(0.2)
        check(len(read_records(eve_sink)) == 2,
              "alert without timestamp must not be published")

        # 缺失时间的丢弃必须可观测：health 计数而非静默。
        wait_invalid_timestamp_counts(health_port, zeek_expected=1, eve_expected=1)

        with open(probe_file, "w", encoding="utf-8") as handle:
            handle.write("down\n")
        wait_state(state_file, "C", timeout=10.0)
        drain_responses(zeek)

        before = len(read_records(zeek_sink))
        send_request(zeek, 5, "conn", conn)
        frame = read_until_seq(zeek, 5)
        check(frame["type"] == TYPE_ERROR and frame["code"] == CODE_KAFKA_UNAVAILABLE,
              "C state must answer KAFKA_UNAVAILABLE: %r" % frame)

        eve.sendall((json.dumps(alert) + "\n").encode())
        time.sleep(0.3)
        check(len(read_records(zeek_sink)) == before, "C state must not publish zeek data")
        check(len(read_records(eve_sink)) == 2, "C state must not publish suricata alerts")

        status, body = http_get(health_port, "/api/v1/health")
        health = json.loads(body)
        check(status == 200 and health["state"] == "C",
              "health endpoint must report C")
        check(health["inputs"]["zeek"]["rejected_c_state"] == 1,
              "C-state zeek rejection was not counted: %r" % health["inputs"]["zeek"])

        for name in os.listdir(mock_dir):
            check(name.endswith(".ndjson"), "unexpected non-sink file in mock dir: %s" % name)
        check(not os.path.exists(os.path.join(mock_dir, "cache")),
              "connector must not create a cache directory")
        check(not os.path.exists(os.path.join(root, "kafka-logs-push")),
              "connector must not create a kafka push cache")

        os.remove(probe_file)
        wait_state(state_file, "A", timeout=10.0)
        frame = send_expect_ack(zeek, 6, "conn", conn)
        check(frame["type"] == TYPE_ACK and frame["code"] == CODE_OK,
              "data plane did not recover to A")
        check(len(wait_records(zeek_sink, before + 1)) > before,
              "record after recovery was not published")

        # A 状态优雅停机：已有数据连接必须收到 CONNECTOR_STOPPING，进程退出码 0。
        process.send_signal(signal.SIGTERM)
        frame = read_until_seq(zeek, 0, timeout=10.0)
        check(frame["type"] == TYPE_ERROR and frame["code"] == CODE_CONNECTOR_STOPPING,
              "graceful shutdown must send CONNECTOR_STOPPING: %r" % frame)
        return_code = process.wait(timeout=15)
        check(return_code == 0, "connector exited with %d" % return_code)
    finally:
        eve.close()
        zeek.close()


def stop_process(process):
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", help="path to probe-connector")
    parser.add_argument("workdir", help="directory for temporary config/sockets/sinks")
    args = parser.parse_args()

    binary = os.path.abspath(args.binary)
    if not os.path.isfile(binary) or not os.access(binary, os.X_OK):
        print("connector e2e FAILED: binary not executable: %s" % binary, file=sys.stderr)
        return 1
    os.makedirs(args.workdir, exist_ok=True)
    root = tempfile.mkdtemp(prefix="connector-e2e-", dir=args.workdir)
    health_port = pick_free_port()
    config, config_path = write_config(root, health_port)

    process = subprocess.Popen(
        [binary, "--config", config_path],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    exit_code = 0
    try:
        run_checks(process, config, health_port)
        print("connector e2e OK: A->C->A, mock Kafka sink, health, graceful stop")
    except (E2EFailure, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        exit_code = 1
        print("connector e2e FAILED: %s" % exc, file=sys.stderr)
    finally:
        stop_process(process)
        if exit_code != 0 and process.stdout is not None:
            log = process.stdout.read()
            if log:
                print("--- probe-connector log ---", file=sys.stderr)
                print(log, file=sys.stderr)
        shutil.rmtree(root, ignore_errors=True)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
