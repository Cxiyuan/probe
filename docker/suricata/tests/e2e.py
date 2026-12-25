#!/usr/bin/env python3
"""probe Suricata sidecar end-to-end test (FEAT-03 / issue #69).

Runs on the GitHub Actions ubuntu-24.04 runner as root (sudo), uses only the
Python standard library and the docker CLI. It builds nothing locally.

Measured phases (results written to <work>/measurements.json):
  E1  Suricata starts with no EVE reader; alert is dropped and logged.
  E2  Reader killed mid-run; events during the outage are dropped, and the next
      event reconnects.
  E3  Paused reader with a small SO_RCVBUF: offline unix_stream writes block,
      processing stops, and resumes without loss after draining.
  E4  Reader restarted: reconnection and delivery of subsequent alerts.
  Quarantine: corrupt completed pcap is moved out of ready/ and processing
      continues; it is not replayed after a restart.
  Restart replay: directory mode resets last_processed on restart, so every
      valid file is replayed (at-least-once duplicates).
  SIGUSR2: rule reload is forwarded to Suricata and completes.

Alert→file association uses the unique client port per generated flow, never
pcap_filename: Suricata's EVE pcap_filename comes from a process-global that the
pcap reader thread overwrites when it starts the next file, so alerts emitted by
a lagging detect thread are stamped with a later file. The count of distinct
pcap_filename values varies with scheduling (and values may be empty); every run
records its own numbers in measurements.json ("attribution"). flow_id is also
not stable across restarts (flow_config.hash_rand = RandomGet() per process), so
replay dedup tests compare 5-tuples and assert flow_id does not repeat for the
same flow.
"""

from __future__ import annotations

import json
import os
import select
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pcaps  # noqa: E402

RULE_SID = 2049400
CLIENT_IP = pcaps.CLIENT_IP  # E2E 生成流量的客户端地址（$EXTERNAL_NET 侧）
QUARANTINE_MAX = 256
# Default runmode is autofp: each detect thread has its own EVE connection and
# alert writes block once that connection's kernel buffer fills (SO_RCVBUF=2048
# on every accepted socket). The unbounded packet queues absorb what the
# 4096-packet pool allows and the receive thread stalls. 2000 files (7 frames,
# ~1 KB of EVE per file) exceed both the socket buffers and the packet pool by
# a wide margin, so "Processed file" must plateau well below the total while
# the reader is paused.
BULK_FILES = 2000
CONTAINER_NAME = "probe-suricata-e2e"
SERVER_NAME = "probe-suricata-e2e-server"


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def log(message: str) -> None:
    print(f"[e2e] {message}", flush=True)


def sh(args, check: bool = True, timeout: float = 120.0) -> subprocess.CompletedProcess:
    result = subprocess.run(args, text=True, capture_output=True, timeout=timeout)
    if check and result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(args)}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


def docker_logs(name: str) -> str:
    result = sh(["docker", "logs", name], check=False)
    return (result.stdout or "") + (result.stderr or "")


def container_running(name: str) -> bool:
    result = sh(["docker", "inspect", "-f", "{{.State.Running}}", name], check=False)
    return result.returncode == 0 and result.stdout.strip() == "true"


def container_exit_code(name: str) -> int | None:
    result = sh(["docker", "inspect", "-f", "{{.State.ExitCode}}", name], check=False)
    if result.returncode != 0:
        return None
    try:
        return int(result.stdout.strip())
    except ValueError:
        return None


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def wait_until(predicate, timeout: float, description: str, interval: float = 0.2) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(interval)
    raise TimeoutError(f"timeout after {timeout}s waiting for {description}")


def wait_log(log_file: Path, needle: str, timeout: float, description: str) -> str:
    def found() -> bool:
        return needle in read_text(log_file)

    wait_until(found, timeout, description)
    return read_text(log_file)


def processed_count(log_file: Path) -> int:
    return read_text(log_file).count("Processed file ")


def unique_temp_name(label: str) -> str:
    return f"probe-suricata-{label}-{os.getpid()}"


# ---------------------------------------------------------------------------
# readiness / mtime contract (mirrors probe spool handoff)
# ---------------------------------------------------------------------------

_mtime_lock = threading.Lock()
_last_mtime_ns = 0


def next_mtime_ns() -> int:
    """Close-time mtime, strictly increasing, backdated past pcap-file.delay."""
    global _last_mtime_ns
    with _mtime_lock:
        candidate = time.time_ns() - 5_000_000_000
        if candidate <= _last_mtime_ns:
            candidate = _last_mtime_ns + 1000
        _last_mtime_ns = candidate
        return candidate


_seq_lock = threading.Lock()
_seq = 0


def next_segment_name() -> str:
    global _seq
    with _seq_lock:
        _seq += 1
        return f"spool-{int(time.time() * 1000)}-{_seq}.pcap"


def place_ready(
    ready: Path, name: str, write, gid: int = 10001, mode: int = 0o640
) -> Path:
    """Mirror the probe spool handoff: stage outside ready/, then hard-link in.

    Suricata treats every top-level regular file as a pcap (dotfiles included)
    and does not wait for writers, so a file must never become visible in the
    scan directory before it is complete, has its final mtime, and has its
    final permissions — exactly what spool's fsync→close→rename→link sequence
    guarantees.
    """
    staging = ready.parent / "staging"
    staging.mkdir(exist_ok=True)
    tmp = staging / name
    write(tmp)
    os.chown(tmp, 0, gid)
    os.chmod(tmp, mode)
    mtime = next_mtime_ns()
    os.utime(tmp, ns=(mtime, mtime))
    path = ready / name
    os.link(tmp, path)
    os.unlink(tmp)
    return path


def place_alert(ready: Path, client_port: int) -> Path:
    name = next_segment_name()
    return place_ready(
        ready, name,
        lambda path: pcaps.write_http_pcap(path, client_port, "/etc/passwd"),
    )


# ---------------------------------------------------------------------------
# EVE UDS server (connector stand-in)
# ---------------------------------------------------------------------------

class EveServer:
    """AF_UNIX stream server that records NDJSON lines from every connection.

    Suricata's default pcap-file runmode is autofp: each detect thread owns its
    own EVE unix_stream connection (up to one per CPU), so the connector
    stand-in must accept and drain several concurrent connections — exactly
    what probe-connector's EveConnection vector does. A single-accept server
    would leave all but one detect thread blocked writing into an unaccepted
    socket.

    `pause()` stops reading on every connection while keeping them open, which
    creates backpressure on Suricata's offline unix_stream writes. AF_UNIX
    stream flow control is receiver-side, so SO_RCVBUF is applied to every
    accepted socket (the listener option alone is not reliably inherited),
    making the block point independent of the number of detect threads.

    Note: an output context that never connected retries at write time, and a
    failed send is retried after reconnect; events written while no reader
    exists are dropped (logged as connect/reconnect warnings).
    """

    def __init__(self, socket_path: Path, out_path: Path, rcvbuf: int = 0):
        self.socket_path = socket_path
        self.out_path = out_path
        self.rcvbuf = rcvbuf
        self._events: list[dict] = []
        self._invalid: list[str] = []
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._paused = threading.Event()
        self._paused.set()
        self._stop = threading.Event()
        self._ready = threading.Event()
        self._listener: socket.socket | None = None
        self._conns: list[socket.socket] = []
        self._conns_lock = threading.Lock()
        self._threads: list[threading.Thread] = []
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)

    def start(self, timeout: float = 5.0) -> None:
        self._accept_thread.start()
        wait_until(self._ready.is_set, timeout, f"EVE server listening on {self.socket_path}")

    def pause(self) -> None:
        self._paused.clear()

    def resume(self) -> None:
        self._paused.set()

    def events(self) -> list[dict]:
        with self._lock:
            return list(self._events)

    def invalid_lines(self) -> list[str]:
        with self._lock:
            return list(self._invalid)

    def wait_events(self, predicate, timeout: float, description: str) -> None:
        wait_until(lambda: predicate(self.events()), timeout, description)

    def stop(self) -> None:
        self._stop.set()
        with self._conns_lock:
            conns = list(self._conns)
            self._conns.clear()
        for sock in (self._listener, *conns):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        try:
            self.socket_path.unlink()
        except OSError:
            pass
        self._accept_thread.join(timeout=5.0)
        for thread in self._threads:
            thread.join(timeout=5.0)

    def _accept_loop(self) -> None:
        listener = None
        try:
            try:
                self.socket_path.unlink()
            except FileNotFoundError:
                pass
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            if self.rcvbuf:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, self.rcvbuf)
            listener.bind(str(self.socket_path))
            os.chmod(self.socket_path, 0o666)
            listener.listen(16)
            listener.settimeout(0.2)
            self._listener = listener
            self._ready.set()
            while not self._stop.is_set():
                try:
                    conn, _ = listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                conn.setblocking(False)
                if self.rcvbuf:
                    try:
                        conn.setsockopt(
                            socket.SOL_SOCKET, socket.SO_RCVBUF, self.rcvbuf)
                    except OSError:
                        pass
                with self._conns_lock:
                    self._conns.append(conn)
                thread = threading.Thread(
                    target=self._reader, args=(conn,), daemon=True)
                self._threads.append(thread)
                thread.start()
        except Exception:  # pragma: no cover - surfaced through thread state
            self._invalid.append(traceback.format_exc())
        finally:
            if listener is not None:
                try:
                    listener.close()
                except OSError:
                    pass
            self._ready.set()

    def _reader(self, conn: socket.socket) -> None:
        buffer = b""
        try:
            while not self._stop.is_set():
                if not self._paused.is_set():
                    time.sleep(0.05)
                    continue
                try:
                    readable, _, _ = select.select([conn], [], [], 0.2)
                except (OSError, ValueError):
                    break
                if not readable:
                    continue
                try:
                    data = conn.recv(65536)
                except BlockingIOError:
                    continue
                except OSError:
                    break
                if not data:
                    break
                buffer += data
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    if line.strip():
                        self._record(line)
        finally:
            with self._conns_lock:
                if conn in self._conns:
                    self._conns.remove(conn)
            try:
                conn.close()
            except OSError:
                pass

    def _record(self, line: bytes) -> None:
        text = line.decode("utf-8", errors="replace")
        try:
            event = json.loads(text)
        except json.JSONDecodeError:
            with self._lock:
                self._invalid.append(text)
            return
        with self._lock:
            self._events.append(event)
        with self._write_lock:
            with open(self.out_path, "ab") as output:
                output.write(line + b"\n")


# ---------------------------------------------------------------------------
# test harness
# ---------------------------------------------------------------------------

class E2E:
    def __init__(self, work: Path, image: str):
        self.work = work
        self.image = image
        self.ready = work / "ready"
        self.spool = work / "spool"
        self.run_dir = work / "run"
        self.log_dir = work / "log"
        self.out_dir = work / "out"
        self.socket_path = self.run_dir / "suricata-eve.sock"
        self.suricata_log = self.log_dir / "suricata.log"
        self.quarantine_log = self.log_dir / "quarantine.log"
        self.results: dict = {
            "image": image,
            "phases": {},
            "measured": {},
            "artifacts": {},
        }
        self.server: EveServer | None = None
        # 已被替换/停止的 EveServer 收到的事件（重启阶段要和所有历史 flow 比对）。
        self.history_events: list[dict] = []
        self.container_started = False
        self.bulk_ports: list[int] = []
        self._server_phase = 0

    # -- setup ------------------------------------------------------------
    def prepare(self) -> None:
        for name in (CONTAINER_NAME, SERVER_NAME):
            sh(["docker", "rm", "-f", name], check=False)
        if self.work.exists():
            shutil.rmtree(self.work)
        for path in (self.ready, self.ready / "quarantine", self.spool,
                     self.run_dir, self.log_dir, self.out_dir):
            path.mkdir(parents=True, exist_ok=True)
        os.chown(self.ready, 0, 10001)
        os.chmod(self.ready, 0o2770)
        os.chown(self.ready / "quarantine", 0, 10001)
        os.chmod(self.ready / "quarantine", 0o2770)
        os.chmod(self.spool, 0o700)
        os.chown(self.run_dir, 10001, 10001)
        os.chmod(self.run_dir, 0o770)
        os.chown(self.log_dir, 10001, 10001)
        os.chmod(self.log_dir, 0o750)
        os.chmod(self.out_dir, 0o755)

    def _archive_events(self) -> None:
        """Replace/stop 前保存已收到的事件，供重启阶段跨 server 实例比对。"""
        if self.server is not None:
            self.history_events.extend(self.server.events())

    def new_server(self, rcvbuf: int = 2048) -> EveServer:
        if self.server is not None:
            self._archive_events()
            self.server.stop()
        self._server_phase += 1
        self.server = EveServer(
            self.socket_path,
            self.out_dir / f"eve-phase{self._server_phase}.ndjson",
            rcvbuf=rcvbuf,
        )
        self.server.start()
        return self.server

    def stop_server(self) -> None:
        if self.server is not None:
            self._archive_events()
            self.server.stop()
            self.server = None

    # -- container --------------------------------------------------------
    def start_container(self) -> None:
        # 重启阶段必须先删掉上一次运行的日志，否则 wait_log 可能命中旧内容。
        for stale in (self.suricata_log, self.log_dir / "preflight.log"):
            try:
                stale.unlink()
            except FileNotFoundError:
                pass
        sh([
            "docker", "run", "-d", "--name", CONTAINER_NAME,
            "--read-only",
            "--network", "none",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--user", "10001:10001",
            "--memory", "768m",
            "--cpus", "1.0",
            "--pids-limit", "256",
            "--tmpfs", "/tmp:rw,nosuid,noexec,size=16m",
            "-v", f"{self.ready}:/xbits/data/spool-ready:rw",
            "-v", f"{self.run_dir}:/run/probe:rw",
            "-v", f"{self.log_dir}:/var/log/probe-suricata:rw",
            "-e", "PCAP_DIR=/xbits/data/spool-ready",
            "-e", "LOG_DIR=/var/log/probe-suricata",
            "-e", "RUN_DIR=/run/probe",
            self.image,
        ])
        self.container_started = True
        wait_until(lambda: container_running(CONTAINER_NAME), 20,
                   "container to stay running")
        wait_log(self.suricata_log, "Processing pcaps directory", 30,
                 "Suricata directory scan to start")

    def stop_container(self) -> dict:
        started = time.monotonic()
        sh(["docker", "stop", "--time", "15", CONTAINER_NAME], check=False)
        duration = time.monotonic() - started
        code = container_exit_code(CONTAINER_NAME)
        running = container_running(CONTAINER_NAME)
        self.container_started = running
        measurement = {"stop_seconds": round(duration, 3), "exit_code": code,
                       "still_running": running}
        log(f"container stop: {measurement}")
        # 同名容器必须删除后才能再次 docker run（重启重放阶段）。
        sh(["docker", "rm", "-f", CONTAINER_NAME], check=False)
        return measurement

    def assert_alive(self, context: str) -> None:
        if not container_running(CONTAINER_NAME):
            raise RuntimeError(
                f"container died during {context}; exit_code="
                f"{container_exit_code(CONTAINER_NAME)}\n"
                f"docker logs:\n{docker_logs(CONTAINER_NAME)}"
            )

    # -- assertions -------------------------------------------------------
    def assert_alert(self, event: dict, port: int) -> None:
        """Alert shape assertions keyed by the flow's unique client port.

        不能用 pcap_filename 关联文件：EVE 的 pcap_filename 来自 Suricata 的全局
        `pcap_filename`，由 pcap reader 线程在开始读下一个文件时覆盖；检测线程
        滞后时，告警会被标成“当前正在读的文件”，也可能为空。不同 run 的不同文件名
        计数随调度波动，具体数值以该 run 的 measurements.json 为准（键
        "attribution"）。文件→告警的可靠关联是唯一 5 元组，本 harness 用每文件
        唯一的 client port 代替。
        """
        if event.get("event_type") != "alert":
            raise AssertionError(f"unexpected event_type: {event}")
        if event.get("src_ip") != CLIENT_IP or event.get("src_port") != port:
            raise AssertionError(f"unexpected flow for port {port}: {event}")
        if event.get("dest_port") != 80:
            raise AssertionError(f"unexpected dest_port: {event}")
        alert = event.get("alert", {})
        if alert.get("signature_id") != RULE_SID:
            raise AssertionError(f"unexpected signature_id: {alert}")
        if "/etc/passwd" not in alert.get("signature", ""):
            raise AssertionError(f"unexpected signature: {alert}")
        community = event.get("community_id")
        if not isinstance(community, str) or not community.startswith("1:"):
            raise AssertionError(f"missing community_id: {event}")
        if "flow_id" not in event:
            raise AssertionError(f"missing flow_id: {event}")

    def alerts_for_port(self, port: int) -> list[dict]:
        events = self.server.events() if self.server else []
        return [event for event in events
                if event.get("src_ip") == CLIENT_IP and event.get("src_port") == port]

    def port_counts(self) -> Counter:
        events = self.server.events() if self.server else []
        return Counter(
            event.get("src_port") for event in events
            if event.get("src_ip") == CLIENT_IP)

    def attribution_stats(self) -> dict:
        """记录 pcap_filename 归因情况（Suricata 全局文件名的实测证据）。"""
        events = self.server.events() if self.server else []
        names = [str(event.get("pcap_filename", "")).rsplit("/", 1)[-1]
                 for event in events]
        return {
            "events": len(events),
            "distinct_pcap_filenames": len(set(names)),
            "empty_pcap_filename": sum(1 for name in names if not name),
        }

    def wait_alert(self, port: int, timeout: float, description: str) -> dict:
        if self.server is None:
            raise RuntimeError("EVE server is not running")
        self.server.wait_events(
            lambda _events: bool(self.alerts_for_port(port)), timeout, description)
        matches = self.alerts_for_port(port)
        self.assert_alert(matches[0], port)
        return matches[0]

    def wait_processed(self, name: str, timeout: float = 30.0) -> None:
        def processed() -> bool:
            for line in read_text(self.suricata_log).splitlines():
                if "Processed file " in line and name in line:
                    return True
            return False

        wait_until(processed, timeout, f"Processed file log for {name}")

    def assert_all_alert_only(self) -> None:
        if self.server is None:
            return
        for event in self.server.events():
            if event.get("event_type") != "alert":
                raise AssertionError(f"non-alert EVE event emitted: {event}")
            if ".part" in str(event.get("pcap_filename", "")):
                raise AssertionError(f"partial pcap was processed: {event}")
        if self.server.invalid_lines():
            raise AssertionError(
                f"invalid NDJSON lines: {self.server.invalid_lines()[:3]}")

    # -- phases -----------------------------------------------------------
    def phase_e1_no_reader(self) -> None:
        log("phase E1: Suricata starts without an EVE reader")
        # 完整可告警文件（其 .part 留在 spool 目录，永不可被读取）。
        a1 = place_alert(self.ready, 40001)
        part_name = "spool-0-900.pcap.part"
        part = self.spool / part_name
        pcaps.write_http_pcap(part, 40099, "/etc/passwd")
        self.results["phases"]["E1"] = {"pcap": a1.name}
        self.start_container()
        self.assert_alive("E1 startup")
        self.wait_processed(a1.name)
        # 无读者时输出线程连接失败并持续重试；该 WARN 在文件处理前/后都可能落盘，
        # 因此显式等待而不是立刻读日志。
        wait_log(self.suricata_log, "Error connecting to socket", 15,
                 "unix_stream connect warning without a reader")
        self.results["phases"]["E1"]["processed_without_reader"] = True
        self.results["phases"]["E1"]["connect_warning"] = True
        self.assert_alive("E1 processing")

    def phase_e4_reconnect(self) -> None:
        log("phase E4: reader starts after Suricata; next alert reconnects")
        self.new_server()
        # 失败 connect 有 500ms 最小重试间隔；等过窗口再放文件，避免把“重连被限流”
        # 误判成“不重连”。
        time.sleep(1.5)
        a2 = place_alert(self.ready, 40002)
        started = time.monotonic()
        event = self.wait_alert(40002, 30, "a2 alert after reader start")
        elapsed = time.monotonic() - started
        self.assert_alive("E4 reconnect")
        # a1 在无读者期间被丢弃：不得在重连后补发（无缓存）；.part 的 flow 也绝不能出现。
        if self.alerts_for_port(40001):
            raise AssertionError("alert from reader-less period was replayed")
        if self.alerts_for_port(40099):
            raise AssertionError(".part file was processed by Suricata")
        self.results["phases"]["E4"] = {
            "reconnect_seconds": round(elapsed, 3),
            "dropped_while_no_reader_replayed": False,
            "pcap_filename_attribution_ok": str(
                event.get("pcap_filename", "")).endswith(a2.name),
        }
        # 同一文件不得在当前运行内重复处理（按唯一 5 元组计数）。
        time.sleep(4.0)
        if len(self.alerts_for_port(40002)) != 1:
            raise AssertionError(
                f"duplicate alerts for port 40002: "
                f"{len(self.alerts_for_port(40002))}")
        self.assert_all_alert_only()

    def phase_e3_slow_reader(self) -> None:
        log(f"phase E3: paused reader + SO_RCVBUF=2048, {BULK_FILES} alert files")
        if self.server is None:
            raise RuntimeError("EVE server missing")
        baseline = processed_count(self.suricata_log)
        self.server.pause()
        # 端口段与其它阶段（400xx/420xx/430xx/440xx）不重叠：同 5 元组在多个
        # pcap 文件中复用会被 Suricata 当成 flow 复用，可能改变告警结果（旧版本
        # 用 41000 起点时与 E2 的 42001/42002 冲突，实测丢了一条告警）。
        self.bulk_ports = [45000 + index for index in range(BULK_FILES)]
        for port in self.bulk_ports:
            place_alert(self.ready, port)
        bulk_port_set = set(self.bulk_ports)
        # “Processed file” 只表示该文件被读取入队，不等于 alert 已写出；autofp 下
        # 输出阻塞要等 socket 缓冲、packet pool（4096）耗尽后才让读取线程停住，
        # 因此观测“读取计数进入平台期且明显小于总数”。
        last = -1
        stable = 0
        paused_processed = 0
        deadline = time.monotonic() + 120.0
        while time.monotonic() < deadline:
            time.sleep(2.0)
            current = processed_count(self.suricata_log) - baseline
            if current >= BULK_FILES:
                paused_processed = current
                break
            if current == last:
                stable += 1
                if stable >= 2:
                    paused_processed = current
                    break
            else:
                stable = 0
                last = current
        if paused_processed == 0:
            paused_processed = processed_count(self.suricata_log) - baseline
        blocked = paused_processed < BULK_FILES
        log(f"phase E3: processed while reader paused (plateau): "
            f"{paused_processed}/{BULK_FILES}")
        if not blocked:
            raise AssertionError(
                "slow-reader test did not observe backpressure; "
                f"processed {paused_processed}/{BULK_FILES} with reader paused")
        self.server.resume()
        started = time.monotonic()
        # 恢复后必须每个 bulk flow 恰好一条 alert（按唯一 client port 计数）；
        # 不能用 pcap_filename——检测滞后时它会被更新成“当前读取的文件”。
        self.server.wait_events(
            lambda events: bulk_port_set.issubset(
                {event.get("src_port") for event in events
                 if event.get("src_ip") == CLIENT_IP}),
            300, "all bulk alerts after draining",
        )
        elapsed = time.monotonic() - started
        wait_until(
            lambda: processed_count(self.suricata_log) - baseline >= BULK_FILES,
            120, "all bulk files processed after draining",
        )
        counts = self.port_counts()
        duplicates = {port: count for port, count in counts.items()
                      if port in bulk_port_set and count != 1}
        if duplicates:
            raise AssertionError(
                f"bulk flows alerted more than once: "
                f"{dict(list(duplicates.items())[:5])}")
        self.assert_alive("E3 slow reader")
        self.assert_all_alert_only()
        self.results["phases"]["E3"] = {
            "files": BULK_FILES,
            "processed_while_paused": paused_processed,
            "blocked": blocked,
            "drain_seconds": round(elapsed, 3),
            "alerts_after_drain": len(self.server.events()),
            "attribution": self.attribution_stats(),
        }

    def phase_e2_reader_killed(self) -> None:
        log("phase E2: reader killed; events during outage are dropped")
        self.stop_server()
        c1 = place_alert(self.ready, 42001)
        self.wait_processed(c1.name)
        time.sleep(2.0)
        self.assert_alive("E2 reader outage")
        self.new_server()
        c2 = place_alert(self.ready, 42002)
        started = time.monotonic()
        self.wait_alert(42002, 30, "c2 alert after reader restart")
        elapsed = time.monotonic() - started
        if self.alerts_for_port(42001):
            raise AssertionError("alert from reader-outage file was unexpectedly delivered")
        self.results["phases"]["E2"] = {
            "reconnect_seconds": round(elapsed, 3),
            "outage_file_dropped": True,
        }
        self.assert_all_alert_only()

    def phase_quarantine(self) -> None:
        log("phase quarantine: corrupt completed pcap is moved to quarantine/")
        name = next_segment_name()
        corrupt = self.ready / name
        corrupt.write_bytes(b"this is not a pcap\n")
        os.chown(corrupt, 0, 10001)
        os.chmod(corrupt, 0o640)
        mtime = next_mtime_ns()
        os.utime(corrupt, ns=(mtime, mtime))
        quarantine = self.ready / "quarantine" / name
        wait_until(lambda: quarantine.exists(), 45,
                   "corrupt pcap to appear in quarantine/")
        wait_until(lambda: not corrupt.exists(), 10,
                   "corrupt pcap to leave ready/")
        wait_log(self.suricata_log, "Failed to init pcap file", 10,
                 "Failed to init log line")
        self.assert_alive("quarantine")
        audit = read_text(self.quarantine_log)
        if name not in audit:
            raise AssertionError(f"quarantine audit missing {name}:\n{audit}")
        d1 = place_alert(self.ready, 43001)
        self.wait_alert(43001, 30, "d1 alert after quarantine")
        self.results["phases"]["quarantine"] = {
            "quarantined": name,
            "audit_logged": True,
            "processing_continued": True,
        }
        self.assert_all_alert_only()

    def phase_restart_replay(self) -> None:
        log("phase restart: stop/start container; measure replay duplicates")
        # 每个 ready 文件都有唯一的 client port；用端口而不是 pcap_filename 关联
        # （后者在检测滞后时会被标成别的文件）。端口集合与 E1–E4/quarantine 阶段
        # 的放置一一对应，文件数必须相等。
        expected_ports = ([40001, 40002, 42001, 42002, 43001] + self.bulk_ports)
        expected_files = [
            path for path in self.ready.iterdir()
            if path.is_file() and path.name.endswith(".pcap")
        ]
        if len(expected_files) != len(expected_ports):
            raise AssertionError(
                f"ready files {len(expected_files)} != expected ports "
                f"{len(expected_ports)}")
        current_events = self.server.events() if self.server else []
        # 跨 server 实例：bulk/E4 事件在已被替换的 server 中，重启前统一并入比对。
        before_events = list(self.history_events) + current_events
        before = self.port_counts()
        before_total = sum(before.get(port, 0) for port in expected_ports)
        stop = self.stop_container()
        # DESIGN 声称 SIGTERM 后容器正常退出（0）；143 说明信号未被 entrypoint
        # 转发/处理，是缺陷而不是可接受结果。
        if stop["exit_code"] != 0:
            raise AssertionError(f"unexpected exit code on SIGTERM: {stop}")
        self.start_container()
        self.assert_alive("restart")
        wait_until(
            lambda: sum(self.port_counts().get(port, 0)
                        for port in expected_ports) >=
            before_total + len(expected_ports),
            180, "restart replay to deliver every ready pcap once",
        )
        time.sleep(5.0)
        after = self.port_counts()
        for port in expected_ports:
            delta = after.get(port, 0) - before.get(port, 0)
            if delta != 1:
                raise AssertionError(
                    f"restart replay delta for port {port}: {delta} (expected 1)")
        if self.alerts_for_port(40099):
            raise AssertionError(".part file processed after restart")
        # flow_id 每进程随机（flow_config.hash_rand = RandomGet()）：重放产生的同一
        # flow 必须拿到新的 flow_id，重放前后同一 5 元组的 flow_id 不得相同。
        # EveServer 事件只追加不修改，用重启前该实例的事件数切出重放事件。
        replay_events = (self.server.events() if self.server else [])[len(current_events):]
        ports = set(expected_ports)

        def port_flow_ids(events: list[dict]) -> dict[int, object]:
            mapping = {}
            for event in events:
                port = event.get("src_port")
                if (event.get("src_ip") == CLIENT_IP and port in ports
                        and event.get("flow_id") is not None):
                    mapping[port] = event.get("flow_id")
            return mapping

        before_flows = port_flow_ids(before_events)
        replay_flows = port_flow_ids(replay_events)
        shared_ports = set(before_flows) & set(replay_flows)
        if not shared_ports:
            raise AssertionError("no flow present on both sides of the restart")
        reused = sorted(
            port for port in shared_ports
            if before_flows[port] == replay_flows[port])
        if reused:
            raise AssertionError(
                f"flow_id was reused across restart for ports {reused[:5]}")
        self.assert_all_alert_only()
        self.results["phases"]["restart_replay"] = {
            "ready_files": len(expected_files),
            "replayed_alerts": sum(after.get(port, 0) - before.get(port, 0)
                                   for port in expected_ports),
            "duplicates_per_file": 1,
            "stop": stop,
            "recovered_reader_outage_file": after.get(42001, 0) == 1,
            "flow_id_zero_overlap": True,
            "flow_id_compared_ports": len(shared_ports),
            "attribution": self.attribution_stats(),
        }

    def phase_sigusr2(self) -> None:
        log("phase SIGUSR2: rule reload via PID1")
        before = read_text(self.suricata_log).count("rule reload complete")
        sh(["docker", "kill", "-s", "USR2", CONTAINER_NAME])
        wait_until(
            lambda: read_text(self.suricata_log).count("rule reload complete") > before,
            30, "rule reload to complete after SIGUSR2",
        )
        self.assert_alive("SIGUSR2")
        place_alert(self.ready, 44001)
        self.wait_alert(44001, 30, "f1 alert after rule reload")
        self.results["phases"]["SIGUSR2"] = {"reload_complete": True}
        self.assert_all_alert_only()

    # -- artifacts --------------------------------------------------------
    def collect_artifacts(self) -> None:
        for source, name in (
            (self.suricata_log, "suricata.log"),
            (self.quarantine_log, "quarantine.log"),
            (self.log_dir / "preflight.log", "preflight.log"),
        ):
            if source.exists():
                shutil.copyfile(source, self.out_dir / name)
        if self.container_started or container_exit_code(CONTAINER_NAME) is not None:
            (self.out_dir / "docker-logs.txt").write_text(
                docker_logs(CONTAINER_NAME), encoding="utf-8")

    def write_results(self) -> None:
        self.results["artifacts"] = {
            path.name: str(path) for path in sorted(self.out_dir.iterdir())
        }
        (self.work / "measurements.json").write_text(
            json.dumps(self.results, indent=2, sort_keys=True), encoding="utf-8")
        log("measurements:\n" + json.dumps(self.results, indent=2, sort_keys=True))


def main() -> int:
    if os.geteuid() != 0:
        print("run as root (sudo) so bind-mount ownership matches uid/gid 10001",
              file=sys.stderr)
        return 2
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} <work-dir> <image>", file=sys.stderr)
        return 2
    work = Path(sys.argv[1]).resolve()
    image = sys.argv[2]
    e2e = E2E(work, image)
    failed = False
    try:
        e2e.prepare()
        e2e.phase_e1_no_reader()
        e2e.phase_e4_reconnect()
        e2e.phase_e3_slow_reader()
        e2e.phase_e2_reader_killed()
        e2e.phase_quarantine()
        e2e.phase_restart_replay()
        e2e.phase_sigusr2()
    except Exception as exc:  # noqa: BLE001 - report and fail the job
        failed = True
        e2e.results["error"] = f"{type(exc).__name__}: {exc}"
        print(traceback.format_exc(), file=sys.stderr)
        try:
            print("docker logs:\n" + docker_logs(CONTAINER_NAME), file=sys.stderr)
        except Exception:
            pass
    finally:
        try:
            e2e.collect_artifacts()
        except Exception:
            traceback.print_exc()
        try:
            if e2e.container_started or container_running(CONTAINER_NAME):
                e2e.stop_container()
        except Exception:
            traceback.print_exc()
        try:
            e2e.stop_server()
        except Exception:
            traceback.print_exc()
        sh(["docker", "rm", "-f", CONTAINER_NAME], check=False)
        try:
            e2e.write_results()
        except Exception:
            traceback.print_exc()
            failed = True
    if failed:
        print("suricata e2e FAILED", file=sys.stderr)
        return 1
    print("suricata e2e PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
