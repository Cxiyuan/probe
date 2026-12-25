#!/usr/bin/env python3
"""Suricata 8.0.8 EVE output experiments for SPK-02 (issue #63): E5-E8.

The FEAT-03 E2E (docker/suricata/tests/e2e.py) covers E1-E4 + quarantine +
restart replay + SIGUSR2 against the real pinned 8.0.8 image.  This script adds
the output-topology experiments that issue #63 / SPK-02 still requires:

  E5  Two EVE outputs at once: the production unix_stream path plus a regular
      file.  Every alert must be delivered exactly once to each output and the
      UDS reader must be unaffected (same set of events, no reconnects/drops).
  E6  Runtime output switching.  Rewriting the mounted config and sending
      SIGUSR2 (rule reload) must NOT change the output target; restarting the
      container with the new config must.  Also probes the unix-command socket
      (and suricatasc, when the image ships it) in offline `-r` directory mode.
  E7  Regular-file EVE rotation: rotate-interval semantics (reopen, not rename),
      an external mover, unix-command `reopen-log-files`, SIGHUP delivered to
      the Suricata process, tail -F following, naming/retention and file mode.
  E8  Regular-file EVE on a size-limited tmpfs: ENOSPC behavior, whether
      detection and unix_stream keep working, and what diagnostics remain.

Everything is measured against real containers started from the image built in
CI; the script runs on the GitHub Actions ubuntu-24.04 runner as root (sudo)
because bind-mount ownership and the host tmpfs for E8 need it.  Only the
Python standard library and the docker CLI are used, mirroring e2e.py.

Design notes that the assertions rely on (Suricata 8.0.8 source):

* `outputs:` is iterated as a sequence and each `eve-log` entry gets its own
  OutputCtx/LogFileCtx (`src/runmodes.c` RunModeInitializeOutputs).  Multiple
  EVE outputs are therefore a supported configuration shape, but it still has
  to be proven against the real container.
* The config is parsed once.  SIGUSR2 only starts a rule reload
  (`src/suricata.c` SuricataMainLoop); it never re-reads suricata.yaml and
  never re-runs output initialization.
* `rotate-interval` is time-only.  HandleLogRotation() calls SCConfLogReopen()
  from inside the next EVE write; reopening keeps the same filename and opens
  it in append mode.  Suricata itself never renames or deletes an EVE file, so
  time-based rotation requires an external mover (logrotate-style) and any
  retention policy is external.
* SIGHUP sets a generic rotation flag (`OutputNotifyFileRotation`), and the
  unix-command `reopen-log-files` does the same thing from the command socket.
  The production entrypoint forwards only SIGTERM/SIGINT/SIGUSR2, not SIGHUP.
* Regular EVE files are opened unbuffered by default, and a failed fwrite logs
  one error per file context (`src/util-logopenfile.c` SCLogFileWriteNoLock),
  increments `output_errors`, and returns; the process and other outputs keep
  running.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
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
import e2e  # noqa: E402
import pcaps  # noqa: E402

TESTS_DIR = Path(__file__).resolve().parent
SURICATA_DIR = TESTS_DIR.parent
BASE_CONFIG = SURICATA_DIR / "suricata.yaml"

CLIENT_IP = pcaps.CLIENT_IP
CONTAINER_PREFIX = "probe-suricata-eve"
CONFIG_MOUNT = "/opt/probe-suricata/tests"
CONFIG_NAME = "suricata-test.yaml"
EVE_DIR_C = "/var/log/probe-suricata/eve"
EVE_TINY_C = "/var/log/probe-suricata/tiny"
COMMAND_SOCKET_C = "/run/probe/suricata-command.sock"

# Port ranges are unique per phase so flow reuse can never mask a lost alert.
E5_PORTS = list(range(55000, 55030))
E6_PORTS = (56001, 56002, 56003, 56004)
E7_PORTS = (57001, 57002, 57003)
E7_REOPEN_PORTS = (57011, 57012, 57013)
E8_PORT_BASE = 58000
E8_MAX_FILES = 600


# ---------------------------------------------------------------------------
# logging / shell helpers
# ---------------------------------------------------------------------------

def log(message: str) -> None:
    print(f"[eve-outputs] {message}", flush=True)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def write_text_sync(path: Path, text: str, mode: int = 0o644) -> None:
    """Write + fsync so a bind-mounted config change is visible immediately."""
    with open(path, "w", encoding="utf-8") as output:
        output.write(text)
        output.flush()
        os.fsync(output.fileno())
    os.chmod(path, mode)


# ---------------------------------------------------------------------------
# config generation: production yaml + a replacement outputs block
# ---------------------------------------------------------------------------

OUTPUTS_START = "\noutputs:\n"
OUTPUTS_END = "\n# 诊断日志"


UDS_OUTPUT = """\
  - eve-log:
      enabled: yes
      filetype: unix_stream
      filename: /run/probe/suricata-eve.sock
      pcap-file: true
      community-id: true
      community-id-seed: 0
      types:
        - alert
"""


def file_output(
    filename: str,
    rotate_interval: str | None = None,
    filemode: str | None = None,
) -> str:
    """A regular-file EVE output with exactly the same event fields as the UDS."""
    lines = [
        "  - eve-log:",
        "      enabled: yes",
        "      filetype: regular",
        f"      filename: {filename}",
        "      pcap-file: true",
        "      community-id: true",
        "      community-id-seed: 0",
        "      types:",
        "        - alert",
    ]
    if filemode is not None:
        lines.append(f'      filemode: "{filemode}"')
    if rotate_interval is not None:
        lines.append(f"      rotate-interval: {rotate_interval}")
    return "\n".join(lines) + "\n"


def outputs_block(*items: str) -> str:
    """Build an outputs block from complete sequence items."""
    return "outputs:\n" + "".join(items)


UNIX_COMMAND = """
# Test-only: exercise the management socket in offline `-r` mode.  Production
# stays without a command socket (no listener, no attack surface).
unix-command:
  enabled: yes
  filename: %s
""" % COMMAND_SOCKET_C


def render_config(outputs: str, extra_top: str = "") -> str:
    """Replace the production outputs block, keeping every other setting.

    The production config remains the single source of truth for inputs, rules,
    logging and pcap-file semantics; only the EVE output topology differs.
    """
    base = BASE_CONFIG.read_text(encoding="utf-8")
    start = base.index(OUTPUTS_START)
    end = base.index(OUTPUTS_END, start)
    if not outputs.startswith("outputs:\n"):
        raise ValueError("outputs block must start with 'outputs:'")
    return (
        base[:start]
        + "\n"
        + outputs.rstrip("\n")
        + "\n"
        + base[end:]
        + extra_top
    )


# ---------------------------------------------------------------------------
# EVE file readers
# ---------------------------------------------------------------------------

def read_eve(path: Path) -> tuple[list[dict], list[str], str]:
    """Return (valid NDJSON events, invalid lines, raw text).

    A truncated last line is expected in E8 (tmpfs full mid-write); it is
    reported as invalid rather than treated as a test failure.
    """
    raw = e2e.read_text(path)
    events: list[dict] = []
    invalid: list[str] = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            invalid.append(line)
    return events, invalid, raw


def eve_ports(path: Path) -> set[int]:
    events, _invalid, _raw = read_eve(path)
    return {
        event["src_port"]
        for event in events
        if event.get("src_ip") == CLIENT_IP and isinstance(event.get("src_port"), int)
    }


def assert_alert_event(event: dict, port: int) -> None:
    """Same shape assertions as e2e.py, keyed by the unique client port."""
    if event.get("event_type") != "alert":
        raise AssertionError(f"unexpected event_type: {event}")
    if event.get("src_ip") != CLIENT_IP or event.get("src_port") != port:
        raise AssertionError(f"unexpected flow for port {port}: {event}")
    if event.get("dest_port") != 80:
        raise AssertionError(f"unexpected dest_port: {event}")
    alert = event.get("alert", {})
    if alert.get("signature_id") != e2e.RULE_SID:
        raise AssertionError(f"unexpected signature_id: {alert}")
    if "/etc/passwd" not in alert.get("signature", ""):
        raise AssertionError(f"unexpected signature: {alert}")
    if not str(event.get("community_id", "")).startswith("1:"):
        raise AssertionError(f"missing community_id: {event}")
    if "flow_id" not in event:
        raise AssertionError(f"missing flow_id: {event}")


# ---------------------------------------------------------------------------
# unix-command protocol (suricatasc protocol 0.2) - pure stdlib client
# ---------------------------------------------------------------------------

def _recv_json_line(sock: socket.socket) -> dict:
    buffer = b""
    while b"\n" not in buffer:
        chunk = sock.recv(65536)
        if not chunk:
            raise RuntimeError("unix-command socket closed before a response")
        buffer += chunk
    line, _rest = buffer.split(b"\n", 1)
    return json.loads(line.decode("utf-8", errors="replace"))


def suricata_command(
    socket_path: Path, command: str, arguments: dict | None = None, timeout: float = 10.0
) -> dict:
    """Speak the suricatasc 0.2 protocol: version handshake, then one command."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(str(socket_path))
        sock.sendall(json.dumps({"version": "0.2"}).encode())
        hello = _recv_json_line(sock)
        if hello.get("return") != "OK":
            raise RuntimeError(f"unix-command handshake rejected: {hello}")
        sock.sendall(
            json.dumps({"command": command, "arguments": arguments or {}}).encode() + b"\n"
        )
        return _recv_json_line(sock)
    finally:
        sock.close()


def suricatasc_probe(container: str) -> dict:
    """Record whether the image ships suricatasc and whether it can talk to us."""
    found = e2e.sh(
        ["docker", "exec", container, "sh", "-c", "command -v suricatasc || true"],
        check=False,
    )
    path = found.stdout.strip()
    if not path:
        return {"present": False}
    # 8.0.8 ships the Rust suricatasc: the socket is a positional clap
    # argument (`suricatasc -c <command> <socket>`); the legacy Python
    # client's `-s <socket>` form is rejected with exit code 2.
    run = e2e.sh(
        ["docker", "exec", container, path, "-c", "version", COMMAND_SOCKET_C],
        check=False,
        timeout=30.0,
    )
    return {
        "present": True,
        "path": path,
        "returncode": run.returncode,
        "stdout": run.stdout.strip(),
        "stderr": run.stderr.strip()[:500],
    }


# ---------------------------------------------------------------------------
# tail -F helper (external follower feasibility, no connector tail implemented)
# ---------------------------------------------------------------------------

class TailFollower:
    """Follow a file by name, including rename-reopen rotation, like a sidecar."""

    def __init__(self, path: Path):
        self.path = path
        self.lines: list[str] = []
        self._lock = threading.Lock()
        self.proc = subprocess.Popen(
            ["tail", "-n", "+1", "-F", str(path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
        self.thread = threading.Thread(target=self._read, daemon=True)
        self.thread.start()

    def _read(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            if line.strip():
                with self._lock:
                    self.lines.append(line.rstrip("\n"))

    def events(self) -> list[dict]:
        with self._lock:
            lines = list(self.lines)
        events = []
        for line in lines:
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return events

    def stop(self) -> None:
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5.0)
        self.thread.join(timeout=5.0)


# ---------------------------------------------------------------------------
# one isolated Suricata container + EVE server per experiment
# ---------------------------------------------------------------------------

class Case:
    def __init__(self, work: Path, out_root: Path, name: str, image: str):
        self.name = name
        self.image = image
        self.root = work / name
        self.ready = self.root / "ready"
        self.spool = self.root / "spool"
        self.run_dir = self.root / "run"
        self.log_dir = self.root / "log"
        self.eve_dir = self.log_dir / "eve"
        self.tiny_dir = self.log_dir / "tiny"
        self.config_dir = self.root / "config"
        self.out_dir = out_root / name
        self.config_path = self.config_dir / CONFIG_NAME
        self.suricata_log = self.log_dir / "suricata.log"
        self.preflight_log = self.log_dir / "preflight.log"
        self.container = f"{CONTAINER_PREFIX}-{name}"
        self.server: e2e.EveServer | None = None
        self.run_index = 0
        self._archived: set[int] = set()

    # -- setup ------------------------------------------------------------
    def prepare(self) -> None:
        e2e.sh(["docker", "rm", "-f", self.container], check=False)
        if self.root.exists():
            shutil.rmtree(self.root)
        for path in (
            self.ready,
            self.ready / "quarantine",
            self.spool,
            self.run_dir,
            self.log_dir,
            self.eve_dir,
            self.config_dir,
            self.out_dir,
        ):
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
        os.chown(self.eve_dir, 10001, 10001)
        os.chmod(self.eve_dir, 0o770)
        os.chmod(self.out_dir, 0o755)

    def write_config(self, text: str) -> None:
        write_text_sync(self.config_path, text)

    def start_server(self) -> e2e.EveServer:
        self.server = e2e.EveServer(
            self.run_dir / "suricata-eve.sock",
            self.out_dir / "eve-uds.ndjson",
            rcvbuf=0,
        )
        self.server.start()
        return self.server

    # -- alerts -----------------------------------------------------------
    def place(self, port: int) -> Path:
        return e2e.place_alert(self.ready, port)

    def place_many(self, ports) -> None:
        for port in ports:
            self.place(port)

    def uds_events(self) -> list[dict]:
        return self.server.events() if self.server else []

    def uds_ports(self) -> set[int]:
        return {
            event["src_port"]
            for event in self.uds_events()
            if event.get("src_ip") == CLIENT_IP
        }

    def wait_uds_ports(self, ports, timeout: float, description: str) -> None:
        expected = set(ports)
        if self.server is None:
            raise RuntimeError("EVE server is not running")
        self.server.wait_events(
            lambda _events: expected <= self.uds_ports(),
            timeout,
            description,
        )

    def wait_eve_ports(self, name: str, ports, timeout: float, description: str) -> Path:
        path = self.eve_dir / name
        expected = set(ports)
        e2e.wait_until(lambda: expected <= eve_ports(path), timeout, description)
        return path

    # -- container --------------------------------------------------------
    def start_container(self, config_rw: bool = False) -> None:
        e2e.sh(["docker", "rm", "-f", self.container], check=False)
        self.run_index += 1
        shutil.copyfile(self.config_path, self.out_dir / f"config-run{self.run_index}.yaml")
        args = [
            "docker", "run", "-d", "--name", self.container,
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
            "-v", f"{self.config_dir}:{CONFIG_MOUNT}:{'rw' if config_rw else 'ro'}",
            "-e", "PCAP_DIR=/xbits/data/spool-ready",
            "-e", "LOG_DIR=/var/log/probe-suricata",
            "-e", "RUN_DIR=/run/probe",
            "-e", f"SURICATA_CONFIG={CONFIG_MOUNT}/{CONFIG_NAME}",
            self.image,
        ]
        e2e.sh(args)
        self._wait_started()

    def _wait_started(self) -> None:
        deadline = time.monotonic() + 60.0
        while time.monotonic() < deadline:
            if "Processing pcaps directory" in e2e.read_text(self.suricata_log):
                return
            if not e2e.container_running(self.container):
                break
            time.sleep(0.25)
        raise RuntimeError(
            "Suricata container did not reach directory processing\n"
            f"exit_code={e2e.container_exit_code(self.container)}\n"
            f"docker logs:\n{e2e.docker_logs(self.container)}\n"
            f"preflight.log:\n{e2e.read_text(self.preflight_log)}\n"
            f"suricata.log:\n{e2e.read_text(self.suricata_log)}"
        )

    def stop_container(self) -> dict:
        started = time.monotonic()
        e2e.sh(["docker", "stop", "--time", "15", self.container], check=False)
        duration = time.monotonic() - started
        code = e2e.container_exit_code(self.container)
        running = e2e.container_running(self.container)
        self._archive_run()
        measurement = {
            "stop_seconds": round(duration, 3),
            "exit_code": code,
            "still_running": running,
        }
        log(f"{self.name}: container stop {measurement}")
        e2e.sh(["docker", "rm", "-f", self.container], check=False)
        return measurement

    def _archive_run(self) -> None:
        if self.run_index in self._archived or self.run_index == 0:
            return
        self._archived.add(self.run_index)
        for source in (self.suricata_log, self.preflight_log,
                       self.log_dir / "quarantine.log"):
            if source.exists():
                shutil.copyfile(
                    source, self.out_dir / f"run{self.run_index}-{source.name}")
        if e2e.sh(["docker", "inspect", self.container], check=False).returncode == 0:
            (self.out_dir / f"run{self.run_index}-docker-logs.txt").write_text(
                e2e.docker_logs(self.container), encoding="utf-8")

    def close(self) -> None:
        """Best-effort cleanup + artifact collection; never masks test failure."""
        try:
            if self.server is not None:
                self.server.stop()
                self.server = None
        except Exception:
            traceback.print_exc()
        try:
            if e2e.sh(["docker", "inspect", self.container], check=False).returncode == 0:
                if e2e.container_running(self.container):
                    e2e.sh(["docker", "stop", "--time", "15", self.container], check=False)
                self._archive_run()
                e2e.sh(["docker", "rm", "-f", self.container], check=False)
        except Exception:
            traceback.print_exc()
        try:
            shutil.copyfile(self.config_path, self.out_dir / "config-final.yaml")
        except Exception:
            pass
        for source in sorted(self.eve_dir.glob("*")):
            if source.is_file():
                try:
                    shutil.copyfile(source, self.out_dir / f"eve-{source.name}")
                except Exception:
                    traceback.print_exc()
        for source in sorted(self.tiny_dir.glob("*")):
            if source.is_file():
                try:
                    shutil.copyfile(source, self.out_dir / f"tiny-{source.name}")
                except Exception:
                    traceback.print_exc()


def run_case(work: Path, out_root: Path, name: str, image: str, body) -> dict:
    """Create a case, run `body(case)`, always clean up, return its measurement."""
    case = Case(work, out_root, name, image)
    case.prepare()
    try:
        return body(case)
    finally:
        case.close()


# ---------------------------------------------------------------------------
# E5: unix_stream + regular file at the same time
# ---------------------------------------------------------------------------

def phase_e5(work: Path, out_root: Path, image: str) -> dict:
    log("E5: two EVE outputs (unix_stream + regular file) at once")

    def body(case: Case) -> dict:
        config = render_config(
            outputs_block(UDS_OUTPUT, file_output(f"{EVE_DIR_C}/eve-alert.json"))
        )
        case.write_config(config)
        case.start_server()
        case.start_container()
        preflight = e2e.read_text(case.preflight_log)
        if "Configuration provided was successfully loaded" not in preflight:
            raise AssertionError(f"suricata -T did not report success:\n{preflight}")
        log_text = e2e.wait_log(
            case.suricata_log, "output device (regular) initialized", 30,
            "regular EVE output initialization",
        )
        if "output device (unix_stream) initialized" not in log_text:
            raise AssertionError(
                "suricata.log lacks the unix_stream output initialization:\n"
                + log_text)
        init_lines = [
            line for line in log_text.splitlines()
            if "output device (" in line and "initialized" in line
        ]
        log(f"E5: output initialization lines: {init_lines}")

        started = time.monotonic()
        case.place_many(E5_PORTS)
        case.wait_uds_ports(E5_PORTS, 90, "all E5 alerts over unix_stream")
        eve = case.wait_eve_ports(
            "eve-alert.json", E5_PORTS, 90, "all E5 alerts in the regular EVE file")
        drain = time.monotonic() - started
        time.sleep(1.0)  # any duplicate write would be synchronous, but be explicit

        uds = [event for event in case.uds_events()
               if event.get("src_ip") == CLIENT_IP]
        if len(uds) != len(case.uds_events()):
            raise AssertionError("unexpected non-test traffic on the EVE socket")
        file_events, invalid, _raw = read_eve(eve)
        if invalid:
            raise AssertionError(f"invalid NDJSON lines in EVE file: {invalid[:3]}")
        for event in uds:
            assert_alert_event(event, event.get("src_port", -1))
        for event in file_events:
            assert_alert_event(event, event.get("src_port", -1))

        uds_counts = Counter(event.get("src_port") for event in uds)
        file_counts = Counter(event.get("src_port") for event in file_events)
        for port in E5_PORTS:
            if uds_counts.get(port) != 1:
                raise AssertionError(
                    f"UDS count for port {port}: {uds_counts.get(port)} (expected 1)")
            if file_counts.get(port) != 1:
                raise AssertionError(
                    f"file count for port {port}: {file_counts.get(port)} (expected 1)")
        if len(uds) != len(E5_PORTS) or len(file_events) != len(E5_PORTS):
            raise AssertionError(
                f"event totals differ: uds={len(uds)} file={len(file_events)} "
                f"expected={len(E5_PORTS)}")
        uds_flow = {event.get("src_port"): event.get("flow_id") for event in uds}
        file_flow = {event.get("src_port"): event.get("flow_id") for event in file_events}
        if uds_flow != file_flow:
            raise AssertionError(
                "the two outputs saw different flows (flow_id mismatch): "
                f"uds={uds_flow} file={file_flow}")
        for needle in ("Error connecting to socket", "events were dropped"):
            if needle in log_text:
                raise AssertionError(
                    f"unexpected UDS problem with both outputs active: {needle}")

        if not e2e.container_running(case.container):
            raise AssertionError("container died during E5")

        stat = eve.stat()
        log_dir_entries = sorted(
            path.name for path in case.log_dir.iterdir() if path.is_file())
        expected_logs = ["preflight.log", "quarantine.log", "suricata.log"]
        if log_dir_entries != expected_logs:
            raise AssertionError(
                f"unexpected log outputs with dual EVE: {log_dir_entries}")
        eve_entries = sorted(path.name for path in case.eve_dir.iterdir())
        if eve_entries != ["eve-alert.json"]:
            raise AssertionError(f"unexpected EVE files: {eve_entries}")
        return {
            "config_sha256": sha256_text(config),
            "ports": len(E5_PORTS),
            "uds_events": len(uds),
            "file_events": len(file_events),
            "per_port_exactly_once": True,
            "flow_ids_match_across_outputs": True,
            "uds_reconnect_or_drop_warnings": False,
            "drain_seconds": round(drain, 3),
            "output_init_lines": init_lines,
            "file_mode": oct(stat.st_mode & 0o777),
            "file_uid_gid": [stat.st_uid, stat.st_gid],
            "file_bytes": stat.st_size,
            "log_dir_files": log_dir_entries,
            "preflight_passed": True,
        }

    return run_case(work, out_root, "e5", image, body)


# ---------------------------------------------------------------------------
# E6: runtime output switching + unix-command in `-r` mode
# ---------------------------------------------------------------------------

def phase_e6(work: Path, out_root: Path, image: str) -> dict:
    log("E6: config rewrite + SIGUSR2, restart switch, unix-command in -r mode")

    def body(case: Case) -> dict:
        result: dict = {}
        # -- E6a: rewrite the mounted config, reload rules, expect no switch --
        case.write_config(render_config(outputs_block(UDS_OUTPUT)))
        case.start_server()
        case.start_container(config_rw=True)
        case.place(E6_PORTS[0])
        case.wait_uds_ports({E6_PORTS[0]}, 60, "a1 before the hot-switch attempt")

        hot_file = case.eve_dir / "eve-hot-file.json"
        case.write_config(
            render_config(outputs_block(file_output(f"{EVE_DIR_C}/eve-hot-file.json"))))
        reloads_before = e2e.read_text(case.suricata_log).count("rule reload complete")
        e2e.sh(["docker", "kill", "-s", "USR2", case.container])
        e2e.wait_until(
            lambda: e2e.read_text(case.suricata_log).count("rule reload complete")
            > reloads_before,
            30, "rule reload complete after SIGUSR2",
        )
        case.place(E6_PORTS[1])
        case.wait_uds_ports({E6_PORTS[1]}, 30, "a2 on the original unix_stream output")
        time.sleep(1.0)
        if hot_file.exists():
            raise AssertionError(
                "SIGUSR2 applied the rewritten config: a regular EVE file appeared "
                f"at {hot_file}")
        result["hot_config_rewrite_plus_sigusr2"] = {
            "output_switched": False,
            "reason": "config parsed once; SIGUSR2 only reloads rules",
            "uds_still_receives": True,
        }

        # -- E6b: restarting with the new config does switch output ----------
        stop_before_restart = case.stop_container()
        case.start_container(config_rw=True)
        case.place(E6_PORTS[2])
        case.wait_eve_ports(
            "eve-hot-file.json", {E6_PORTS[2]}, 60,
            "a3 in the file-only output after restart")
        time.sleep(2.0)
        if E6_PORTS[2] in case.uds_ports():
            raise AssertionError(
                "file-only config still wrote to the unix_stream socket")
        result["restart_with_new_config"] = {
            "output_switched": True,
            "requires_restart": True,
            "file_has_a3": True,
            "uds_has_a3": False,
            "stop_before_restart": stop_before_restart,
        }

        # -- E6c: unix-command / suricatasc in offline directory mode --------
        stop_after_file = case.stop_container()
        case.write_config(render_config(outputs_block(UDS_OUTPUT), UNIX_COMMAND))
        case.start_container(config_rw=True)
        command_socket = case.run_dir / "suricata-command.sock"
        e2e.wait_until(command_socket.exists, 30, "unix-command socket in -r mode")
        version = suricata_command(command_socket, "version")
        running_mode = suricata_command(command_socket, "running-mode")
        capture_mode = suricata_command(command_socket, "capture-mode")
        if version.get("return") != "OK":
            raise AssertionError(f"unix-command version failed: {version}")
        version_message = str(version.get("message", ""))
        if "8.0.8" not in version_message:
            raise AssertionError(f"unexpected version response: {version}")
        suricatasc = suricatasc_probe(case.container)
        case.place(E6_PORTS[3])
        case.wait_uds_ports({E6_PORTS[3]}, 60, "a4 over unix_stream with unix-command")
        stop_final = case.stop_container()
        result["unix_command_in_r_mode"] = {
            "supported": True,
            "version": version_message,
            "running_mode": running_mode.get("message"),
            "capture_mode": capture_mode.get("message"),
            "socket": str(command_socket),
            "suricatasc": suricatasc,
            "uds_still_receives": True,
            "stop_after_file_only": stop_after_file,
            "stop_final": stop_final,
        }
        return result

    return run_case(work, out_root, "e6", image, body)


# ---------------------------------------------------------------------------
# E7: regular EVE file rotation semantics
# ---------------------------------------------------------------------------

def _can_read_as_uid_10001(path: Path) -> dict:
    found = e2e.sh(["sh", "-c", "command -v setpriv || true"], check=False)
    if not found.stdout.strip():
        return {"setpriv": False}
    run = e2e.sh(
        [
            "setpriv", "--reuid=10001", "--regid=10001", "--clear-groups",
            "head", "-n", "1", str(path),
        ],
        check=False,
    )
    return {
        "setpriv": True,
        "returncode": run.returncode,
        "stdout_prefix": run.stdout[:120],
        "stderr_prefix": run.stderr[:200],
    }


def phase_e7(work: Path, out_root: Path, image: str) -> dict:
    log("E7: regular EVE file rotation (interval, external mover, reopen, tail)")

    def body(case: Case) -> dict:
        result: dict = {"interval_seconds": 2}
        config = render_config(
            outputs_block(
                UDS_OUTPUT,
                file_output(
                    f"{EVE_DIR_C}/eve-rotate.json",
                    rotate_interval="2s",
                    filemode="0640",
                ),
            )
        )
        case.write_config(config)
        case.start_server()
        case.start_container()
        e2e.wait_log(
            case.suricata_log, "output device (regular) initialized", 30,
            "regular EVE output initialization for E7",
        )
        eve = case.eve_dir / "eve-rotate.json"
        follower = TailFollower(eve)
        try:
            # 1) interval alone: reopen of the same path, no rename/delete.
            case.place(E7_PORTS[0])
            case.wait_eve_ports("eve-rotate.json", {E7_PORTS[0]}, 60,
                                "first alert in the rotating EVE file")
            stat = eve.stat()
            inode_before = stat.st_ino
            reader = _can_read_as_uid_10001(eve)
            time.sleep(2.5)  # let rotate-interval expire
            case.place(E7_PORTS[1])
            case.wait_eve_ports("eve-rotate.json", {E7_PORTS[1]}, 60,
                                "second alert after the interval")
            names_after_interval = sorted(path.name for path in case.eve_dir.iterdir())
            inode_after_interval = eve.stat().st_ino
            result["interval_without_mover"] = {
                "files": names_after_interval,
                "inode_unchanged": inode_before == inode_after_interval,
                "suricata_renamed_or_deleted": names_after_interval
                != ["eve-rotate.json"],
            }
            if names_after_interval != ["eve-rotate.json"]:
                raise AssertionError(
                    "rotate-interval without an external mover created/removed "
                    f"files: {names_after_interval}")
            if inode_before != inode_after_interval:
                raise AssertionError(
                    "rotate-interval without a rename changed the file inode")

            # 2) external mover + next interval: a new file appears, old kept.
            rotated = case.eve_dir / "eve-rotate.json.1"
            os.rename(eve, rotated)
            time.sleep(2.5)
            case.place(E7_PORTS[2])
            case.wait_eve_ports("eve-rotate.json", {E7_PORTS[2]}, 60,
                                "alert in the new EVE file after external rename")
            time.sleep(1.0)
            old_events, old_invalid, _old_raw = read_eve(rotated)
            new_events, new_invalid, _new_raw = read_eve(eve)
            if old_invalid or new_invalid:
                raise AssertionError(
                    f"invalid lines after rotation: old={old_invalid[:2]} "
                    f"new={new_invalid[:2]}")
            old_ports = [event.get("src_port") for event in old_events]
            new_ports = [event.get("src_port") for event in new_events]
            if sorted(old_ports) != sorted(E7_PORTS[:2]):
                raise AssertionError(
                    f"rotated file content mismatch: {old_ports}")
            if new_ports != [E7_PORTS[2]]:
                raise AssertionError(
                    f"new file content mismatch: {new_ports}")
            if not rotated.exists():
                raise AssertionError("Suricata deleted the externally rotated file")
            if eve.stat().st_ino == inode_before:
                raise AssertionError("no new inode after external rename + reopen")
            mode = oct(eve.stat().st_mode & 0o777)
            if mode != "0o640":
                raise AssertionError(
                    f"filemode=0640 was not applied to the EVE file: {mode}")
            result["external_mover_and_interval"] = {
                "rotated_file": rotated.name,
                "old_file_retained": True,
                "old_file_ports": old_ports,
                "new_file_ports": new_ports,
                "new_inode": True,
                "file_mode": mode,
                "file_uid_gid": [eve.stat().st_uid, eve.stat().st_gid],
            }

            # 3) tail -F must follow the rename across both files.
            def tail_ports() -> set[int]:
                return {
                    event["src_port"] for event in follower.events()
                    if event.get("src_ip") == CLIENT_IP
                }

            e2e.wait_until(
                lambda: set(E7_PORTS) <= tail_ports(), 15,
                "tail -F to follow rotation and see every alert")
            tail_events = follower.events()
            tail_counts = Counter(event.get("src_port") for event in tail_events
                                  if event.get("src_ip") == CLIENT_IP)
            for port in E7_PORTS:
                if tail_counts.get(port) != 1:
                    raise AssertionError(
                        f"tail -F count for port {port}: {tail_counts.get(port)} "
                        "(expected 1 across rotation)")
            result["external_tail_feasibility"] = {
                "tail_minus_F_followed_rotation": True,
                "ports_seen": sorted(tail_counts),
                "uid_10001_can_read": reader,
                "note": "file writer only; no connector tail implemented",
            }

            # 4) after the phases above, only the base + one rotated file exist.
            result["naming_retention"] = {
                "all_files": sorted(path.name for path in case.eve_dir.iterdir()),
                "auto_naming": False,
                "auto_delete": False,
                "external_mover_owns_naming_and_retention": True,
            }
            result["stop"] = case.stop_container()
        finally:
            follower.stop()
        return result

    return run_case(work, out_root, "e7", image, body)


def phase_e7_reopen(work: Path, out_root: Path, image: str) -> dict:
    log("E7b: unix-command reopen-log-files and direct SIGHUP (no interval)")

    def body(case: Case) -> dict:
        result: dict = {}
        config = render_config(
            outputs_block(
                UDS_OUTPUT,
                file_output(f"{EVE_DIR_C}/eve-reopen.json", filemode="0640"),
            ),
            UNIX_COMMAND,
        )
        case.write_config(config)
        case.start_server()
        case.start_container()
        e2e.wait_log(
            case.suricata_log, "output device (regular) initialized", 30,
            "regular EVE output initialization for E7b",
        )
        command_socket = case.run_dir / "suricata-command.sock"
        e2e.wait_until(command_socket.exists, 30, "unix-command socket for E7b")
        eve = case.eve_dir / "eve-reopen.json"

        # unix-command reopen-log-files: rename first, then command, then write.
        case.place(E7_REOPEN_PORTS[0])
        case.wait_eve_ports("eve-reopen.json", {E7_REOPEN_PORTS[0]}, 60,
                            "first alert before reopen-log-files")
        os.rename(eve, case.eve_dir / "eve-reopen.json.1")
        response = suricata_command(command_socket, "reopen-log-files")
        if response.get("return") != "OK" or response.get("message") != "done":
            raise AssertionError(f"reopen-log-files failed: {response}")
        case.place(E7_REOPEN_PORTS[1])
        case.wait_eve_ports("eve-reopen.json", {E7_REOPEN_PORTS[1]}, 30,
                            "alert after reopen-log-files")
        old1, invalid1, _ = read_eve(case.eve_dir / "eve-reopen.json.1")
        if invalid1 or sorted(event.get("src_port") for event in old1) != [
                E7_REOPEN_PORTS[0]]:
            raise AssertionError(f"reopen-log-files split is wrong: {old1}")
        result["reopen_log_files_command"] = {
            "supported": True,
            "response": response,
            "reopened_on_next_write": True,
        }

        # Direct SIGHUP to the Suricata process (not to container PID1).
        os.rename(eve, case.eve_dir / "eve-reopen.json.2")
        e2e.sh(
            [
                "docker", "exec", case.container, "sh", "-c",
                'kill -HUP "$(cat /run/probe/suricata.pid)"',
            ],
        )
        time.sleep(0.5)  # main loop ticks every 10ms; let it set the flag
        case.place(E7_REOPEN_PORTS[2])
        case.wait_eve_ports("eve-reopen.json", {E7_REOPEN_PORTS[2]}, 30,
                            "alert after direct SIGHUP")
        old2, invalid2, _ = read_eve(case.eve_dir / "eve-reopen.json.2")
        if invalid2 or sorted(event.get("src_port") for event in old2) != [
                E7_REOPEN_PORTS[1]]:
            raise AssertionError(f"SIGHUP split is wrong: {old2}")
        result["sighup_direct_to_suricata"] = {
            "supported": True,
            "reopened_on_next_write": True,
            "container_pid1": "entrypoint.sh (no HUP forwarding)",
        }
        result["files"] = sorted(path.name for path in case.eve_dir.iterdir())
        result["stop"] = case.stop_container()
        return result

    return run_case(work, out_root, "e7-reopen", image, body)


def phase_e7_pid1_hup(work: Path, out_root: Path, image: str) -> dict:
    log("E7c: SIGHUP to container PID1 (entrypoint) behavior")

    def body(case: Case) -> dict:
        case.write_config(render_config(outputs_block(UDS_OUTPUT)))
        case.start_container()
        e2e.sh(["docker", "kill", "-s", "HUP", case.container], check=False)
        time.sleep(3.0)
        running = e2e.container_running(case.container)
        code = e2e.container_exit_code(case.container)
        log_text = e2e.read_text(case.suricata_log)
        docker_text = e2e.docker_logs(case.container)
        # Both outcomes are recorded honestly; neither forwards SIGHUP to
        # Suricata, so log rotation must not rely on signalling PID1.
        forwarded = "received SIGHUP" in docker_text
        result = {
            "container_running_after_hup": running,
            "exit_code": code,
            "entrypoint_forwarded": forwarded,
            "note": (
                "entrypoint.sh traps TERM/INT/USR2 only; SIGHUP is not forwarded "
                "to Suricata"
            ),
            "suricata_log_tail": log_text.splitlines()[-10:],
            "docker_logs_tail": docker_text.splitlines()[-10:],
        }
        if running:
            # PID 1 in a PID namespace ignores default-action signals unless it
            # installed a handler; either way the entrypoint never forwards HUP,
            # so Suricata must not have received/rotated on it.
            if forwarded:
                raise AssertionError(
                    "container PID1 forwarded SIGHUP, contrary to entrypoint.sh")
            result["interpretation"] = (
                "PID1 ignored SIGHUP (kernel protects PID1); entrypoint does not "
                "forward it, so log rotation must use rotate-interval, "
                "reopen-log-files, or a signal sent to the Suricata process")
        else:
            result["interpretation"] = (
                "PID1 terminated on SIGHUP; the container exits and Suricata is "
                "not signalled (entrypoint has no HUP trap/forwarding)")
        return result

    return run_case(work, out_root, "e7-pid1-hup", image, body)


# ---------------------------------------------------------------------------
# E8: regular EVE file on a size-limited tmpfs (ENOSPC)
# ---------------------------------------------------------------------------

def _mount_tmpfs(path: Path, size: str) -> None:
    e2e.sh(["mount", "-t", "tmpfs", "-o", f"size={size},mode=0777", "tmpfs", str(path)])
    os.chown(path, 10001, 10001)
    os.chmod(path, 0o770)


def _umount(path: Path) -> None:
    e2e.sh(["umount", str(path)], check=False)


def phase_e8(work: Path, out_root: Path, image: str) -> dict:
    log("E8: regular EVE file output on a 64 KiB tmpfs (ENOSPC)")

    def body(case: Case) -> dict:
        case.tiny_dir.mkdir(parents=True, exist_ok=True)
        _mount_tmpfs(case.tiny_dir, "64k")
        try:
            config = render_config(
                outputs_block(
                    UDS_OUTPUT,
                    file_output(f"{EVE_TINY_C}/eve-full.json"),
                )
            )
            case.write_config(config)
            case.start_server()
            case.start_container()
            log_text = e2e.wait_log(
                case.suricata_log, "output device (regular) initialized", 30,
                "regular EVE output initialization for E8",
            )
            if "output device (unix_stream) initialized" not in log_text:
                raise AssertionError(
                    "E8 needs both outputs; unix_stream initialization is missing")
            eve = case.tiny_dir / "eve-full.json"
            ports = [E8_PORT_BASE + index for index in range(E8_MAX_FILES)]
            placed: list[int] = []
            error_seen = False
            for start in range(0, len(ports), 50):
                batch = ports[start:start + 50]
                case.place_many(batch)
                placed.extend(batch)
                case.wait_uds_ports(placed, 180, "UDS alerts while the EVE file fills")
                if "error while writing to" in e2e.read_text(case.suricata_log):
                    error_seen = True
                    break
            if not error_seen:
                raise AssertionError(
                    "regular EVE output never hit ENOSPC on the 64 KiB tmpfs "
                    f"after {len(placed)} alerts")
            if len(placed) >= len(ports):
                raise AssertionError("no unused port left for the post-ENOSPC alert")

            error_lines = [
                line for line in e2e.read_text(case.suricata_log).splitlines()
                if "error while writing to" in line
            ]
            if not any("No space left on device" in line for line in error_lines):
                raise AssertionError(f"unexpected write error line: {error_lines}")
            statvfs = os.statvfs(case.tiny_dir)
            file_events, invalid, _raw = read_eve(eve)
            stat = eve.stat()
            # Keep the (partial) EVE file as an artifact before the tmpfs is
            # unmounted; close() cannot see it after umount.
            shutil.copyfile(eve, case.out_dir / "eve-eve-full.json")
            if len(file_events) >= len(placed):
                raise AssertionError(
                    "the full tmpfs still accepted every alert; no loss observed")
            if len(invalid) > 1:
                raise AssertionError(
                    f"more than one partial line in the full EVE file: {invalid[:2]}")
            if not e2e.container_running(case.container):
                raise AssertionError("Suricata died when the EVE file hit ENOSPC")

            # A further alert must still reach unix_stream while disk is full.
            extra = ports[len(placed)]
            started = time.monotonic()
            case.place(extra)
            case.wait_uds_ports([extra], 30, "post-ENOSPC alert over unix_stream")
            delivery = time.monotonic() - started
            processed = e2e.processed_count(case.suricata_log)
            stop = case.stop_container()
            final_log = e2e.read_text(
                case.out_dir / f"run{case.run_index}-suricata.log")
            close_errors = re.findall(
                r"There were (\d+) output errors to", final_log)
            if not close_errors:
                raise AssertionError(
                    "suricata.log lacks the output-error summary at shutdown")
            if stop["exit_code"] != 0:
                raise AssertionError(f"unexpected exit code on SIGTERM: {stop}")
            counts = Counter(
                event.get("src_port") for event in case.uds_events()
                if event.get("src_ip") == CLIENT_IP)
            for port in placed + [extra]:
                if counts.get(port) != 1:
                    raise AssertionError(
                        f"UDS count for port {port}: {counts.get(port)} (expected 1)")
            if processed < len(placed) + 1:
                raise AssertionError(
                    f"processed {processed} files, expected at least {len(placed) + 1}")
            return {
                "tmpfs_size": "64k",
                "alerts_placed": len(placed) + 1,
                "file_events_accepted": len(file_events),
                "file_partial_lines": len(invalid),
                "file_bytes": stat.st_size,
                "tmpfs_free_bytes_after": statvfs.f_bavail * statvfs.f_frsize,
                "write_error_lines": error_lines[:5],
                "shutdown_output_errors": int(close_errors[-1]),
                "detection_continued": True,
                "unix_stream_continued": True,
                "uds_events": sum(counts.values()),
                "post_enospc_delivery_seconds": round(delivery, 3),
                "processed_files": processed,
                "stop": stop,
                "note": (
                    "regular-file EVE drops events once the filesystem is full; "
                    "unix_stream keeps delivering and Suricata keeps running"
                ),
            }
        finally:
            _umount(case.tiny_dir)

    return run_case(work, out_root, "e8", image, body)


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------

def main() -> int:
    if os.geteuid() != 0:
        print("run as root (sudo) for bind-mount ownership and the E8 tmpfs",
              file=sys.stderr)
        return 2
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} <work-dir> <image>", file=sys.stderr)
        return 2
    work = Path(sys.argv[1]).resolve()
    image = sys.argv[2]
    if work.exists():
        shutil.rmtree(work)
    out_root = work / "out"
    out_root.mkdir(parents=True)

    results: dict = {
        "image": image,
        "base_config": str(BASE_CONFIG),
        "base_config_sha256": hashlib.sha256(BASE_CONFIG.read_bytes()).hexdigest(),
        "phases": {},
        "errors": [],
    }
    try:
        version = e2e.sh(
            ["docker", "run", "--rm", "--entrypoint", "suricata", image, "-V"],
            check=False,
        )
        results["suricata_version"] = version.stdout.strip()
    except Exception:
        results["suricata_version"] = "unavailable"

    phases = [
        ("E5", phase_e5),
        ("E6", phase_e6),
        ("E7", phase_e7),
        ("E7b", phase_e7_reopen),
        ("E7c", phase_e7_pid1_hup),
        ("E8", phase_e8),
    ]
    failed = False
    for name, func in phases:
        try:
            results["phases"][name] = func(work, out_root, image)
            log(f"{name}: OK")
        except Exception as exc:  # noqa: BLE001 - report and continue for evidence
            failed = True
            results["errors"].append(f"{name}: {type(exc).__name__}: {exc}")
            print(f"[eve-outputs] {name} FAILED", file=sys.stderr)
            traceback.print_exc()
        (work / "measurements.json").write_text(
            json.dumps(results, indent=2, sort_keys=True), encoding="utf-8")

    (work / "measurements.json").write_text(
        json.dumps(results, indent=2, sort_keys=True), encoding="utf-8")
    shutil.copyfile(work / "measurements.json", out_root / "measurements.json")
    log("measurements:\n" + json.dumps(results, indent=2, sort_keys=True))
    if failed:
        print("suricata eve-outputs experiments FAILED", file=sys.stderr)
        return 1
    print("suricata eve-outputs experiments PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
