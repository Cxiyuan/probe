"""Shared helpers and mapping expectations for the contract tests."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, Iterator, Mapping

RAW_FIXTURES = {
    "conn": ("raw/zeek/conn.json", "events/conn.json"),
    "dns": ("raw/zeek/dns.json", "events/dns.json"),
    "http": ("raw/zeek/http.json", "events/http.json"),
    "ssl": ("raw/zeek/ssl.json", "events/ssl.json"),
    "files": ("raw/zeek/files.json", "events/files.json"),
    "alert": ("raw/suricata/alert.json", "events/alert.json"),
}

FALLBACK_CASE = ("conn", "raw/zeek/conn-missing-id.json", "events/fallback-raw.json")

# Source leaf paths intentionally preserved under the OCSF unmapped object.
EXPECTED_UNMAPPED = {
    "conn": {"history", "missed_bytes"},
    "dns": {"qclass", "qclass_name", "rejected"},
    "http": {"trans_depth", "status_msg"},
    "ssl": {"curve", "resumed", "established"},
    "files": {"source", "depth", "analyzers", "seen_bytes"},
    "alert": {"proto", "alert.gid"},
}

# Source leaf paths the mapper consumes into the envelope/OCSF/probe fields.
EXPECTED_MAPPED = {
    "conn": {
        "ts",
        "uid",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "proto",
        "duration",
        "orig_bytes",
        "resp_bytes",
        "orig_pkts",
        "resp_pkts",
        "community_id",
    },
    "dns": {
        "ts",
        "uid",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "proto",
        "trans_id",
        "query",
        "qtype",
        "qtype_name",
        "rcode",
        "rcode_name",
        "answers",
        "TTLs",
        "community_id",
    },
    "http": {
        "ts",
        "uid",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "proto",
        "method",
        "host",
        "uri",
        "referrer",
        "user_agent",
        "request_body_len",
        "response_body_len",
        "status_code",
        "resp_mime_types",
        "community_id",
    },
    "ssl": {
        "ts",
        "uid",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "version",
        "cipher",
        "server_name",
        "subject",
        "issuer",
        "validation_status",
        "ja3",
        "ja3s",
        "community_id",
    },
    "files": {
        "ts",
        "fuid",
        "uid",
        "tx_hosts",
        "rx_hosts",
        "conn_uids",
        "mime_type",
        "filename",
        "total_bytes",
        "md5",
        "sha1",
        "sha256",
        "community_id",
    },
    "alert": {
        "timestamp",
        "flow_id",
        "event_type",
        "src_ip",
        "src_port",
        "dest_ip",
        "dest_port",
        "community_id",
        "alert.action",
        "alert.signature_id",
        "alert.rev",
        "alert.signature",
        "alert.category",
        "alert.severity",
    },
}


def load_json(path: Path | str) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def flatten(value: Mapping[str, Any], prefix: str = "") -> Iterator[tuple[str, Any]]:
    for key, item in value.items():
        path = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(item, Mapping):
            yield from flatten(item, path)
        else:
            yield path, item


def set_path(document: Any, path: str, value: Any) -> None:
    parts = path.split(".")
    current = document
    for part in parts[:-1]:
        current = current[part]
    current[parts[-1]] = value


def remove_path(document: Any, path: str) -> None:
    parts = path.split(".")
    current = document
    for part in parts[:-1]:
        current = current[part]
    del current[parts[-1]]


def apply_case(base_event: Mapping[str, Any], case: Mapping[str, Any]) -> dict[str, Any]:
    event = copy.deepcopy(dict(base_event))
    for path in case.get("remove", []):
        remove_path(event, path)
    for path, value in case.get("set", {}).items():
        set_path(event, path, copy.deepcopy(value))
    return event
