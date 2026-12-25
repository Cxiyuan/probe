"""In-process mock Kafka stand-in and consumer for contract tests.

No broker, network or platform dependency: fixture NDJSON files are published
into an in-memory partitioned log, then consumed with the same validator used
in CI. Partition selection follows the contract key priority, but the mock
hash is a deterministic stand-in, not Kafka's production partitioner.
"""

from __future__ import annotations

import json
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

from .contract import CONTRACT, Contract
from .validator import ERROR, WARNING, Finding, validate_event

DEFAULT_PARTITIONS = 4


@dataclass
class TopicReport:
    topic: str
    produced: int = 0
    consumed: int = 0
    duplicates: int = 0
    errors: int = 0
    warnings: int = 0
    raw_fallback: int = 0
    event_types: dict[str, int] = field(default_factory=dict)
    partitions: dict[str, int] = field(default_factory=dict)
    findings: list[dict[str, Any]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.errors == 0

    def record(self, finding: Finding, partition: int, offset: int) -> None:
        self.findings.append(
            {
                "partition": partition,
                "offset": offset,
                "code": finding.code,
                "path": finding.path,
                "message": finding.message,
                "severity": finding.severity,
            }
        )
        if finding.severity == ERROR:
            self.errors += 1
        else:
            self.warnings += 1

    def as_dict(self) -> dict[str, Any]:
        return {
            "topic": self.topic,
            "ok": self.ok,
            "produced": self.produced,
            "consumed": self.consumed,
            "duplicates": self.duplicates,
            "errors": self.errors,
            "warnings": self.warnings,
            "raw_fallback": self.raw_fallback,
            "event_types": dict(self.event_types),
            "partitions": dict(self.partitions),
            "findings": list(self.findings),
        }


class MockBroker:
    """In-memory partitioned log; one list per (topic, partition)."""

    def __init__(self, partitions: int = DEFAULT_PARTITIONS) -> None:
        if partitions <= 0:
            raise ValueError("partitions must be positive")
        self.partitions = partitions
        self._log: dict[str, list[list[dict[str, Any]]]] = {}

    def publish(
        self, topic: str, event: Mapping[str, Any], contract: Contract = CONTRACT
    ) -> tuple[int, int]:
        key = contract.partition_key(event)
        partition = zlib.crc32(key.encode("utf-8")) % self.partitions
        self._ensure(topic)
        destination = self._log[topic][partition]
        destination.append(dict(event))
        return partition, len(destination) - 1

    def poll(self, topic: str) -> list[tuple[int, int, dict[str, Any]]]:
        self._ensure(topic)
        messages: list[tuple[int, int, dict[str, Any]]] = []
        for partition, records in enumerate(self._log[topic]):
            for offset, record in enumerate(records):
                messages.append((partition, offset, record))
        return messages

    def topics(self) -> list[str]:
        return sorted(self._log)

    def _ensure(self, topic: str) -> None:
        if topic not in self._log:
            self._log[topic] = [[] for _ in range(self.partitions)]


class MockConsumer:
    """Consume a topic, validate each event and dedupe by probe_id:event_id."""

    def __init__(
        self, broker: MockBroker, contract: Contract = CONTRACT
    ) -> None:
        self.broker = broker
        self.contract = contract
        self._seen: dict[str, dict[str, int]] = {}

    def consume(self, topic: str) -> TopicReport:
        report = TopicReport(topic=topic)
        seen = self._seen.setdefault(topic, {})
        for partition, offset, event in self.broker.poll(topic):
            report.consumed += 1
            partition_key = str(partition)
            report.partitions[partition_key] = report.partitions.get(partition_key, 0) + 1

            event_type = event.get("event_type")
            if isinstance(event_type, str):
                report.event_types[event_type] = report.event_types.get(event_type, 0) + 1

            result = validate_event(event, topic=topic, contract=self.contract)
            if result.raw_fallback:
                report.raw_fallback += 1
            for finding in result.findings:
                report.record(finding, partition, offset)

            dedupe_key = self.contract.dedupe_key(event)
            if dedupe_key in seen:
                report.duplicates += 1
                report.record(
                    Finding(
                        "event.duplicate_id",
                        "event_id",
                        f"duplicate {dedupe_key}; consumer dedupes on probe_id:event_id",
                        WARNING,
                    ),
                    partition,
                    offset,
                )
            else:
                seen[dedupe_key] = offset
        return report


def load_ndjson(path: Path | str) -> list[dict[str, Any]]:
    """Load a fixture topic stream (one JSON object per line)."""
    path = Path(path)
    events: list[dict[str, Any]] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{number}: invalid JSON: {exc}") from exc
        if not isinstance(value, dict):
            raise ValueError(f"{path}:{number}: event must be a JSON object")
        events.append(value)
    return events


def produce_fixture(
    broker: MockBroker,
    topic: str,
    path: Path | str,
    contract: Contract = CONTRACT,
) -> int:
    events = load_ndjson(path)
    for event in events:
        broker.publish(topic, event, contract)
    return len(events)


def consume_topic_dir(
    topics_dir: Path | str,
    *,
    contract: Contract = CONTRACT,
    partitions: int = DEFAULT_PARTITIONS,
) -> list[TopicReport]:
    """Publish and consume every contract topic from ``<topic>.ndjson`` files."""
    topics_dir = Path(topics_dir)
    broker = MockBroker(partitions=partitions)
    consumer = MockConsumer(broker, contract=contract)
    reports: list[TopicReport] = []
    missing: list[str] = []
    for topic in contract.data["topics"]:
        path = topics_dir / f"{topic}.ndjson"
        if not path.is_file():
            missing.append(str(path))
            continue
        produced = produce_fixture(broker, topic, path, contract)
        report = consumer.consume(topic)
        report.produced = produced
        reports.append(report)
    if missing:
        raise FileNotFoundError(
            "missing fixture topic stream(s): " + ", ".join(missing)
        )
    return reports


def reports_ok(reports: Sequence[TopicReport]) -> bool:
    return all(report.ok for report in reports)
