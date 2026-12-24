#!/usr/bin/env python3
"""Assert the nDPI columns written by the Zeek M1 regression capture."""

import sys

FIELDS = [
    "ndpi_master",
    "ndpi_app",
    "ndpi_category",
    "ndpi_confidence",
    "ndpi_guessed",
]

CASES = {
    40001: {"master": "TLS", "app": "Google"},
    40002: {"master": "TLS", "app": "Cloudflare"},
    40003: {"app": "HTTP"},
    40004: {"app": "DNS"},
    41001: {"master": "TLS", "app": "Google"},
    41002: {"master": "TLS", "app": "Cloudflare"},
    41003: {"master": "Unknown", "app": "TLS"},
    41004: {
        "master": "Unknown",
        "app": "SMBv23",
        "category": "System",
        "confidence": "Match by port",
        "guessed": "T",
    },
    41005: {"master": "Unknown", "app": "DTLS"},
    41006: {"app": "QUIC"},
    41007: {
        "master": "Unknown",
        "app": "TLS",
        "confidence": "Match by port",
        "guessed": "T",
    },
    41008: {"app": "HTTP"},
    41009: {"app": "DNS"},
    41010: {"app": "HTTP"},
    41011: {"master": "TLS", "app": "Google"},
    41012: {
        "master": "Unknown",
        "app": "Unknown",
        "category": "Unspecified",
        "confidence": "Unknown",
        "guessed": "F",
    },
    41013: {"app": "HTTP"},
}


def read_rows(path):
    fields = None
    rows = []
    with open(path, encoding="utf-8") as log:
        for line in log:
            line = line.rstrip("\n")
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
            elif line.startswith("#"):
                continue
            elif line:
                rows.append(dict(zip(fields, line.split("\t"))))
    if fields is None:
        raise SystemExit("conn.log has no #fields line")

    missing = [field for field in FIELDS if field not in fields]
    if missing:
        raise SystemExit(
            f"conn.log missing nDPI fields {missing}; fields={fields}"
        )
    return rows


def validate(rows):
    errors = []
    by_client_port = {}
    for row in rows:
        try:
            port = int(row["id.orig_p"])
        except (KeyError, ValueError):
            continue
        if port in by_client_port:
            raise SystemExit(f"duplicate conn.log row for client port {port}")
        by_client_port[port] = row

    expected_ports = set(CASES)
    actual_ports = set(by_client_port)
    if actual_ports != expected_ports:
        missing = sorted(expected_ports - actual_ports)
        extra = sorted(actual_ports - expected_ports)
        raise SystemExit(
            f"unexpected connection set: missing={missing} extra={extra}"
        )

    for port, expected in CASES.items():
        row = by_client_port[port]
        values = {field: row.get(field, "-") for field in FIELDS}
        print(f"conn.log client_port={port} {values}")

        for field in ("master", "app", "category", "confidence", "guessed"):
            if field in expected and values[f"ndpi_{field}"] != expected[field]:
                errors.append(
                    f"client port {port}: ndpi_{field}="
                    f"{values[f'ndpi_{field}']!r}, expected {expected[field]!r}"
                )

        expected_category = expected.get("category", "classified")
        if (
            expected_category != "Unspecified"
            and values["ndpi_category"] in ("-", "", "Unspecified")
        ):
            errors.append(f"client port {port}: missing nDPI category")

        expected_confidence = expected.get("confidence", "classified")
        if (
            expected_confidence != "Unknown"
            and values["ndpi_confidence"] in ("-", "", "Unknown")
        ):
            errors.append(f"client port {port}: missing nDPI confidence")

        expected_guessed = expected.get("guessed", "F")
        if values["ndpi_guessed"] != expected_guessed:
            errors.append(
                f"client port {port}: ndpi_guessed="
                f"{values['ndpi_guessed']!r}, expected {expected_guessed!r}"
            )

    if errors:
        raise SystemExit("\n".join(errors))


def main(path):
    rows = read_rows(path)
    if len(rows) != len(CASES):
        raise SystemExit(f"expected {len(CASES)} connections, got {len(rows)}")
    validate(rows)
    print("NDPI::Zeek M1 pcap assertions passed")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "conn.log")
