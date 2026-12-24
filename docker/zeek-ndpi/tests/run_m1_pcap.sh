#!/bin/sh
set -eu

script_dir="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
out="$(mktemp -d)"
trap 'rm -rf "${out}"' EXIT

python3 "${script_dir}/make_m1_pcap.py" "${out}/m1.pcap"
cd "${out}"

zeek -C -r m1.pcap /opt/zeek-ndpi/scripts/main.zeek

test -s conn.log

python3 - <<'PY'
import sys

FIELDS = ["ndpi_master", "ndpi_app", "ndpi_category", "ndpi_confidence", "ndpi_guessed"]
EXPECTED = {
    40001: ("TLS", "Google"),   # TLS 1.2, SNI www.google.com
    40002: ("TLS", "Cloudflare"),  # TLS 1.3, SNI www.cloudflare.com
    40003: (None, "HTTP"),      # HTTP/1.1 request and response
    40004: (None, "DNS"),       # DNS query and response over UDP
}

fields = None
rows = []
with open("conn.log", encoding="utf-8") as log:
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
    raise SystemExit(f"conn.log missing nDPI fields {missing}; fields={fields}")

by_client_port = {}
for row in rows:
    try:
        by_client_port[int(row["id.orig_p"])] = row
    except (KeyError, ValueError):
        continue

for port, (expected_master, expected_app) in EXPECTED.items():
    row = by_client_port.get(port)
    if row is None:
        raise SystemExit(f"no conn.log row for client port {port}; rows={rows}")

    values = {field: row.get(field, "-") for field in FIELDS}
    print(f"conn.log client_port={port} {values}")

    if expected_master is not None and values["ndpi_master"] != expected_master:
        raise SystemExit(
            f"client port {port}: ndpi_master={values['ndpi_master']!r}, "
            f"expected {expected_master!r}"
        )
    if values["ndpi_app"] != expected_app:
        raise SystemExit(
            f"client port {port}: ndpi_app={values['ndpi_app']!r}, "
            f"expected {expected_app!r}"
        )
    if values["ndpi_category"] in ("-", "", "Unspecified"):
        raise SystemExit(f"client port {port}: missing nDPI category: {values}")
    if values["ndpi_confidence"] in ("-", "", "Unknown"):
        raise SystemExit(f"client port {port}: missing nDPI confidence: {values}")
    if values["ndpi_guessed"] != "F":
        raise SystemExit(f"client port {port}: nDPI result was guessed: {values}")

if len(rows) != len(EXPECTED):
    raise SystemExit(f"expected {len(EXPECTED)} connections, got {len(rows)}: {rows}")

print("NDPI::Zeek M1 pcap assertions passed")
PY
