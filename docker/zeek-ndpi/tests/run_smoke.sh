#!/bin/sh
set -eu

script_dir="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
out="$(mktemp -d)"
trap 'rm -rf "${out}"' EXIT

python3 "${script_dir}/make_smoke_pcap.py" "${out}/smoke.pcap"
cd "${out}"

zeek -C -r smoke.pcap /opt/zeek-ndpi/scripts/main.zeek

test -s conn.log

python3 - <<'PY'
fields = None
rows = []
with open("conn.log", encoding="utf-8") as log:
    for line in log:
        if line.startswith("#fields"):
            fields = line.rstrip("\n").split("\t")[1:]
        elif line.startswith("#"):
            continue
        else:
            rows.append(line.rstrip("\n").split("\t"))

if fields is None or "ndpi_m0_packets" not in fields:
    raise SystemExit(f"missing ndpi_m0_packets in conn.log fields: {fields}")

index = fields.index("ndpi_m0_packets")
values = [int(row[index]) for row in rows if row[index] != "-"]
if not values or max(values) < 1:
    raise SystemExit(f"unexpected ndpi_m0_packets values: {values}")

print(f"conn.log ndpi_m0_packets={values}")
PY
