#!/bin/sh
set -eu

script_dir="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
out="$(mktemp -d)"
trap 'rm -rf "${out}"' EXIT

python3 "${script_dir}/make_m1_pcap.py" "${out}"

run_zeek() {
    if [ -n "${ZEEK_ASAN_RUNTIME:-}" ]; then
        LD_PRELOAD="${ZEEK_ASAN_RUNTIME}" zeek "$@"
    else
        zeek "$@"
    fi
}

mkdir "${out}/empty"
cd "${out}/empty"
run_zeek -C -r ../empty.pcap /opt/zeek-ndpi/scripts/main.zeek \
    >zeek.log 2>&1 || {
    status=$?
    cat zeek.log
    exit "${status}"
}
cat zeek.log
grep -Fq 'NDPI::Zeek plugin loaded' zeek.log

mkdir "${out}/m1"
cd "${out}/m1"
run_zeek -C -r ../m1.pcap /opt/zeek-ndpi/scripts/main.zeek \
    >zeek.log 2>&1 || {
    status=$?
    cat zeek.log
    exit "${status}"
}
cat zeek.log
test -s conn.log
grep -Fq 'NDPI::Zeek plugin loaded' zeek.log

if grep -Eiq 'AddressSanitizer|runtime error:|fatal error|internal error' zeek.log; then
    echo "Zeek reported a fatal runtime error" >&2
    exit 1
fi

python3 "${script_dir}/check_m1_pcap.py" conn.log
