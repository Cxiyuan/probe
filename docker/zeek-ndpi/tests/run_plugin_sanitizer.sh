#!/bin/sh
set -eu

# Zeek itself is not linked with ASan, so preload the runtime before the
# plugin is loaded. Leak detection is disabled because Zeek owns long-lived
# process state that is deliberately released by the runtime shutdown path.
asan_runtime=""
for candidate in \
    "$(gcc -print-file-name=libasan.so)" \
    "$(gcc -print-file-name=libasan.so.8)" \
    "$(gcc -print-file-name=libasan.so.6)"
do
    if [ -f "${candidate}" ]; then
        asan_runtime="${candidate}"
        break
    fi
done

if [ -z "${asan_runtime}" ]; then
    echo "libasan runtime was not found" >&2
    exit 1
fi

export ZEEK_ASAN_RUNTIME="${asan_runtime}"
export ASAN_OPTIONS="detect_leaks=0:halt_on_error=1:abort_on_error=1:strict_string_checks=1:check_initialization_order=1"
export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"

exec "$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)/run_m1_pcap.sh"
