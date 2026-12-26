#!/bin/sh
set -eu

iface="${ZEEK_IFACE:-zeek-in}"
attempts="${ZEEK_IFACE_WAIT_ATTEMPTS:-120}"

i=0
while [ ! -e "/sys/class/net/${iface}" ]; do
    i=$((i + 1))
    if [ "${i}" -ge "${attempts}" ]; then
        echo "zeek-ndpi: interface ${iface} did not appear after ${attempts} attempts" >&2
        exit 1
    fi
    sleep 0.5
done

# Capture on the veth peer: offloads must be off or Zeek sees checksum errors.
if command -v ethtool >/dev/null 2>&1; then
    if ! ethtool -K "${iface}" gro off gso off tso off lro off 2>/dev/null; then
        echo "zeek-ndpi: warning: could not disable offloads on ${iface}" >&2
    fi
fi

if command -v ip >/dev/null 2>&1; then
    ip link set dev "${iface}" up 2>/dev/null || true
fi

# SPK-01: route conn/http/dns/ssl/files to probe-connector over its UDS.
# Set ZEEK_PROBE_WRITER_SCRIPT to a site script (which may @load and redef the
# bundled one) or to an empty string to keep the previous ASCII-log behavior.
writer_script="${ZEEK_PROBE_WRITER_SCRIPT-/opt/zeek-ndpi/scripts/probe-writer.zeek}"

# The writer defaults are /run/probe/zeek-log.sock and
# /run/probe/egress/connector-state.json. Make the directory available so a
# stock deployment does not need an extra volume just to start; the connector
# still owns the socket and the state file. Best effort: a read-only /run or a
# non-root user without write access must not stop Zeek from starting.
if [ -n "${writer_script}" ] && [ -z "${ZEEK_PROBE_SKIP_MKDIR:-}" ]; then
    if ! mkdir -p /run/probe/egress 2>/dev/null; then
        echo "zeek-ndpi: warning: cannot create /run/probe/egress; set ZEEK_PROBE_WRITER_SCRIPT or mount the connector directory" >&2
    fi
fi

if [ -n "${writer_script}" ]; then
    exec zeek -i "${iface}" "$@" /opt/zeek-ndpi/scripts/main.zeek "${writer_script}"
fi

exec zeek -i "${iface}" "$@" /opt/zeek-ndpi/scripts/main.zeek
