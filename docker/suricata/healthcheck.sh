#!/bin/sh
# probe Suricata sidecar healthcheck（FEAT-03）。
#
# 只验证“部署可验证”的部分：entrypoint 写出的 Suricata pidfile 存在且进程存活。
# 不伪造 EVE/告警健康：connector 连接与告警计数由 connector/FEAT-06 侧定义。
set -eu

RUN_DIR="${RUN_DIR:-/run/probe}"
PID_FILE="${RUN_DIR}/suricata.pid"

[ -s "${PID_FILE}" ] || exit 1
pid="$(cat "${PID_FILE}" 2>/dev/null || true)"
case "${pid}" in
    '' | *[!0-9]*) exit 1 ;;
esac
kill -0 "${pid}" 2>/dev/null
