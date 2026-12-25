#!/usr/bin/env bash
# probe Suricata sidecar entrypoint（FEAT-03 / issue #69）。
#
# 职责：
#   1. 启动前校验目录/权限，并执行 `suricata -T --init-errors-fatal`；配置/规则
#      错误或 0 条规则时拒绝启动（绝不静默空跑）。
#   2. 以 `-r <dir> --pcap-file-continuous -l <log-dir>` 消费 probe spool 交接目录。
#      非 root 运行时 Suricata 处于 USER mode，会无视 yaml 的 default-log-dir 并强制
#      改为 "."（只读 rootfs 下不可写 → 启动即退出），因此必须显式传 -l。
#   3. 转发 SIGTERM/SIGINT（优雅停机）与 SIGUSR2（规则重载）到 Suricata 子进程。
#   4. tail suricata.log：把 `Failed to init pcap file ..., skipping` 的文件移入
#      <pcap-dir>/quarantine/ 并写审计，避免坏文件在每个 poll 周期反复失败。
#
# 退出码（可诊断）：
#   0   正常退出（含收到 SIGTERM 后 Suricata 正常退出）
#   2   配置/规则校验失败，或加载规则数 < MIN_RULES
#   3   环境错误（目录缺失/不可写/无法创建 quarantine）
#   4   镜像内找不到 suricata 二进制
#   其它 Suricata 自身退出码原样透传。
#
# 只写 LOG_DIR、RUN_DIR、<PCAP_DIR>/quarantine；兼容只读 rootfs。
set -u

CONFIG="${SURICATA_CONFIG:-/opt/probe-suricata/suricata.yaml}"
PCAP_DIR="${PCAP_DIR:-/xbits/data/spool-ready}"
LOG_DIR="${LOG_DIR:-/var/log/probe-suricata}"
RUN_DIR="${RUN_DIR:-/run/probe}"
SOCKET_PATH="${SURICATA_EVE_SOCKET:-/run/probe/suricata-eve.sock}"
QUARANTINE_DIR="${PCAP_DIR}/quarantine"
QUARANTINE_MAX="${QUARANTINE_MAX:-256}"
MIN_RULES="${MIN_RULES:-1}"
LOG_FILE="${LOG_DIR}/suricata.log"
PREFLIGHT_LOG="${LOG_DIR}/preflight.log"
AUDIT_FILE="${LOG_DIR}/quarantine.log"
PID_FILE="${RUN_DIR}/suricata.pid"

log() {
    printf '%s entrypoint: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2
}

audit() {
    printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >>"${AUDIT_FILE}" 2>/dev/null || true
}

fail() {
    local code="$1"
    shift
    log "ERROR: $*"
    exit "${code}"
}

usage() {
    cat >&2 <<'EOF'
Usage: entrypoint.sh [--check]
  --check   仅执行目录/配置/规则预检；成功退出 0，失败按诊断码退出。
不带参数时启动 Suricata 目录模式并转发信号。
EOF
}

preflight() {
    command -v suricata >/dev/null 2>&1 || fail 4 "suricata binary not found in PATH"
    [ -r "${CONFIG}" ] || fail 2 "config not readable: ${CONFIG}"
    [ -d "${PCAP_DIR}" ] || fail 3 "pcap directory missing: ${PCAP_DIR}"
    [ -r "${PCAP_DIR}" ] && [ -x "${PCAP_DIR}" ] ||
        fail 3 "pcap directory not readable/searchable: ${PCAP_DIR}"

    mkdir -p "${LOG_DIR}" 2>/dev/null || fail 3 "cannot create log directory: ${LOG_DIR}"
    [ -w "${LOG_DIR}" ] || fail 3 "log directory not writable: ${LOG_DIR}"
    mkdir -p "${RUN_DIR}" 2>/dev/null || fail 3 "cannot create run directory: ${RUN_DIR}"
    [ -w "${RUN_DIR}" ] || fail 3 "run directory not writable: ${RUN_DIR}"

    # 失败文件必须能移出 ready/，否则会在每个 poll 周期重放；不能创建就拒绝启动。
    mkdir -p "${QUARANTINE_DIR}" 2>/dev/null ||
        fail 3 "cannot create quarantine directory: ${QUARANTINE_DIR}"
    [ -w "${QUARANTINE_DIR}" ] || fail 3 "quarantine directory not writable: ${QUARANTINE_DIR}"

    : >>"${AUDIT_FILE}" 2>/dev/null || fail 3 "quarantine audit not writable: ${AUDIT_FILE}"
    : >"${LOG_FILE}" 2>/dev/null || fail 3 "log file not writable: ${LOG_FILE}"

    log "preflight: config=${CONFIG} pcap_dir=${PCAP_DIR} socket=${SOCKET_PATH}"

    suricata -T -c "${CONFIG}" --init-errors-fatal -l "${LOG_DIR}" >"${PREFLIGHT_LOG}" 2>&1
    local status=$?
    # 把预检输出透传到容器日志，便于无挂卷时诊断。
    cat "${PREFLIGHT_LOG}" >&2 2>/dev/null || true
    if [ "${status}" -ne 0 ]; then
        if [ -s "${LOG_FILE}" ]; then
            log "suricata.log tail:"
            tail -n 40 "${LOG_FILE}" >&2 2>/dev/null || true
        fi
        fail 2 "suricata config/rule validation failed (exit ${status}); see ${PREFLIGHT_LOG}"
    fi

    local loaded
    loaded="$(grep -Eho '([1-9][0-9]*) rules successfully loaded' \
        "${PREFLIGHT_LOG}" "${LOG_FILE}" 2>/dev/null | head -n 1 | awk '{print $1}')"
    if [ -z "${loaded}" ]; then
        # 0 条规则时 Suricata 的 "No rules loaded" 属 Config 级别（默认被 info 过滤），
        # 因此以“未匹配到正数规则计数”作为空检测引擎的判据。
        fail 2 "no rules loaded from ${CONFIG}; refusing to start an empty detection engine"
    fi
    if [ "${loaded}" -lt "${MIN_RULES}" ]; then
        fail 2 "loaded rule count (${loaded}) is below MIN_RULES=${MIN_RULES}; config=${CONFIG}"
    fi
    log "preflight OK: ${loaded} rule(s) loaded (MIN_RULES=${MIN_RULES})"
}

prune_quarantine() {
    local count excess
    count="$(find "${QUARANTINE_DIR}" -mindepth 1 -maxdepth 1 -type f 2>/dev/null | wc -l | tr -d ' ')"
    if [ "${count}" -le "${QUARANTINE_MAX}" ]; then
        return 0
    fi
    excess=$((count - QUARANTINE_MAX))
    find "${QUARANTINE_DIR}" -mindepth 1 -maxdepth 1 -type f -printf '%T@ %p\n' 2>/dev/null |
        sort -n | head -n "${excess}" | cut -d' ' -f2- |
        while IFS= read -r old; do
            if rm -f -- "${old}" 2>/dev/null; then
                audit "quarantine_pruned path=${old}"
            fi
        done
}

quarantine_file() {
    local path="$1"
    if [ ! -e "${path}" ]; then
        # Suricata 已重试/其它路径已移走；不是错误。
        audit "quarantine_skip path=${path} reason=already_absent"
        return 0
    fi
    local base dest
    base="$(basename -- "${path}")"
    dest="${QUARANTINE_DIR}/${base}"
    if [ -e "${dest}" ]; then
        dest="${dest}.$(date -u +%s%N)"
    fi
    if mv -f -- "${path}" "${dest}" 2>/dev/null; then
        audit "quarantine path=${path} dest=${dest} reason=suricata_init_failed"
        log "quarantined failed pcap: ${path} -> ${dest}"
        prune_quarantine
    else
        audit "quarantine_failed path=${path} reason=move_failed"
        log "ERROR: cannot quarantine failed pcap: ${path}"
    fi
}

handle_failure_line() {
    local path="$1"
    case "${path}" in
        "${PCAP_DIR}"/*) quarantine_file "${path}" ;;
        *) audit "quarantine_ignored path=${path} reason=outside_pcap_dir" ;;
    esac
}

# tail --pid：Suricata 退出后 watcher 自动结束（GNU coreutils，AlmaLinux 9）。
# 从文件开头跟随（-n +1）：预检之后、watcher 启动之前写入的失败行（例如启动扫描
# 立刻遇到的坏 pcap）也必须被处理；预检 `-T` 不读取 pcap，不会产生误报。
watcher() {
    local pid="$1"
    tail -n +1 -F --pid="${pid}" "${LOG_FILE}" 2>/dev/null |
        while IFS= read -r line; do
            case "${line}" in
                *"Failed to init pcap file "*", skipping"*)
                    local path="${line#*Failed to init pcap file }"
                    path="${path%%, skipping*}"
                    handle_failure_line "${path}"
                    ;;
                *"rule reload complete"*)
                    log "suricata rule reload complete"
                    ;;
            esac
        done
}

run() {
    local sur_pid=""
    local watcher_pid=""

    on_term() {
        log "received SIGTERM/SIGINT; forwarding to suricata"
        if [ -n "${sur_pid}" ]; then
            kill -TERM "${sur_pid}" 2>/dev/null || true
        fi
    }
    on_usr2() {
        if [ -n "${sur_pid}" ]; then
            log "received SIGUSR2; forwarding rule reload"
            kill -USR2 "${sur_pid}" 2>/dev/null || true
        else
            log "received SIGUSR2 before suricata start; ignored"
        fi
    }
    trap on_term TERM INT
    trap on_usr2 USR2

    rm -f -- "${PID_FILE}" 2>/dev/null || true
    suricata -c "${CONFIG}" -r "${PCAP_DIR}" --pcap-file-continuous -l "${LOG_DIR}" \
        --init-errors-fatal --pidfile "${PID_FILE}" &
    sur_pid=$!
    log "started: pid=${sur_pid} pcap_dir=${PCAP_DIR} config=${CONFIG}"

    watcher "${sur_pid}" &
    watcher_pid=$!

    local status=0
    while true; do
        wait "${sur_pid}"
        status=$?
        if kill -0 "${sur_pid}" 2>/dev/null; then
            # wait 被 trap 提前打断，Suricata 仍在运行。
            continue
        fi
        break
    done

    kill "${watcher_pid}" 2>/dev/null || true
    wait "${watcher_pid}" 2>/dev/null || true
    rm -f -- "${PID_FILE}" 2>/dev/null || true
    log "suricata exited status=${status}"
    exit "${status}"
}

main() {
    case "${1:-}" in
        --check)
            preflight
            log "preflight OK (--check)"
            exit 0
            ;;
        --help | -h)
            usage
            exit 0
            ;;
        "")
            preflight
            run
            ;;
        *)
            usage
            fail 2 "unknown argument: $1"
            ;;
    esac
}

main "$@"
