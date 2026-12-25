# probe Suricata sidecar 镜像（FEAT-03 / issue #69）。
#
# 固定输入（禁止浮动 tag）：
#   - base: jasonish/suricata 8.0.8，manifest-list digest 见 versions.env；
#   - Suricata 源码 commit / tarball sha256 见 versions.env（官方镜像 provenance）；
#   - ET Open 规则：只 vendor sid 2049400，来源整包 sha256 见 versions.env。
#
# 运行契约：
#   - 非 root（uid/gid 10001，与 probe-connector 的 ops 一致）；
#   - 兼容 --read-only + --network none；只写 /var/log/probe-suricata、/run/probe、
#     <PCAP_DIR>/quarantine（三者由部署挂载）；
#   - 只消费 probe spool 交接目录，只输出 alert-only EVE 到
#     /run/probe/suricata-eve.sock（connector 默认路径）。
ARG BASE_IMAGE=jasonish/suricata:8.0.8@sha256:d5a3a1785299ab40918d465e54fedf8e3afeeedba76bb64b0cc74dbc20bda2c3
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.title="probe-suricata" \
      org.opencontainers.image.description="Suricata 8.0.8 IDS sidecar for probe pcap spool handoff (alert-only EVE over unix_stream)" \
      org.opencontainers.image.version="8.0.8" \
      org.opencontainers.image.revision="89d2ac5e371873c32c8acbd7a02170a99c39bb0c" \
      org.opencontainers.image.source="https://github.com/Cxiyuan/probe" \
      org.opencontainers.image.licenses="GPL-2.0-only AND BSD-3-Clause"

# 固定 uid/gid：probe spool handoff 默认 handoff_gid=10001。
RUN set -eux; \
    getent group 10001 >/dev/null 2>&1 || groupadd --gid 10001 probe; \
    getent passwd 10001 >/dev/null 2>&1 || \
        useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent \
                --shell /sbin/nologin probe; \
    install -d -m 0750 -o 10001 -g 10001 /opt/probe-suricata/rules; \
    install -d -m 0750 -o 10001 -g 10001 /var/log/probe-suricata; \
    install -d -m 0770 -o 10001 -g 10001 /run/probe; \
    install -m 0644 /etc/suricata/classification.config /opt/probe-suricata/classification.config; \
    install -m 0644 /etc/suricata/reference.config /opt/probe-suricata/reference.config; \
    suricata -V

COPY docker/suricata/suricata.yaml /opt/probe-suricata/suricata.yaml
COPY docker/suricata/threshold.config /opt/probe-suricata/threshold.config
COPY docker/suricata/rules/probe.rules /opt/probe-suricata/rules/probe.rules
COPY docker/suricata/rules/ET-OPEN-LICENSE /opt/probe-suricata/rules/ET-OPEN-LICENSE
COPY docker/suricata/entrypoint.sh /opt/probe-suricata/entrypoint.sh
COPY docker/suricata/healthcheck.sh /opt/probe-suricata/healthcheck.sh

RUN set -eux; \
    chmod 0755 /opt/probe-suricata/entrypoint.sh /opt/probe-suricata/healthcheck.sh; \
    chown -R 10001:10001 /opt/probe-suricata

ENV PCAP_DIR=/xbits/data/spool-ready \
    SURICATA_CONFIG=/opt/probe-suricata/suricata.yaml \
    LOG_DIR=/var/log/probe-suricata \
    RUN_DIR=/run/probe \
    SURICATA_EVE_SOCKET=/run/probe/suricata-eve.sock

USER 10001:10001

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/opt/probe-suricata/healthcheck.sh"]

ENTRYPOINT ["/opt/probe-suricata/entrypoint.sh"]
# 基镜像 CMD 为空；显式清空，避免基镜像升级后把默认参数传给本 entrypoint。
CMD []
