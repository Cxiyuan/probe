# syntax=docker/dockerfile:1

# Zeek 9.0.2 + nDPI 6.0 built as a Zeek C++ plugin.
# The probe data plane is unchanged; the plugin only observes packets Zeek already
# receives and writes per-connection nDPI results into conn.log when a connection
# is removed.
#
# It also builds the SPK-01 PROBE_UDS log writer (writer-plugin/) so the
# production sidecar can ship conn/http/dns/ssl/files records to
# probe-connector over a Unix domain socket instead of stdout/files.

ARG ZEEK_IMAGE=zeek/zeek:9.0.2@sha256:72ce114e08861889004732ca3f65744eb9b5b6ac69940e9633c58a496eb0f320
ARG NDPI_VERSION=6.0
ARG NDPI_COMMIT=1a5293396337f9a72dfee1fa070b2c4b0a0a3aaf

# Build nDPI on the same base image as the runtime to keep glibc/ABI aligned.
FROM ${ZEEK_IMAGE} AS ndpi-build

ARG NDPI_VERSION
ARG NDPI_COMMIT

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        autoconf \
        autoconf-archive \
        automake \
        ca-certificates \
        g++ \
        git \
        libpcap-dev \
        libtool \
        make \
        pkg-config \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 --branch "${NDPI_VERSION}" https://github.com/ntop/nDPI.git /src/ndpi \
    && test "$(git -C /src/ndpi rev-parse HEAD)" = "${NDPI_COMMIT}"

WORKDIR /src/ndpi

RUN ./autogen.sh \
    && ./configure --with-only-libndpi --prefix=/opt/ndpi \
    && make -j"$(nproc)" \
    && make install

FROM ${ZEEK_IMAGE} AS plugin-build

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        cmake \
        cppzmq-dev \
        libmaxminddb-dev \
        libnode-dev \
        libpcap-dev \
        libssl-dev \
        libuv1-dev \
        pkg-config \
        python3-dev \
        zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ndpi-build /opt/ndpi /opt/ndpi
COPY plugin/ /src/plugin/

WORKDIR /src/plugin

RUN zeek-config --version \
    && zeek-config --cmake_dir \
    && cmake -S . -B build \
        -DCMAKE_BUILD_TYPE=Release \
        -DNDPI_ROOT=/opt/ndpi \
    && cmake --build build --parallel "$(nproc)" --target NDPI_Zeek

# SPK-01 writer: separate Zeek plugin directory so the nDPI plugin build,
# activation and M1 regression stay unchanged. Derives from plugin-build to
# reuse the Zeek toolchain and apt dependencies.
FROM plugin-build AS writer-build

COPY writer-plugin/ /src/writer-plugin/

RUN cmake -S /src/writer-plugin -B /src/writer-plugin/build \
        -DCMAKE_BUILD_TYPE=Release \
    && cmake --build /src/writer-plugin/build --parallel "$(nproc)" \
        --target PROBE_UDSWriter

FROM plugin-build AS plugin-tidy

RUN apt-get update \
    && apt-get install -y --no-install-recommends clang-tidy \
    && rm -rf /var/lib/apt/lists/*

RUN cmake -S . -B build-tidy \
        -DCMAKE_BUILD_TYPE=Debug \
        -DNDPI_ROOT=/opt/ndpi \
        -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
    && cmake --build build-tidy --parallel "$(nproc)" --target NDPI_Zeek \
    && clang-tidy --version \
    && clang-tidy -p build-tidy --warnings-as-errors='*' \
        src/Plugin.cc src/NdpiTap.cc

FROM plugin-build AS plugin-sanitize-build

RUN cmake -S . -B build-sanitize \
        -DCMAKE_BUILD_TYPE=Debug \
        -DNDPI_ROOT=/opt/ndpi \
        -DNDPI_ZEEK_SANITIZE=ON \
    && cmake --build build-sanitize --parallel "$(nproc)" --target NDPI_Zeek

FROM plugin-sanitize-build AS plugin-sanitizer

COPY scripts/ /opt/zeek-ndpi/scripts/
COPY tests/ /opt/zeek-ndpi/tests/

RUN chmod 0755 /opt/zeek-ndpi/tests/run_m1_pcap.sh \
        /opt/zeek-ndpi/tests/run_plugin_sanitizer.sh \
    && mkdir -p /var/log/zeek

ENV ZEEK_PLUGIN_PATH=/src/plugin/build-sanitize
ENV ZEEK_PLUGIN_ACTIVATE=NDPI::Zeek
ENV LD_LIBRARY_PATH=/opt/ndpi/lib

WORKDIR /var/log/zeek

ENTRYPOINT ["/opt/zeek-ndpi/tests/run_plugin_sanitizer.sh"]

FROM ${ZEEK_IMAGE} AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        ethtool \
        iproute2 \
        python3-minimal \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ndpi-build /opt/ndpi/lib/libndpi.so* /usr/local/lib/
RUN ldconfig

COPY --from=ndpi-build /src/ndpi/COPYING /usr/share/licenses/ndpi/COPYING
COPY --from=ndpi-build /src/ndpi/README.license.md /usr/share/licenses/ndpi/README.license.md

COPY --from=plugin-build /src/plugin/build/lib/ /opt/zeek-ndpi/plugin/lib/
COPY --from=plugin-build /src/plugin/build/__zeek_plugin__ /opt/zeek-ndpi/plugin/__zeek_plugin__
COPY --from=writer-build /src/writer-plugin/build/lib/ /opt/zeek-probe-writer/plugin/lib/
COPY --from=writer-build /src/writer-plugin/build/__zeek_plugin__ /opt/zeek-probe-writer/plugin/__zeek_plugin__
COPY scripts/ /opt/zeek-ndpi/scripts/
COPY tests/ /opt/zeek-ndpi/tests/
COPY entrypoint.sh /usr/local/bin/zeek-ndpi-entrypoint

RUN chmod 0755 /usr/local/bin/zeek-ndpi-entrypoint /opt/zeek-ndpi/tests/run_m1_pcap.sh \
    && mkdir -p /var/log/zeek

ENV ZEEK_PLUGIN_PATH=/opt/zeek-ndpi/plugin:/opt/zeek-probe-writer/plugin
ENV ZEEK_PLUGIN_ACTIVATE=NDPI::Zeek,PROBE::UDSWriter

WORKDIR /var/log/zeek

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
    CMD pgrep -x zeek >/dev/null || exit 1

STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/zeek-ndpi-entrypoint"]
