# probe-connector 运行镜像（FEAT-04 WP5）。
# 目标架构固定 linux/amd64；由 CI 的 connector-image job 构建/启动/健康检查。

FROM ubuntu:24.04 AS build

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        cmake \
        g++ \
        git \
        libsqlite3-dev \
        make \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

RUN cmake -S . -B build \
        -DCMAKE_BUILD_TYPE=RelWithDebInfo \
        -DPROBE_WERROR=ON \
        -DPROBE_BUILD_TESTS=OFF \
    && cmake --build build --target probe-connector --parallel "$(nproc)" \
    && strip build/probe-connector

FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bash \
        ca-certificates \
        libsqlite3-0 \
        libstdc++6 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 ops \
    && useradd --system --uid 10001 --gid ops \
        --home-dir /var/lib/probe-connector --shell /bin/false ops \
    && mkdir -p \
        /xbits/etc \
        /xbits/data/mock-kafka \
        /run/probe/egress \
        /var/lib/probe-connector \
    && chown -R ops:ops /xbits /run/probe /var/lib/probe-connector

COPY --from=build /src/build/probe-connector /usr/local/bin/probe-connector

USER ops
EXPOSE 8788

# 健康端点只监听回环；容器内用 bash /dev/tcp 检查，不引入 curl。
HEALTHCHECK --interval=2s --timeout=2s --start-period=5s --retries=15 \
    CMD bash -c 'exec 3<>/dev/tcp/127.0.0.1/8788 && printf "GET /healthz HTTP/1.0\r\n\r\n" >&3 && grep -q "200 OK" <&3'

ENTRYPOINT ["/usr/local/bin/probe-connector"]
