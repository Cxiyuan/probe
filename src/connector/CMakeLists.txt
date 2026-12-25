# FEAT-04 WP5: probe-connector 独立进程（Zeek/Suricata UDS -> mock Kafka）。
#
# 复用 probe_framework 的公共头（types/logger）与 third_party（nlohmann/json、cpp-httplib）。
# connector 不链接任何 src/modules；数据面协议按 src/egress/zeek-writer/DESIGN.md。

add_library(probe_connector STATIC
    src/app.cpp
    src/audit.cpp
    src/config.cpp
    src/envelope.cpp
    src/event_queue.cpp
    src/frames.cpp
    src/health.cpp
    src/health_server.cpp
    src/ingest.cpp
    src/inputs.cpp
    src/logger.cpp
    src/metrics.cpp
    src/producer.cpp
    src/publisher.cpp
    src/status.cpp
    src/text.cpp
    src/time_util.cpp
    src/ulid.cpp
    src/unix_socket.cpp
)

target_include_directories(probe_connector
    PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_link_libraries(probe_connector
    PUBLIC probe_framework probe_warnings Threads::Threads
)

add_executable(probe-connector src/main.cpp)
target_link_libraries(probe-connector PRIVATE probe_connector)
# 固定输出到顶层构建目录（与 build/probe 一致），Dockerfile/CI 按该路径取二进制。
set_target_properties(probe-connector PROPERTIES
    OUTPUT_NAME probe-connector
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
)

if(PROBE_BUILD_TESTS)
    add_subdirectory(tests)
endif()
