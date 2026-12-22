add_library(probe_framework STATIC
    src/app.cpp
    src/config.cpp
    src/logger.cpp
    src/network_system.cpp
    src/rule_service.cpp
    src/veth_mtu.cpp
)

target_include_directories(probe_framework
    PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include ${SQLite3_INCLUDE_DIRS}
)

# 第三方单头文件库按 SYSTEM 处理，避免其内部代码触发项目警告。
target_include_directories(probe_framework
    SYSTEM PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/third_party
)

target_link_libraries(probe_framework
    PUBLIC probe_warnings ${PROBE_SQLITE3_STATIC_LIBRARY} Threads::Threads ${CMAKE_DL_LIBS}
)

target_compile_definitions(probe_framework
    PUBLIC PROBE_VERSION="${PROJECT_VERSION}"
)

if(PROBE_BUILD_TESTS)
    add_subdirectory(tests)
endif()
