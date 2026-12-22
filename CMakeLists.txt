cmake_minimum_required(VERSION 3.16)
project(probe_interface VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS ON)

option(PROBE_WERROR "Treat compiler warnings as errors" ON)
option(PROBE_BUILD_TESTS "Build unit/integration tests" ON)

add_library(probe_warnings INTERFACE)
target_compile_options(probe_warnings INTERFACE -Wall -Wextra -Wpedantic -Wshadow)
if(PROBE_WERROR)
    target_compile_options(probe_warnings INTERFACE -Werror)
endif()

find_package(SQLite3 REQUIRED)
find_package(Threads REQUIRED)

# v1.0.1：glibc 保持动态；libstdc++/libgcc/sqlite3 静态链入，降低运行环境要求。
find_file(PROBE_SQLITE3_STATIC_LIBRARY
    NAMES libsqlite3.a
    PATHS "/usr/lib/${CMAKE_LIBRARY_ARCHITECTURE}" /usr/lib /usr/local/lib
)
if(NOT PROBE_SQLITE3_STATIC_LIBRARY)
    message(FATAL_ERROR "libsqlite3.a not found; install libsqlite3-dev (static runtime required)")
endif()
message(STATUS "static sqlite3: ${PROBE_SQLITE3_STATIC_LIBRARY}")

enable_testing()

add_subdirectory(src/framework)

# 功能模块由 功能模块 bot 实现；目录齐备后自动开启主程序与模块测试的链接。
file(GLOB_RECURSE PROBE_MODULE_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/src/modules/*.cpp")
if(PROBE_MODULE_SOURCES)
    add_library(probe_modules STATIC ${PROBE_MODULE_SOURCES})
    target_link_libraries(probe_modules PUBLIC probe_framework probe_warnings)
    target_include_directories(probe_modules
        PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src/framework/include)
endif()

set(PROBE_REQUIRED_MODULES capture filter store dispatch api stats)
set(PROBE_ALL_MODULES_PRESENT TRUE)
foreach(module_name IN LISTS PROBE_REQUIRED_MODULES)
    if(NOT IS_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/src/modules/${module_name}")
        set(PROBE_ALL_MODULES_PRESENT FALSE)
        message(STATUS "module not present yet: src/modules/${module_name}")
    endif()
endforeach()

add_library(probe_main_obj OBJECT src/framework/src/main.cpp)
target_link_libraries(probe_main_obj PRIVATE probe_framework probe_warnings)

if(PROBE_ALL_MODULES_PRESENT AND TARGET probe_modules)
    add_executable(probe-interface $<TARGET_OBJECTS:probe_main_obj>)
    target_link_libraries(probe-interface
        PRIVATE probe_framework probe_modules probe_warnings Threads::Threads)
    # 只静态 libstdc++/libgcc；glibc 保持动态，避免全静态 glibc 的 dlopen/getaddrinfo 坑。
    # -no-pie 兼容 Ubuntu 的 libsqlite3.a（非 PIC 归档）；产物仍是动态链接 glibc 的 ELF。
    target_link_options(probe-interface PRIVATE -static-libstdc++ -static-libgcc -no-pie)
    message(STATUS "probe-interface executable enabled")
else()
    message(STATUS
        "probe-interface executable deferred: all six src/modules/<name> directories are required")
endif()

if(PROBE_BUILD_TESTS)
    file(GLOB PROBE_TEST_SOURCES CONFIGURE_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/*/*_test.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/*_test.cpp")
    foreach(test_source IN LISTS PROBE_TEST_SOURCES)
        get_filename_component(test_name "${test_source}" NAME_WE)
        get_filename_component(test_dir "${test_source}" DIRECTORY)
        get_filename_component(test_dir_name "${test_dir}" NAME)
        set(test_target "${test_dir_name}_${test_name}")
        if(NOT TARGET ${test_target})
            add_executable(${test_target} "${test_source}")
            target_link_libraries(${test_target} PRIVATE probe_framework probe_warnings)
            # 与 libsqlite3.a（非 PIC 归档）一起链接，避免 PIE 重定位错误。
            target_link_options(${test_target} PRIVATE -no-pie)
            if(TARGET probe_modules)
                target_link_libraries(${test_target} PRIVATE probe_modules)
            endif()
            add_test(NAME ${test_target} COMMAND ${test_target})
        endif()
    endforeach()
endif()
