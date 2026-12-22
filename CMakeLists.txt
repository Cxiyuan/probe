cmake_minimum_required(VERSION 3.16)
project(probe_interface VERSION 0.1.0 LANGUAGES CXX)

# 对外版本字符串：release workflow 用 -DPROBE_VERSION_OVERRIDE=<tag> 注入；
# 本地/普通 push 无 tag 时回退为 0.0.0-dev+<12 位 short sha>。
set(PROBE_VERSION_OVERRIDE "" CACHE STRING "Override version reported by --version and /api/v1/health")
if(PROBE_VERSION_OVERRIDE)
    set(PROBE_VERSION "${PROBE_VERSION_OVERRIDE}")
else()
    set(PROBE_VERSION "0.0.0-dev")
    find_package(Git QUIET)
    if(Git_FOUND)
        execute_process(
            COMMAND "${GIT_EXECUTABLE}" rev-parse --short=12 HEAD
            WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
            OUTPUT_VARIABLE PROBE_GIT_SHA
            OUTPUT_STRIP_TRAILING_WHITESPACE
            ERROR_QUIET
        )
        if(PROBE_GIT_SHA)
            set(PROBE_VERSION "0.0.0-dev+${PROBE_GIT_SHA}")
        endif()
    endif()
endif()
message(STATUS "probe version: ${PROBE_VERSION}")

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
            if(TARGET probe_modules)
                target_link_libraries(${test_target} PRIVATE probe_modules)
            endif()
            add_test(NAME ${test_target} COMMAND ${test_target})
        endif()
    endforeach()
endif()
