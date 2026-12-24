cmake_minimum_required(VERSION 3.20 FATAL_ERROR)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON CACHE BOOL
    "Write compile_commands.json for static analysis" FORCE)

find_program(ZEEK_CONFIG zeek-config REQUIRED)
execute_process(
    COMMAND ${ZEEK_CONFIG} --cmake_dir
    OUTPUT_STRIP_TRAILING_WHITESPACE
    OUTPUT_VARIABLE zeek_cmake_dir
    COMMAND_ERROR_IS_FATAL ANY)
list(PREPEND CMAKE_MODULE_PATH "${zeek_cmake_dir}")

project(ndpi-zeek-plugin LANGUAGES CXX)

include(ZeekPlugin)

option(NDPI_ZEEK_SANITIZE "Build the Zeek nDPI plugin with ASan+UBSan" OFF)

set(NDPI_ROOT "/opt/ndpi" CACHE PATH "nDPI install prefix")
find_path(NDPI_INCLUDE_DIR ndpi_api.h
    HINTS "${NDPI_ROOT}/include/ndpi" "${NDPI_ROOT}/include"
    REQUIRED)
find_library(NDPI_LIBRARY ndpi
    HINTS "${NDPI_ROOT}/lib" "${NDPI_ROOT}/lib64"
    REQUIRED)

zeek_add_plugin(
    NDPI
    Zeek
    INCLUDE_DIRS "${NDPI_INCLUDE_DIR}"
    DEPENDENCIES "${NDPI_LIBRARY}"
    SOURCES
        src/Plugin.cc
        src/NdpiTap.cc)

if(NDPI_ZEEK_SANITIZE)
    target_compile_options(NDPI_Zeek PRIVATE
        -fsanitize=address,undefined
        -fno-sanitize-recover=all
        -fno-omit-frame-pointer
        -g
        -O1)
    target_link_options(NDPI_Zeek PRIVATE -fsanitize=address,undefined)
endif()
