cmake_minimum_required(VERSION 3.20 FATAL_ERROR)

find_program(ZEEK_CONFIG zeek-config REQUIRED)
execute_process(
    COMMAND ${ZEEK_CONFIG} --cmake_dir
    OUTPUT_STRIP_TRAILING_WHITESPACE
    OUTPUT_VARIABLE zeek_cmake_dir
    COMMAND_ERROR_IS_FATAL ANY)
list(PREPEND CMAKE_MODULE_PATH "${zeek_cmake_dir}")

project(ndpi-zeek-plugin LANGUAGES CXX)

include(ZeekPlugin)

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
