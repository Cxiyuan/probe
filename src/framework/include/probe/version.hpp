#pragma once

// 对外版本号由构建注入（CMake 通过 PUBLIC PROBE_VERSION 定义传入）。
// 未注入时的唯一回退只在本头文件；main 与模块必须包含本头，不得各自
// #ifndef 兜底，否则 --version 与 /api/v1/health.version 可能漂移。
#ifndef PROBE_VERSION
#define PROBE_VERSION "0.0.0-dev"
#endif
