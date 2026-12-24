"""probe-ui 管理后台（BFF）。

与 probe 同机部署，只服务本机单探针。所有特权动作不在本进程内实现。
"""

from __future__ import annotations

__version__ = "0.1.0"
PHASE = "P0"
# 与 probe 的 HTTP 契约版本解耦：BFF 契约由 openapi.json 定义。
CONTRACT = "ui-bff-0.1.0"
SERVICE_NAME = "probe-ui"
