"""probe 特权动作 helper。

BFF（``src/manger``，以 ``probe-ui`` 非 root 运行）不能执行 ``systemctl``、
不能写 ``/xbits/etc``；这些动作只经本进程的固定白名单执行。

本模块只放常量与版本号，实现见 ``protocol`` / ``peer`` / ``actions`` / ``server``。
"""

from __future__ import annotations

__version__ = "0.1.0"

SERVICE_NAME = "probe-helper"
# 与 probe 的 HTTP 契约无关：helper 只认本地帧协议（见 DESIGN.md）。
PROTOCOL = "probe-helper-0.1.0"

__all__ = ["PROTOCOL", "SERVICE_NAME", "__version__"]
