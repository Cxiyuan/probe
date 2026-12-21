# Vendored third-party single-header libraries

供 `src/modules/api/`（HTTP + JSON）等模块使用。仅允许新增单头文件库；新增或升级
必须在本文件记录版本、来源与 SHA-256，并经产品负责确认。

| 库 | 版本 | 文件 | 上游 | 许可证 |
| --- | --- | --- | --- | --- |
| nlohmann/json | v3.12.0 | `nlohmann/json.hpp` | https://github.com/nlohmann/json | MIT（`nlohmann/LICENSE.MIT`） |
| cpp-httplib | v0.72.0 | `httplib.h` | https://github.com/yhirose/cpp-httplib | MIT（`LICENSE.httplib`） |

获取方式（发布资产 / 仓库原始文件，均为官方地址）：

```
https://raw.githubusercontent.com/nlohmann/json/v3.12.0/single_include/nlohmann/json.hpp
https://raw.githubusercontent.com/nlohmann/json/v3.12.0/LICENSE.MIT
https://raw.githubusercontent.com/yhirose/cpp-httplib/v0.72.0/httplib.h
https://raw.githubusercontent.com/yhirose/cpp-httplib/v0.72.0/LICENSE
```

SHA-256（2026-12-21 拉取）：

```
aaf127c04cb31c406e5b04a63f1ae89369fccde6d8fa7cdda1ed4f32dfc5de63  nlohmann/json.hpp
f80415b523826eba32ce12cbcea998e90b0af70074216335baa1b61c677e5ed6  httplib.h
```

编译期只以 include 路径暴露，不修改上游文件内容；如需补丁，必须升级版本而不是改文件。
