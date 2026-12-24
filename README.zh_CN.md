# Kite

[English](README.md) | [简体中文](README.zh_CN.md)

[![Zig 0.17.0+](https://img.shields.io/badge/Zig-0.17.0%2B-f7a41d?logo=zig&logoColor=white)](https://ziglang.org/)
[![zio v0.20.1](https://img.shields.io/badge/zio-v0.20.1-2563eb)](https://github.com/lalinsky/zio)
[![tls v0.1.2](https://img.shields.io/badge/tls-v0.1.2-0ea5e9)](https://github.com/dacheng-zig/tls)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)

面向 **Zig 0.17+** 的生产级异步 **HTTP/1.1、Server-Sent Events（SSE）与 WebSocket 客户端**，构建于 [`lalinsky/zio`](https://github.com/lalinsky/zio)（`v0.20.1`）与 [`dacheng-zig/tls`](https://github.com/dacheng-zig/tls)（`v0.1.2`）之上，零系统 C 依赖。主打**可控连接池、协程栈安全、显式所有权与可组合中间件**。

---

## 为什么选择 Kite？

相比在 Zig 0.17 中直接使用 `std.http.Client`：

- **开箱即用的高频 API**：`client.get` / `postJson` 自动处理重定向、透明解压与响应体上限，无需手动准备缓冲区。
- **协程栈安全**：Socket、TLS 与隧道缓冲统一分配在单块固定堆内存中（不占协程栈）；解压与 WebSocket 压缩缓冲按需在堆上分配。
- **生产级连接池**：按 Origin 限制并发并支持可取消排队、LIFO 复用 / LRU 驱逐、连接存活上限，以及幂等请求遇失效连接自动重试一次。
- **可组合的 `Transport` 抽象**：测试时可无缝替换为离线 `MockTransport`，或在不动 `Client` 的前提下叠加缓存、重试与熔断中间件。

---

## 快速开始

### 环境要求

- **Zig `0.17.0+`**（`minimum_zig_version = "0.17.0"`）
- **零系统 C 依赖**（`lalinsky/zio v0.20.1` + `dacheng-zig/tls v0.1.2`）

### 1. 引入 `zio` 与 Kite

```bash
zig fetch --save https://github.com/lalinsky/zio/archive/refs/tags/v0.20.1.tar.gz
zig fetch --save https://github.com/dacheng-zig/kite/archive/refs/tags/0.3.0.tar.gz
```

在 `build.zig` 中接入两个模块：

```zig
const zio_dep = b.dependency("zio", .{ .target = target, .optimize = optimize });
const kite_dep = b.dependency("kite", .{ .target = target, .optimize = optimize });

exe.root_module.addImport("zio", zio_dep.module("zio"));
exe.root_module.addImport("kite", kite_dep.module("kite"));
```

> 将 `zio` 对齐至 `v0.20.1` 且仅传 `{ .target, .optimize }`，Zig 构建缓存会自动去重为同一模块。如需自定义 `zio` fork，可用 `kite_dep.module("kite").addImport("zio", zio_dep.module("zio"));` 覆写。

### 2. 最小 HTTPS 请求

```zig
const std = @import("std");
const zio = @import("zio");
const kite = @import("kite");

pub fn main(init: std.process.Init) !void {
    const rt = try zio.Runtime.init(init.gpa, .{});
    defer rt.deinit();

    var client = kite.Client.init(init.gpa, rt.io(), .{});
    defer client.deinit();
    // 可选：try client.initDefaultProxies(init.environ_map);

    var res = try client.get("https://example.com");
    defer res.deinit();

    std.debug.print("{d} {s} ({d} bytes)\n", .{
        kite.statusCode(res.status),
        res.reason,
        res.body.len,
    });
}
```

---

## 核心能力一览

| 能力域 | 核心支持 |
| --- | --- |
| **HTTP/1.1 协议** | RFC 9110/9112 定界、chunked trailers、`1xx` / `Expect: 100-continue`、防走私校验、`fetch()` 与流式 `open()` |
| **HTTPS 与安全** | TLS 1.2/1.3（`dacheng-zig/tls`）、按需加载系统根证书、自定义 PEM 与 mTLS、ALPN、Happy Eyeballs、DNS 解析后 IP 过滤（防 SSRF） |
| **连接池与超时** | 单 Origin 并发限流与可取消排队、空闲/存活过期、可选 `startReaper()`、分层建连/读头/总耗时/读空闲超时 |
| **中间件（`Transport`）** | `CacheTransport`（RFC 9111 + `304`）、`RetryTransport`（`Retry-After` + `RetryBudget`）、`CircuitBreakerTransport`、`MockTransport` |
| **流式长连接** | WHATWG SSE（`kite.sse`，支持 POST、自动重连与 `204` 终止）与 RFC 6455/7692 WebSocket（`kite.ws`，含 `permessage-deflate`） |
| **网络与扩展** | `CookieJar`（RFC 6265 + JSON 持久化）、`multipart`（`Builder` / `StreamWriter`）、HTTP/HTTPS/SOCKS5(h) 代理、UDS、`Trace` 观测 |

---

## 常见用法

### JSON 请求与 Bearer 鉴权

```zig
const auth = try kite.Client.bearerAuthValue(gpa, token);
defer gpa.free(auth);

var res = try client.postJson(
    "https://api.example.com/items",
    .{ .name = "kite", .count = 3 },
    &.{.{ .name = "Authorization", .value = auth }},
);
defer res.deinit();

var parsed = try res.json(MyDto, gpa, .{});
defer parsed.deinit();
```

### 中间件组合（`Cache` → `Retry` → `CircuitBreaker` → `Pool`）

```zig
var pool = kite.Pool.init(gpa, rt.io(), .{});
defer pool.deinit();
var cb = kite.CircuitBreakerTransport.init(gpa, pool.transport(), .{});
defer cb.deinit();
var retry = kite.RetryTransport.init(cb.transport(), .{ .max_retries = 3 });
var cache = kite.CacheTransport.init(gpa, retry.transport(), .{});
defer cache.deinit();

var client = kite.Client.initWithTransportAndPool(gpa, rt.io(), cache.transport(), &pool, .{});
defer client.deinit();
```

### Server-Sent Events（SSE）

```zig
var stream = try kite.sse.connect(&client, .{
    .url = "https://api.example.com/events",
    .auto_reconnect = true,
});
defer stream.deinit();

while (try stream.next()) |ev| {
    std.debug.print("id={s} event={s} data={s}\n", .{ ev.id, ev.event, ev.data });
}
```

### 全双工 WebSocket（RFC 6455 / 7692）

```zig
var conn = try kite.ws.connectWithClient(&client, .{
    .url = "wss://echo.example.com/ws",
    .subprotocols = &.{"echo.v1"},
    .enable_compression = true,
});
defer conn.deinit();

try conn.sendText("Hello WebSocket!");
if (try conn.readMessage()) |msg| switch (msg) {
    .text => |text| std.debug.print("text: {s}\n", .{text}),
    .binary => |data| std.debug.print("binary: {d} bytes\n", .{data.len}),
    .pong, .close => {},
};
try conn.close(.normal, "done");
```

---

## 默认边界、平台与已知限制

- **安全默认值**：建连 `5s` / 读头 `10s` / 总超时 `30s`，响应体上限 `16 MiB`，重定向 `10` 跳，单 Origin `16` 并发，空闲池 `64` 连接（空闲 `60s` / 存活 `300s`）。详见 [docs/guide.zh_CN.md](docs/guide.zh_CN.md#51-默认配置)。
- **平台支持**：在 Linux（`ubuntu-latest`）与 macOS（`macos-latest`）CI 持续测试；Unix Domain Socket（`http+unix://`、`ws+unix://`）为 POSIX 专属。
- **已知限制与非目标**：
  - **仅支持 HTTP/1.1**：暂不实现 HTTP/2 与 HTTP/3（已接入 TLS ALPN 协商）。
  - **TLS 会话复用**：跨重连的 0-RTT / session ticket 复用尚未接入 `Pool`。
  - **响应解压**：不支持 Brotli（`br`）；默认启用 `gzip`/`deflate`，`zstd` 需显式设置 `enable_zstd = true`（避免 8.125 MiB 窗口分配）。
  - **公共后缀列表**：`CookieJar` 内置常见多级后缀；如需完整 Mozilla PSL 请配置 `CookieJar.Limits.public_suffix`。
- **版本约定**：遵循 [Semantic Versioning](https://semver.org/)（`0.x` 次版本可能包含公开 API 精简调整）。

---

## 文档与示例

### 文档导航

| 文档 | 适用读者 |
| --- | --- |
| [使用指南](docs/guide.zh_CN.md) | 应用开发者：请求模式、默认配置表、TLS/代理/UDS、中间件组合、SSE/WS 用法与超时避坑 |
| [内部架构与工程不变量](docs/architecture.zh_CN.md) | 维护者与贡献者：模块分层、工程不变量、内存/栈布局、`zio`/`tls` 并发约束与测试纪律 |

### 可运行示例

| 示例 | 运行命令 | 核心内容 |
| --- | --- | --- |
| [examples/get.zig](examples/get.zig) | `zig build example-get -- [url]` | 最小 HTTPS GET、TLS 校验与透明 gzip 解压 |
| [examples/json_api.zig](examples/json_api.zig) | `zig build example-json -- [url]` | `postJson`、`Response.json`、Bearer 鉴权、表单/查询编码 |
| [examples/upload.zig](examples/upload.zig) | `zig build example-upload -- [url]` | 流式 chunked 上传（`open` + `receiveHead`） |
| [examples/middleware.zig](examples/middleware.zig) | `zig build example-middleware` | 叠加 `Cache` + `Retry` + `CircuitBreaker`（离线） |
| [examples/sse.zig](examples/sse.zig) | `zig build example-sse` | SSE 流式消费、`Last-Event-ID` 重连与 `204` 终止（离线） |
| [examples/websocket.zig](examples/websocket.zig) | `zig build example-websocket` | 全双工 WebSocket、`permessage-deflate` 与分片发送（离线） |

<details>
<summary>更多示例（其余 8 个；运行 <code>zig build examples</code> 编译全部 14 个）</summary>

| 示例 | 运行命令 | 核心内容 |
| --- | --- | --- |
| [examples/stream.zig](examples/stream.zig) | `zig build example-stream -- [url]` | 常量内存流式下载（`open` + 4 KiB 固定缓冲） |
| [examples/multipart.zig](examples/multipart.zig) | `zig build example-multipart -- [url]` | RFC 7578 `multipart/form-data` 字段与二进制文件上传 |
| [examples/concurrent.zig](examples/concurrent.zig) | `zig build example-concurrent -- [url]` | `zio.Group` 并发请求、单 Origin 限流与连接池统计 |
| [examples/custom_transport.zig](examples/custom_transport.zig) | `zig build example-transport -- [url]` | 自定义 `Transport` 装饰器、`CheckRedirect` 与单请求超时 |
| [examples/retry_and_trace.zig](examples/retry_and_trace.zig) | `zig build example-retry` | `RetryTransport`（`503`/`429` + `Retry-After`）+ `Trace` 耗时（离线） |
| [examples/cookies.zig](examples/cookies.zig) | `zig build example-cookies` | RFC 6265 `CookieJar` 登录重定向会话与 `Max-Age=0` 登出（离线） |
| [examples/proxy.zig](examples/proxy.zig) | `zig build example-proxy` | HTTP 正向代理 + SOCKS5h 代理（认证与远端 DNS，离线） |
| [examples/unix_socket.zig](examples/unix_socket.zig) | `zig build example-uds` | 通过 `http+unix://` 与 `unix_socket_path` 访问 UDS（离线，POSIX） |

</details>

---

## 开发与测试命令

离线测试套件覆盖 Sans-IO 解析器、`std.testing.fuzz` 与 48 协程并发压测，Debug 与 ReleaseSafe 模式下均保持零内存泄漏：

```bash
zig fmt --check build.zig build.zig.zon rig.zon src/ examples/  # 检查 Zig 与 ZON 源码格式
zig build test --summary all                            # 运行单元、fuzz 与集成测试（Debug）
zig build test -Doptimize=ReleaseSafe --summary all     # 在 ReleaseSafe 模式下运行完整测试套件
zig build examples                                      # 编译全部 14 个示例程序
```

---

## 致谢

基于 [`lalinsky/zio`](https://github.com/lalinsky/zio) 与 [`dacheng-zig/tls`](https://github.com/dacheng-zig/tls) 构建。

---

## 许可证

MIT — Copyright (c) 2026 Dacheng Gao. 详见 [LICENSE](LICENSE)。
