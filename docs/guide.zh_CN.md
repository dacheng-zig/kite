# Kite 使用指南

[English](guide.md) | [简体中文](guide.zh_CN.md)

面向在 CLI 工具、后端服务或 API 客户端中接入 `kite` 的 Zig 开发者。涵盖安装配置、常见请求模式、连接池与超时治理、中间件组合、SSE 与 WebSocket，以及离线测试方法。

> **适用版本**：Zig `0.17.0+` · `zio v0.20.1` · `dacheng-zig/tls v0.1.2`
>
> 如需参与 `kite` 维护或了解内部实现约束，请阅读 [内部架构与工程不变量](architecture.zh_CN.md)。

---

## 1. 快速上手

### 安装与接入

拉取 `zio` 与 `kite`：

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

> 将 `zio` 对齐至 `v0.20.1` 且仅传 `{ .target, .optimize }`，Zig 会自动去重为同一模块。如需自定义 `zio` 版本或 fork，可用 `kite_dep.module("kite").addImport("zio", zio_dep.module("zio"));` 覆写。

### 最小请求

```zig
const std = @import("std");
const zio = @import("zio");
const kite = @import("kite");

pub fn main(init: std.process.Init) !void {
    const rt = try zio.Runtime.init(init.gpa, .{});
    defer rt.deinit();

    var client = kite.Client.init(init.gpa, rt.io(), .{});
    defer client.deinit();

    var res = try client.get("https://example.com");
    defer res.deinit();

    std.debug.print("{d} {s} ({d} bytes)\n", .{
        kite.statusCode(res.status),
        res.reason,
        res.body.len,
    });
}
```

### 生命周期规则

- **在应用或服务生命周期内复用同一个 `Client`。** `Client` 持有连接池与共享 `CaStore`，为每个请求新建 `Client` 会丧失连接复用并反复触发根证书加载与 TLS 握手。
- **先释放活跃流，再销毁 `Client`。** 必须在所有活跃的 `PendingRequest` 与 `StreamResponse` 均已调用 `deinit()` 之后，再调用 `client.deinit()`。

---

## 2. 常见请求模式

### 2.1 选择 `fetch()` 还是 `open()`

| 场景 | 选用 API | 行为与约束 |
| --- | --- | --- |
| 常规接口调用（JSON / 表单 / 中小响应） | `client.fetch(opts)` / `get` / `postJson` / `postForm` | 自动跟随重定向、透明解压、按 `default_max_body_bytes`（默认 16 MiB）防 OOM，并在返回前归还连接。**拒绝流式请求体**（`.stream_fixed` 与 `.stream_chunked` 返回 `error.UnsupportedBodyMode`）。 |
| 大文件下载 / 流式上传 / 逐行读取 | `client.open(opts)` → `PendingRequest` → `StreamResponse` | 双向常量内存流式收发。`req.receiveHead()` 会自动终结并冲刷请求体，再将连接租约移交给 `StreamResponse`；`stream.deinit()` 在响应体完整读完时归还连接，未读完则自动销毁，避免污染连接池。 |

```zig
// 流式 chunked 上传 + 逐行读取响应
var req = try client.open(.{
    .method = .POST,
    .url = "https://api.example.com/ingest",
    .body = .stream_chunked,
    .read_idle_timeout = .fromSeconds(15),
});
defer req.deinit();

try req.writer().writeAll("chunk-1\n");
try req.writer().writeAll("chunk-2\n");

var stream = try req.receiveHead();
defer stream.deinit();

while (try stream.reader().takeDelimiter('\n')) |line| {
    std.debug.print("row: {s}\n", .{line});
}
```

### 2.2 JSON、表单、鉴权与请求头生命周期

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

- `Client.basicAuthValue(gpa, user, pass)` 拒绝用户名中的 `:`，并在退出时清零中间明文缓冲。
- `Client.bearerAuthValue(gpa, token)` 拒绝空 token 及空白、控制字符。
- **借用切片失效提醒**：`Headers` 的任何写操作（`append`、`set`、`removeAll`、`removeAt`）都可能扩容或原地压缩内部缓冲，**导致先前借出的切片失效**；跨修改保留值时请显式拷贝。

### 2.3 Multipart 上传

- **内存构造（`kite.multipart.Builder`）**：适合中小文件。依次调用 `addField` / `addFile`，再通过 `finish()` 得到 `Form`，将其 `contentTypeHeader()` 与字节体直接传给 `fetch()`。
- **常量内存流式上传（`kite.multipart.StreamWriter`）**：适合大文件。先用 `kite.multipart.Boundary.generate(io)` 生成边界并把对应的 `Content-Type` 头传给 `client.open(.{ .body = .stream_chunked, ... })`，再用 `kite.multipart.StreamWriter.init(req.writer(), boundary)` 包装写入端，调用 `writeFileFromReader` 与 `finish()` 后进入 `req.receiveHead()`。

### 2.4 Cookie 会话

```zig
var jar = kite.CookieJar.init(gpa);
defer jar.deinit();

var client = kite.Client.init(gpa, rt.io(), .{ .cookie_jar = &jar });
defer client.deinit();
```

- 按 RFC 6265 自动匹配域名、路径与 `Secure` 属性，跨源重定向自动脱敏，防止会话 Cookie 泄露给第三方主机。
- 内置常见多级公共后缀保护；如需完整 Mozilla PSL，可通过 `CookieJar.initWithLimits()` 配置 `CookieJar.Limits.public_suffix`。
- 支持通过 `exportJsonAlloc()` 与 `importJson()` 持久化会话。

### 2.5 TLS、自定义 CA、mTLS 与 SSRF 防护

```zig
var ca: kite.CaStore = .init;
defer ca.deinit(gpa);
try ca.addCertsFromPem(gpa, rt.io(), custom_ca_pem);
// 或从文件一次性加载（原子校验，不受后续文件删除或轮换影响）：
// try ca.addCertsFromFile(gpa, rt.io(), "/etc/ssl/corp-ca.pem");

var client = kite.Client.init(gpa, rt.io(), .{
    .pool = .{
        .tls = .{
            .verification = .{ .custom_ca = &ca }, // 如需合并系统根证书与自定义 CA，改用 .{ .system = &ca }
            .auth = &client_cert_key_pair,         // 可选 mTLS 客户端证书与私钥
            .alpn_protocols = &.{"http/1.1"},
        },
        .address_filter = kite.Connection.blockPrivateAddresses(), // 拦截私网、回环与元数据 IP，防 SSRF / DNS 重绑定
    },
});
defer client.deinit();
```

`TlsConfig.Verification` 支持五种校验模式：

- `.{ .system = &ca }`（`Pool.Config.tls == null` 时的默认行为）：首次握手时惰性加载系统根证书，同时保留此前加入 `ca` 的自定义 CA。
- `.{ .custom_ca = &ca }`：仅信任 `ca` 中的证书并校验主机名，不扫描系统根证书。
- `.{ .verify_ca = &ca }`：校验 CA 证书链但不校验主机名（适用于私有 CA 或缺少 IP SAN 的 IP 端点）。
- `.self_signed` / `.no_verification`：仅限开发与测试环境。

> **代理场景下的 SSRF 边界**：`address_filter` 会校验直连目标的 DNS 解析结果、显式 IP 目标以及本地解析的 `socks5://` 目标；当域名经 HTTP/HTTPS 代理或 `socks5h://`（远端 DNS）转发时，解析发生在代理侧，须在代理端同步实施 SSRF 策略。

### 2.6 代理与 Unix Domain Socket

- **显式加载环境变量代理**（`http_proxy` / `https_proxy` / `all_proxy` / `no_proxy`，小写优先）：

  ```zig
  try client.initDefaultProxies(init.environ_map);
  ```

- **通过代码动态配置**（须在无活跃请求时调用，否则返回 `error.PoolBusy`）：

  ```zig
  try client.setProxy("socks5h://alice:secret@127.0.0.1:1080");
  // 或按协议分流：
  // try client.setHttpProxy("http://proxy.internal:8080");
  // try client.setHttpsProxy("https://secure-proxy.internal:8443");
  // try client.setNoProxy("localhost,127.0.0.0/8,*.internal");
  ```

- **Unix Domain Socket（仅 POSIX）**：支持 URL 路由（`http+unix://%2Fvar%2Frun%2Fdocker.sock/version`），也支持通过 `Pool.Config.unix_socket_path = "/var/run/docker.sock"` 固定绑定本地套接字，同时保留常规 `http://localhost/...` URL 与自定义 `Host` 头。来自 `http://` / `https://` 的重定向若指向 `http+unix://` 会被直接拦截（`error.UnixSocketRedirectBlocked`）。

---

## 3. 中间件组合（`Transport` 装饰器）

所有内置治理中间件均实现 `kite.Transport`，推荐按以下顺序从外到内叠加：

```text
Client -> CacheTransport -> RetryTransport -> CircuitBreakerTransport -> Pool
```

```zig
var pool = kite.Pool.init(gpa, rt.io(), .{});
defer pool.deinit();

var cb = kite.CircuitBreakerTransport.init(gpa, pool.transport(), .{
    .failure_threshold = 5,
    .open_duration = .fromSeconds(30),
});
defer cb.deinit();

var retry = kite.RetryTransport.init(cb.transport(), .{
    .max_retries = 3,
    .initial_backoff = .fromMilliseconds(100),
});

var cache = kite.CacheTransport.init(gpa, retry.transport(), .{});
defer cache.deinit();

// 传入 &pool，确保 setProxy*、initDefaultProxies 与 ws.openWithClient 仍可正常工作
var client = kite.Client.initWithTransportAndPool(gpa, rt.io(), cache.transport(), &pool, .{});
defer client.deinit();
```

### 关键行为约定

- **`CacheTransport`**：默认同时旁路携带 `Cookie` 与 `Authorization` 的请求，防止跨身份命中匿名缓存或泄露 `ETag` 等校验器；仅在单身份私有客户端场景下开启 `cache_cookie_requests = true` 或 `cache_authorized_requests = true`。
- **`RetryTransport`**：默认仅重试幂等方法且请求体可重放的请求；遇到 `error.CircuitOpen`、取消或本地校验错误立即停止，并退还 `RetryBudget` 令牌。
- **`CircuitBreakerTransport`**：按 `Origin` 独立计数；本地客户端错误与 `error.Canceled` 不计为上游故障；`on_state_change` 在锁外触发，回调内可安全调用 `cb.stateFor(origin)`。注意当熔断器位于 `RetryTransport` 内侧时，单次请求的每次重试都会独立计入熔断失败次数。

---

## 4. 流式长连接：SSE 与 WebSocket

### 4.1 Server-Sent Events（`kite.sse`）

- **`kite.sse.connect(&client, opts)`**：便捷入口；遇到非 `200`/`204` 或非 `text/event-stream` 响应直接返回 `error.UnexpectedStatus` / `error.InvalidContentType`。
- **`kite.sse.open(&client, opts)`**：全控入口；返回 `.stream` 或存活的 `.response: Client.StreamResponse`，便于读取 `401`/`429` 错误响应体，或兼容 MCP Streamable HTTP 回退到 `application/json` 的场景。
- **借用事件视图**：`stream.next()` 返回的 `Event` 借用内部缓冲，在下一次 `next()` 或 `deinit()` 后失效；跨迭代保留需调用 `ev.dupe(gpa)`。
- **服务端主动终结**：收到 `204 No Content` 时，`next()` 返回 `null` 且绝不触发自动重连。

### 4.2 WebSocket（`kite.ws`）

- **优先复用已有 `Client`**：使用 `ws.connectWithClient(&client, opts)` 或 `ws.openWithClient(&client, opts)`，可自动继承 `CaStore`、代理、`AddressFilter`、`CookieJar` 与超时配置（若在 `opts` 中显式指定了代理，则不会继承 `Client` 的 `no_proxy` 规则）。
- **全双工并发安全**：允许单协程在 `readMessage()` 阻塞读帧的同时，多协程并发调用 `sendText`、`sendBinary`、`ping` 或 `close`。
- **借用消息视图**：`readMessage()` 返回借用视图 `Message`；若消息内容需跨越下一次读取，请调用 `msg.dupe(gpa)`。
- **优雅关闭循环**：主动调用 `conn.close(.normal, "bye")` 后连接进入半关闭态，`conn.isClosed()` 会保持 `false` 直到收到对端 `Close` 帧，因此可以用 `while (!conn.isClosed())` 安全排空在途消息。
- **压缩扩展**：设置 `enable_compression = true` 按需协商 RFC 7692 `permessage-deflate`（`sendFragmented` 始终发送未压缩帧 `RSV1=0`）。

---

## 5. 默认配置、超时与测试速查

### 5.1 默认配置

| 配置项 | 默认值 | 说明 |
| --- | --- | --- |
| `Client.Config.connect_timeout` | `5s` | 单次建连超时（含 DNS、TCP、TLS 与代理握手） |
| `Client.Config.response_header_timeout` | `10s` | 等待响应头超时 |
| `Client.Config.default_timeout` | `30s` | `fetch()` 总超时（含全部重定向与完整读体） |
| `Client.Config.read_idle_timeout` | `.none` | 流式读体时的单次读空闲超时（防 Slowloris） |
| `Client.Config.max_redirects` | `10` | 最大自动重定向跳数（`0` 禁用重定向） |
| `Client.Config.default_max_body_bytes` | `16 MiB` | `fetch()` 默认响应体缓冲上限（`null` 表示不限） |
| `Client.Config.auto_decompress` / `enable_zstd` | `true` / `false` | 默认自动解压 `gzip`/`deflate`；`zstd` 按需开启 |
| `Client.Config.user_agent` | `kite/<version>` | 调用方未指定时自动附加（`null` 表示不发送） |
| `Pool.Config.max_conns_per_origin` | `16` | 单 Origin 最大并发在途连接数（`0` 表示不限） |
| `Pool.Config.max_idle_conns` / `max_idle_conns_per_origin` | `64` / `8` | 全局与单 Origin 空闲池上限（`0` 关闭连接池） |
| `Pool.Config.max_idle_time` / `max_conn_lifetime` | `60s` / `300s` | 空闲过期时间 / 单连接最大存活时间（降低 DNS 轮换影响） |
| `Pool.Config.max_replay_body_bytes` | `64 KiB` | 复用连接触发 1 次幂等重放时的请求体缓冲上限 |
| `Pool.Config.happy_eyeballs_delay` | `250ms` | RFC 8305 双栈竞速交错延迟 |
| `Pool.Config.read_buffer_size` / `write_buffer_size` | `8 KiB` / `4 KiB` | 单连接堆固定读写缓冲大小 |

### 5.2 超时、取消与运行期注意事项

| 主题 | 契约与注意点 |
| --- | --- |
| `default_timeout` / `opts.timeout` | `fetch()` 中覆盖整条逻辑请求（含全部重定向与完整读体）；`open()` 中仅覆盖 `open()` 到 `receiveHead()` 完成，**不覆盖**流式 `writer()` 写入与响应体读取（流式读体请配置 `read_idle_timeout` 或使用外层 `zio.withTimeout`）。 |
| `expect_continue_timeout` | 类型为 `?zio.Duration`：`null` 禁用 `Expect: 100-continue`，非空值表示等待 `100 Continue` 的最长时长。等待超时且 0 字节响应到达时，明文 HTTP 与 HTTPS（含双层代理隧道）均会恢复并继续发送请求体。 |
| WebSocket `read_idle_timeout` | 明文 `ws://` 与加密 `wss://` 在 0 字节帧边界命中读超时后均保持连接健康，可继续发送帧并重试 `readMessage()`；若在帧中途超时则会标记读端失败。 |
| `enable_zstd` | 默认 `false`，避免未预期响应触发 8.125 MiB 解码窗口分配；确需使用时在 `Client.Config` 或单次 `RequestOptions` 中开启。 |
| 后台连接清理 | `Pool` 默认不私自启动后台协程，而是在 `acquire`/`release` 路径惰性淘汰过期连接。长驻服务可定期调用 `pool.pruneExpired()`，或显式启动 `var reaper = try pool.startReaper(interval); defer reaper.stop();`（须在 `pool.deinit()` 前停止）。 |
| 离线测试 | 单元测试可使用 `kite.testing.MockTransport`（配合 `expectDrained()` 避免遗留未消费的脚本响应）；本地回环 TCP/TLS 集成测试可使用 `kite.testing.MockServer`（`.empty` 初始化）与 `kite.testing.tls_fixtures`。 |
