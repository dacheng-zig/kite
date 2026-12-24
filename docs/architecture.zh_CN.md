# Kite 内部架构与工程不变量

[English](architecture.md) | [简体中文](architecture.zh_CN.md)

面向维护、审查和扩展 `kite` 的内部开发者与贡献者。聚焦模块边界、信息隐藏、核心工程不变量、并发与内存约束，以及依赖演进接缝。

> 如需在业务项目中使用 `kite`，请阅读 [使用指南](guide.zh_CN.md)。

---

## 1. 模块分层与依赖方向

全仓保持严格单向无环依赖。底层协议解析与值类型零 `zio`、零 Socket 依赖，可在纯内存中快速确定性测试：

```mermaid
flowchart TD
    Root["kite.zig（对外门面）"] --> Client["Client.zig"]
    Root --> SSE["sse.zig"]
    Root --> WS["ws.zig"]
    Root --> MW["Retry / Cache / CircuitBreaker"]
    Root --> Ext["CookieJar / multipart"]

    SSE --> Client
    Client --> Transport["Transport.zig（单方法 vtable）"]
    MW --> Transport
    Transport -.默认实现.-> Pool["Pool.zig"]

    Pool --> Conn["Connection.zig"]
    WS --> Conn
    WS --> Pool
    WS --> H1["h1.zig"]
    Pool --> H1
    Client --> Decomp["Decompressor.zig（内部）"]
    MW --> CPolicy["cache_policy.zig（内部）"]

    Conn --> TLS["tls_config.zig"]
    Conn --> Proxy["proxy.zig"]
    Proxy --> H1

    Client & Pool & Conn & H1 & Proxy & Decomp & CPolicy & SSE & WS & Ext --> Http["http.zig"]
```

### 模块职责与信息隐藏（Parnas 秘密归属）

| 模块 | 唯一归属的“秘密” | 改动何时落在这里 |
| --- | --- | --- |
| `src/http.zig` | 值类型（`Method` / `Status` / `Origin` / `Headers`）、RFC 字符表与主机校验、HTTP-date / `Retry-After`、URL 归一化与跨源脱敏 | 公共 HTTP 语义、校验规则与共享解析原语 |
| `src/h1.zig` | HTTP/1.1 线格式、`1xx` 跳过、RFC 9112 §6.3 定界与反走私、Chunked/Trailer 状态机（零 Socket / 零 `zio`） | HTTP/1.1 协议编解码、头解析与 Framing 缺陷 |
| `src/tls_config.zig` | 协程安全惰性 `CaStore`、原子 PEM 校验与 `TlsConfig → tls.ClientConfig` 映射 | 信任库、mTLS、ALPN 与 TLS 校验配置 |
| `src/proxy.zig` | `ProxyConfig.Protocol`、环境变量与 `NO_PROXY` 解析、`CONNECT` / SOCKS5(h) 隧道握手 | 代理路由、代理认证与隧道协议 |
| `src/Connection.zig` | 单连接拨号（Happy Eyeballs / UDS / SSRF）、`Plain`/`Tls`/`TunnelTls` 单次堆固定布局、错误解包链 | 物理建连、TLS 包装、内存布局与底层 I/O |
| `src/Pool.zig` | Origin 分桶、LIFO 复用 / LRU 淘汰、可取消并发排队、僵尸连接 1 次幂等重放、`ConfigLease` 与 `Trace` | 连接复用、并发限流、过期与取消清理 |
| `src/Decompressor.zig` | 堆固定流式解压（延迟窗口分配、zlib/raw deflate 探测、EOF 尾块排空与及时释放窗口） | 内容编码解压逻辑 |
| `src/Client.zig` | 双层 `fetch()`/`open()` 门面、多跳重定向状态机、跨源脱敏、Cookie 协同与解压装配 | 高层 HTTP 客户端策略 |
| `src/cache_policy.zig` + `src/CacheTransport.zig` | RFC 9111 策略计算（纯函数）与并发 LRU / 多变体 `Vary` / `304` 合并 / 流式 tee 捕获（容器） | 缓存规则改 `cache_policy`，存储与并发改 `CacheTransport` |
| `src/RetryTransport.zig` / `src/CircuitBreakerTransport.zig` | 幂等退避 + `RetryBudget` / 按 Origin 三态熔断 + 代际隔离 | 传输容错中间件 |
| `src/CookieJar.zig` / `src/multipart.zig` | RFC 6265 域索引 Cookie 存储与 JSON 持久化 / RFC 7578 内存与流式表单编码 | 状态与载荷辅助扩展 |
| `src/sse.zig` / `src/ws.zig` | WHATWG SSE Sans-IO 解析器 + 重连会话 / RFC 6455+7692 帧引擎 + 脱离连接池的独占全双工连接 | 长连接流式协议 |

---

## 2. 六条核心工程不变量

修改任何核心模块前，必须核对以下不变量是否仍然成立：

1. **I1 — 单连接独占与租约守恒**：任一时刻，一条 `*Connection` 要么位于 `Pool` 空闲链表中，要么归唯一一个 `PoolExchange` 独占；WebSocket 升级后脱离 `Pool` 归 `ws.Conn` 独占。`Pool.deinit()` 断言 `active_exchanges == 0`、`in_flight == 0`、`waiters == 0`。
2. **I2 — 流边界守恒**：只有完整消费到精确 HTTP/1.1 Framing 边界（含 chunked 终结块 `0\r\n\r\n`）且零错误的连接才允许回池。`Decompressor` 在解压 EOF 时主动探测底层流以消费尾块，并拒绝尾随脏字节。
3. **I3 — 协程栈预算安全（`zio` 默认 256 KiB）**：
   - `Connection` 的 `Plain`、`Tls`、`TunnelTls` 均采用单次对齐堆固定分配（禁止按值移动自引用 `Reader`/`Writer` 与 `tls.Connection`），长度计算须经 `checkedSum` 防溢出。
   - `Decompressor` 与 `ws.DeflateWorkspace` 均分配在堆上，避免将 64 KiB–8.125 MiB 压缩窗口压上协程栈。
   - `ws.DeflateWorkspace.initCompressor` 必须保持 `noinline`，隔离约 224 KiB 的 `std.compress.flate.Compress` 构造帧，避免污染非压缩发送路径。
4. **I4 — 取消安全与锁纪律**：
   - 所有清理与释放路径（`Pool`、`CacheTransport`、`CircuitBreakerTransport`、`RetryBudget`）必须使用 `mutex.lockUncancelable()`，绝不在持锁状态执行 socket `close()`、批量堆析构或用户回调（`StateChangeHook`、`Trace`、`PublicSuffixHook`）。
   - **关键 `zio` 坑**：`zio` 在 I/O 返回 `error.Canceled` 时会消费一次取消计数；若外层包装函数（如 `drainSmallBody`）吞掉了 `error.ReadFailed`，后续单靠 `zio.checkCancel()` 会漏检取消。凡包裹 `drainSmallBody` 的超时作用域，必须同时检查 `exchange.unwrapReadError() == error.Canceled`（参见 `Client.zig` 与 `RetryTransport.zig` 中的 `DrainOp`）。
5. **I5 — 配置租约与 OOM 原子性**：
   - 跨 I/O 读取 `Pool` 代理配置必须持有 `Pool.acquireConfigLease()`（计入 `active_exchanges`），防止并发 `setProxy*` / `initDefaultProxies` 释放并清零借用切片（如 `ws.openWithClient`）。
   - `CookieJar.upsertLocked`、`Headers.set`、`CaStore.addCertsFromPem` 与 `multipart.Builder.finish` 均须在修改或丢弃旧状态前完成所有可能 OOM 的分配与校验。
6. **I6 — 安全边界**：
   - 跨源重定向必须经 `http.stripCrossOriginSensitiveHeaders` 剥离 `Authorization`、`Cookie`、`Proxy-Authorization` 与 `Host`。
   - 网络源（`.http` / `.https`）严禁 3xx 重定向至 `.http_unix`（`http.validateRedirectOrigin`）。
   - 所有凭据临时缓冲（Basic 认证、代理 URL、SOCKS5 认证）退出时必须调用 `std.crypto.secureZero` 清零。
   - `Transport.isLocalClientError` 是非上游错误的统一边界：新增本地校验或配置错误时必须同步列入，防止触发重试或污染熔断器。

---

## 3. 关键内部设计说明

### 3.1 `Connection` 单次堆分配布局

- `Plain`：`[Plain][host/path][read_buf][write_buf]`
- `Tls`：`[Tls][host][socket_read(tls.in)][socket_write(tls.out)][app_read][app_write]`
- `TunnelTls`：`[TunnelTls][host][socket_read][socket_write][outer_read][outer_write][inner_read][inner_write]`

所有子切片指针在握手前钉死；`destroy()` 先关闭 socket，再释放 TLS 状态（清零密钥材料），最后以单次 `gpa.free(base[0..alloc_len])` 回收整块内存。错误解包链按 `inner → outer → stream` 还原真实底层错误（含具体 TLS alert 与 `error.Canceled`），保障 `zio.withTimeout` 准确翻译 `error.Timeout`。

### 3.2 中间件状态机关键不变量

- **`CircuitBreakerTransport`**：每次状态切换自增 `generation`。`WrappedExchange` 用三态 `HeadOutcome { pending, succeeded, failed }` 防止 `5xx` 响应叠加读体失败时双重计错；`recordBodyFailure` 校验 `token.generation` 并正确处理 `half_open` 探针读体失败。
- **`CacheTransport`**：`KeyBucket.variants` 尾插最新、头驱逐最旧，`findMatching` 必须从 `variants.last` 反向扫描。`revalidateEntryWith304` 在锁外合并头、重锁后校验 `entry.payload == old_payload` 防并发写覆盖，并统一调用 `cache_policy.evaluateStoreability` 判定留存。`CachingExchange.teeStreamImpl` 采用 `peekGreedy(1)` + `toss` 保证流式 tee 零阻塞。

### 3.3 依赖边界与上游演进接缝

- **`dacheng-zig/tls 0.1.2` 事务式读恢复**：上游 `tls` 库 `src/connection.zig` 的 `readOneRecord()` 采用 `peekArray(5)` + `peek(record_len)` + `toss(record_len)` 事务式读取，底层 `error.ReadFailed` 不再将 `state` 毒化为 `.failed`，并提供 `Connection.isAtRecordBoundary()`。因此 `Connection.tryResetIdleReadAfterCancel()`（HTTPS `Expect: 100-continue` 超时续传）与 `Connection.tryRecoverTransientReadError()`（`wss://` 帧边界 `read_idle_timeout` 恢复）已对 `.plain`、`.tls` 与 `.tunnel_tls` 统一生效。
- **HTTP/2（RFC 9113）预留接缝**：`tls_config.zig` 已打通 `alpn_protocols` 与 `HandshakeInfo`，`Transport` 契约对上层隐藏了单连接与多路复用差异，未来新增 `h2.zig` 时无需改动 `Client` 与中间件。

### 3.4 核心协议与路由规则速查

- **HTTP/1.1 响应定界优先级（RFC 9112 §6.3，`src/h1.zig`）**，按顺序命中即停：
  1. `HEAD`、`1xx`/`204`/`304` 或 `2xx CONNECT` → `.none`（对 `101`/`CONNECT`、`1xx`/`204`/`304` 异常携带 `Transfer-Encoding` 或 `204` 携带非零 `Content-Length` 保守关闭 `keep_alive`）；
  2. 同时存在 `Transfer-Encoding` 与 `Content-Length` → 严格拒绝 `error.ConflictingFraming`（防响应走私）；
  3. 仅 `Transfer-Encoding` → 仅允许 HTTP/1.1 且唯一编码为 `chunked`（否则返回 `error.UnsupportedTransferEncoding`）；
  4. 仅 `Content-Length` → 所有值须为相等非负整数（否则返回 `error.InvalidContentLength` / `error.ConflictingContentLength`）；
  5. 其余情况 → `.close_delimited`（不可复用）。
- **重定向方法与请求体变换（RFC 9110 §15.4，`src/Client.zig`）**：`301`/`302` 仅 `POST → GET`；`303` 将非 `GET`/`HEAD` 一律转为 `GET`；`307`/`308` 严格保留原方法与请求体。转为 `GET` 时丢弃请求体及 `Content-Type`/`Content-Encoding`/`Content-Language`/`Content-Location`；需保留但不可重放的流式体返回 `error.CannotReplayBody`。
- **连接回池与僵尸重试边界（`src/Pool.zig`）**：连接回池须同时满足——响应体精确读完且零错误、协商 `keep_alive`、池未关闭、`max_idle_conns > 0` 且 `max_idle_conns_per_origin > 0`、未超 `max_conn_lifetime`。僵尸连接透明重试 1 次仅限「复用连接 ∧ 未收到任何响应字节 ∧ 方法幂等 ∧ 请求体可重放」；非幂等请求因无法排除对端副作用，严禁自动重放。
- **代理 × 目标物理栈与分桶映射（`src/Pool.zig` / `src/Connection.zig`）**：

| 目标 Scheme | 代理类型 | 物理连接布局 | `Pool` 分桶 Key `(origin, role)` | 请求目标格式 |
| --- | --- | --- | --- | --- |
| `.http` / `.http_unix` | 无（UDS 永不走代理） | `.plain` | `(target, .direct_or_tunnel)` | `origin-form`（`/a`） |
| `.http` | `.http` 正向代理 | `.plain` | `(proxy(.http), .http_forward_proxy)` | `absolute-form`（`http://h/a`） |
| `.http` | `.https` 正向代理 | `.tls`（连 proxy） | `(proxy(.https), .http_forward_proxy)` | `absolute-form`（`http://h/a`） |
| `.http` | `.socks5`（含 `socks5h`） | `.plain`（已打通隧道） | `(target, .direct_or_tunnel)` | `origin-form`（不发 `Proxy-Authorization`） |
| `.https` | 无 / `.http` `CONNECT` / `.socks5` | `.tls`（连 target） | `(target, .direct_or_tunnel)` | `origin-form`（`/a`） |
| `.https` | `.https` `CONNECT` | `.tunnel_tls`（双层嵌套 TLS） | `(target, .direct_or_tunnel)` | `origin-form`（`/a`） |

### 3.5 关键架构取舍（ADR 摘要）

- **按变化原因聚合深模块**：HTTP/1.1 头解析与 Framing 共享流边界状态，收敛于 `h1.zig`；单连接拨号、TLS 与堆固定布局收敛于 `Connection.zig`，刻意避免碎化的 `protocol/` 多文件与 `features/` 杂货目录。`Client.fetch()` 复用 `open()` 引擎，且 `receiveHead()` 自动完成请求体终结与租约移交，消除调用方的顺序负担。
- **单方法 `Transport` 扩展缝**：`Client` 与 `Pool` 之间仅保留单方法 `openExchange` vtable，使高层语义可脱离 Socket 用 `MockTransport` 确定性测试，并支持 `Cache`、`Retry`、`CircuitBreaker` 无侵入叠加。
- **WebSocket 独立升级而非 `Transport.Exchange.hijack()`**：WS 升级后是全双工独占长连接，与半双工池化请求-响应正交；若向 `Exchange` 注入 `hijack()` 会污染所有 `Transport` 中间件与 `Pool` 槽位语义，故由 `ws.open` / `ws.openWithClient` 直接复用 `Connection` + `h1` 并脱离 `Pool`。
- **流式协议默认借用视图**：`sse.Stream.next()` 与 `ws.Conn.readMessage()` 复用内部缓冲返回借用视图（同时提供 `.dupe(gpa)` 显式拥有拷贝），避免高频消息流产生逐条堆分配。
- **零隐藏后台任务**：`Pool` 默认在 `acquire`/`release` 惰性淘汰过期连接，不私自启动脱离调用方生命周期的常驻协程；长驻服务按需显式调用 `pruneExpired()` 或 `startReaper()`。

---

## 4. 测试分层与发布检查

### 测试分层纪律（Khorikov 四要素）

1. **Sans-IO 单元测试与模糊测试**（`http` / `h1` / `Decompressor` / `cache_policy` / `proxy` 隧道 / `CookieJar` / `multipart` / `sse.Reader` / `ws.Frame`）：零 socket、毫秒级运行，包含 1-byte 分片与 `std.testing.fuzz`。
2. **内存传输测试（`MockTransport`）**：覆盖 `Client` 与三套中间件的状态机；多步脚本结束后调用 `mock.expectDrained()`，并发 Worker 必须显式统计错误数而非用 `catch return` 静默吞错。
3. **本地回环集成测试（`MockServer` + `tls_fixtures`）**：仅用于验证真实 TCP/TLS/UDS I/O、并发排队、取消与超时；协程同步优先使用条件变量或原子信号，避免依赖紧余量的 `zio.sleep`。
4. **防回归底线**：断言可观察契约而非私有结构体内部字段；全部测试运行于 `std.testing.allocator` 确保零内存泄漏。

### 提交 / 发版前必跑检查

```bash
zig fmt --check build.zig build.zig.zon rig.zon src/ examples/
zig build test --summary all
zig build test -Doptimize=ReleaseSafe --summary all
zig build examples
zig build example-retry && zig build example-cookies && zig build example-proxy \
  && zig build example-sse && zig build example-websocket && zig build example-middleware && zig build example-uds
```
