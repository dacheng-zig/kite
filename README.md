# Kite

[English](README.md) | [简体中文](README.zh_CN.md)

[![Zig 0.17.0+](https://img.shields.io/badge/Zig-0.17.0%2B-f7a41d?logo=zig&logoColor=white)](https://ziglang.org/)
[![zio v0.20.1](https://img.shields.io/badge/zio-v0.20.1-2563eb)](https://github.com/lalinsky/zio)
[![tls v0.1.2](https://img.shields.io/badge/tls-v0.1.2-0ea5e9)](https://github.com/dacheng-zig/tls)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)

A production-ready async HTTP/1.1, Server-Sent Events (SSE), and WebSocket client for Zig 0.17+, built on [`lalinsky/zio`](https://github.com/lalinsky/zio) (`v0.20.1`) and [`dacheng-zig/tls`](https://github.com/dacheng-zig/tls) (`v0.1.2`) with zero C dependencies. Designed for **predictable connection pooling, coroutine-stack safety, explicit ownership, and composable middleware**.

---

## Why Kite?

Compared to driving `std.http.Client` directly in Zig 0.17:

- **Zero-boilerplate API**: `client.get` and `postJson` handle redirects, transparent decompression, and body caps out of the box.
- **Coroutine-stack safe**: Socket, TLS, and tunnel buffers share one heap-pinned allocation; decompression and WebSocket deflate workspaces are allocated on demand.
- **Production connection pool**: Per-origin concurrency caps with cancelable queuing, LIFO reuse / LRU eviction, lifetime bounds, and automatic single retry of stale connections for idempotent requests.
- **Pluggable `Transport` layer**: Swap `Pool` for offline `MockTransport` in tests, or stack cache, retry, and circuit-breaker decorators without touching `Client`.

---

## Quick Start

### Prerequisites

- **Zig `0.17.0+`** (`minimum_zig_version = "0.17.0"`)
- **Zero system C dependencies** (`lalinsky/zio v0.20.1` + `dacheng-zig/tls v0.1.2`)

### 1. Add `zio` and Kite

```bash
zig fetch --save https://github.com/lalinsky/zio/archive/refs/tags/v0.20.1.tar.gz
zig fetch --save https://github.com/dacheng-zig/kite/archive/refs/tags/0.3.0.tar.gz
```

Wire both modules in `build.zig`:

```zig
const zio_dep = b.dependency("zio", .{ .target = target, .optimize = optimize });
const kite_dep = b.dependency("kite", .{ .target = target, .optimize = optimize });

exe.root_module.addImport("zio", zio_dep.module("zio"));
exe.root_module.addImport("kite", kite_dep.module("kite"));
```

> Keep `zio` on `v0.20.1` with only `{ .target, .optimize }` so Zig deduplicates it into one module. To use a different `zio` version or fork, override it with `kite_dep.module("kite").addImport("zio", zio_dep.module("zio"));`.

### 2. Minimal HTTPS Request

```zig
const std = @import("std");
const zio = @import("zio");
const kite = @import("kite");

pub fn main(init: std.process.Init) !void {
    const rt = try zio.Runtime.init(init.gpa, .{});
    defer rt.deinit();

    var client = kite.Client.init(init.gpa, rt.io(), .{});
    defer client.deinit();
    // Optional: try client.initDefaultProxies(init.environ_map);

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

## Capabilities at a Glance

| Area | Highlights |
| --- | --- |
| **HTTP/1.1 Core** | RFC 9110/9112 framing, chunked trailers, `1xx` / `Expect: 100-continue`, anti-smuggling, buffered `fetch()` & streaming `open()` |
| **HTTPS & Security** | TLS 1.2/1.3 (`dacheng-zig/tls`), lazy OS CAs, custom PEM & mTLS, ALPN, Happy Eyeballs, post-DNS SSRF `AddressFilter` |
| **Pool & Timeouts** | Per-origin caps, cancelable queuing, idle/lifetime expiry, optional `startReaper()`, layered connect/header/total/idle timeouts |
| **Middleware (`Transport`)** | `CacheTransport` (RFC 9111 + `304`), `RetryTransport` (`Retry-After` + `RetryBudget`), `CircuitBreakerTransport`, `MockTransport` |
| **Streaming Protocols** | WHATWG SSE (`kite.sse`, POST + auto-reconnect + `204` stop) & RFC 6455/7692 WebSocket (`kite.ws`, `permessage-deflate`) |
| **Extras & Networking** | `CookieJar` (RFC 6265 + JSON persistence), `multipart` (`Builder` / `StreamWriter`), HTTP/HTTPS/SOCKS5(h) proxies, UDS, `Trace` |

---

## Common Patterns

### JSON & Bearer Auth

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

### Middleware Stack (`Cache` → `Retry` → `CircuitBreaker` → `Pool`)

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

### Server-Sent Events (SSE)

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

### Full-Duplex WebSocket (RFC 6455 / 7692)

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

## Defaults, Platforms & Limitations

- **Safe defaults**: `5s` connect / `10s` header / `30s` total, `16 MiB` body cap, `10` redirects, `16` conns/origin, `64` idle (`60s` idle / `300s` max age). See [User Guide](docs/guide.md#51-default-configuration).
- **Platforms**: Tested on Linux (`ubuntu-latest`) and macOS (`macos-latest`); Unix Domain Sockets (`http+unix://`, `ws+unix://`) are POSIX-only.
- **Limitations & Non-Goals**:
  - **HTTP/1.1 only**: HTTP/2 and HTTP/3 are not implemented (TLS ALPN hooks are already wired).
  - **TLS session resumption**: Cross-reconnect 0-RTT / session tickets are not yet wired in `Pool`.
  - **Compression**: No Brotli (`br`); `gzip`/`deflate` are on by default, while `zstd` is opt-in (`enable_zstd = true`) to avoid 8.125 MiB window allocations.
  - **Public Suffix List**: `CookieJar` ships with common multi-label suffixes; supply `CookieJar.Limits.public_suffix` for the full Mozilla PSL.
- **Versioning**: Follows [Semantic Versioning](https://semver.org/) (`0.x` minor releases may refine public APIs).

---

## Documentation & Examples

### Documentation

| Document | Audience |
| --- | --- |
| [User Guide](docs/guide.md) | App developers: request patterns, config defaults, TLS/proxy/UDS, middleware, SSE/WS, timeout pitfalls |
| [Architecture & Internals](docs/architecture.md) | Maintainers: module boundaries, core invariants, stack/memory layout, `zio`/`tls` rules, test discipline |

### Runnable Examples

| Example | Command | Covers |
| --- | --- | --- |
| [examples/get.zig](examples/get.zig) | `zig build example-get -- [url]` | Minimal HTTPS GET, TLS verification, transparent gzip |
| [examples/json_api.zig](examples/json_api.zig) | `zig build example-json -- [url]` | `postJson`, `Response.json`, Bearer auth, form/query encoding |
| [examples/upload.zig](examples/upload.zig) | `zig build example-upload -- [url]` | Streaming chunked upload (`open` + `receiveHead`) |
| [examples/middleware.zig](examples/middleware.zig) | `zig build example-middleware` | Stacked `Cache` + `Retry` + `CircuitBreaker` (offline) |
| [examples/sse.zig](examples/sse.zig) | `zig build example-sse` | SSE streaming, `Last-Event-ID` reconnect & `204` stop (offline) |
| [examples/websocket.zig](examples/websocket.zig) | `zig build example-websocket` | Full-duplex WebSocket, `permessage-deflate`, fragmented send (offline) |

<details>
<summary>8 more examples (run <code>zig build examples</code> to build all 14)</summary>

| Example | Command | Covers |
| --- | --- | --- |
| [examples/stream.zig](examples/stream.zig) | `zig build example-stream -- [url]` | Constant-memory streaming download (`open` + 4 KiB buffer) |
| [examples/multipart.zig](examples/multipart.zig) | `zig build example-multipart -- [url]` | RFC 7578 `multipart/form-data` fields & binary file upload |
| [examples/concurrent.zig](examples/concurrent.zig) | `zig build example-concurrent -- [url]` | `zio.Group` concurrency, per-origin cap, Keep-Alive pool stats |
| [examples/custom_transport.zig](examples/custom_transport.zig) | `zig build example-transport -- [url]` | Custom `Transport` decorator, `CheckRedirect`, per-request timeout |
| [examples/retry_and_trace.zig](examples/retry_and_trace.zig) | `zig build example-retry` | `RetryTransport` (`503`/`429` + `Retry-After`) + `Trace` timings (offline) |
| [examples/cookies.zig](examples/cookies.zig) | `zig build example-cookies` | RFC 6265 `CookieJar` login redirect & `Max-Age=0` logout (offline) |
| [examples/proxy.zig](examples/proxy.zig) | `zig build example-proxy` | HTTP forward proxy + SOCKS5h proxy with auth & remote DNS (offline) |
| [examples/unix_socket.zig](examples/unix_socket.zig) | `zig build example-uds` | Unix Domain Socket via `http+unix://` & `unix_socket_path` (offline, POSIX) |

</details>

---

## Development & Testing

The offline test suite covers Sans-IO parsers, `std.testing.fuzz`, and 48-coroutine concurrency stress tests with zero leaks in Debug and ReleaseSafe:

```bash
zig fmt --check build.zig build.zig.zon rig.zon src/ examples/  # Check Zig & ZON formatting
zig build test --summary all                            # Unit, fuzz & integration tests (Debug)
zig build test -Doptimize=ReleaseSafe --summary all     # Full test suite (ReleaseSafe)
zig build examples                                      # Build all 14 example executables
```

---

## Acknowledgements

Built on [`lalinsky/zio`](https://github.com/lalinsky/zio) and [`dacheng-zig/tls`](https://github.com/dacheng-zig/tls).

---

## License

MIT — Copyright (c) 2026 Dacheng Gao. See [LICENSE](LICENSE).
