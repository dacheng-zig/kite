# Kite User Guide

[English](guide.md) | [简体中文](guide.zh_CN.md)

A practical guide for Zig developers integrating `kite` into CLI tools, services, and API clients. It covers setup, request patterns, connection pooling, timeouts, middleware composition, SSE, WebSocket, and testing.

> **Applies to**: Zig `0.17.0+` · `zio v0.20.1` · `dacheng-zig/tls v0.1.2`
>
> Looking to contribute to `kite` or inspect its internals? See [Architecture & Internals](architecture.md).

---

## 1. Getting Started

### Installation

Fetch both `zio` and `kite`:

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

> Keeping `zio` on `v0.20.1` with only `{ .target, .optimize }` lets Zig deduplicate it into a single module. If you need a custom `zio` version or fork, override Kite's import with `kite_dep.module("kite").addImport("zio", zio_dep.module("zio"));`.

### Minimal Request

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

### Lifecycle Rules

- **Reuse one `Client` across your application.** A `Client` owns a connection pool and a shared `CaStore`. Creating a new `Client` per request throws away keep-alive reuse and forces repeated CA loading and TLS handshakes.
- **Drain or close active streams before `client.deinit()`.** Every live `PendingRequest` and `StreamResponse` must call `deinit()` before the parent `Client` is torn down.

---

## 2. Request Patterns

### 2.1 Choosing `fetch()` vs `open()`

| Workload | Recommended API | Behavior & Constraints |
| --- | --- | --- |
| Typical REST APIs (JSON, forms, small payloads) | `client.fetch(opts)`, `get`, `postJson`, `postForm` | Follows redirects automatically, decompresses responses transparently, enforces `default_max_body_bytes` (16 MiB by default) to prevent OOM, and returns the connection to the pool before returning. **Rejects streaming request bodies** (`.stream_fixed` and `.stream_chunked` return `error.UnsupportedBodyMode`). |
| Large downloads, streaming uploads, line-oriented streams | `client.open(opts)` → `PendingRequest` → `StreamResponse` | Constant-memory streaming in both directions. `req.receiveHead()` finishes and flushes the request body and transfers ownership of the connection lease to `StreamResponse`. Calling `stream.deinit()` returns a fully consumed connection to the pool or closes an unread one cleanly. |

```zig
// Streaming chunked upload paired with line-by-line response reading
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

### 2.2 JSON, Forms, Auth & Header Slices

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

- `Client.basicAuthValue(gpa, user, pass)` rejects `:` in usernames and wipes intermediate plaintext buffers on exit.
- `Client.bearerAuthValue(gpa, token)` rejects empty tokens as well as whitespace or control characters.
- **Borrowed header slices:** Any mutating call on `Headers` (`append`, `set`, `removeAll`, `removeAt`) may reallocate or compact internal storage, **invalidating previously borrowed slices**. Copy any value you need to keep across mutations.

### 2.3 Multipart Uploads

- **In-memory (`kite.multipart.Builder`)** — best for small to medium files: call `addField` / `addFile`, then `finish()` to obtain a `Form` whose `contentTypeHeader()` and body bytes can be passed directly to `fetch()`.
- **Constant-memory streaming (`kite.multipart.StreamWriter`)** — best for large files: generate a boundary with `kite.multipart.Boundary.generate(io)`, pass its `Content-Type` header to `client.open(.{ .body = .stream_chunked, ... })`, wrap `req.writer()` with `kite.multipart.StreamWriter.init(req.writer(), boundary)`, stream data via `writeFileFromReader`, and call `finish()` before `req.receiveHead()`.

### 2.4 Cookie Sessions

```zig
var jar = kite.CookieJar.init(gpa);
defer jar.deinit();

var client = kite.Client.init(gpa, rt.io(), .{ .cookie_jar = &jar });
defer client.deinit();
```

- Matches domain, path, and `Secure` attributes per RFC 6265, and strips cookies on cross-origin redirects so credentials never leak to third-party hosts.
- Ships with common multi-label public suffixes built in; pass `CookieJar.Limits.public_suffix` via `CookieJar.initWithLimits()` if your workload requires the full Mozilla Public Suffix List.
- Persist and restore sessions with `exportJsonAlloc()` and `importJson()`.

### 2.5 TLS, Custom CAs, mTLS & SSRF Defense

```zig
var ca: kite.CaStore = .init;
defer ca.deinit(gpa);
try ca.addCertsFromPem(gpa, rt.io(), custom_ca_pem);
// Or load once from disk (atomic on malformed PEM; unaffected if the file is later deleted):
// try ca.addCertsFromFile(gpa, rt.io(), "/etc/ssl/corp-ca.pem");

var client = kite.Client.init(gpa, rt.io(), .{
    .pool = .{
        .tls = .{
            .verification = .{ .custom_ca = &ca }, // Use .{ .system = &ca } to merge OS roots with custom CAs
            .auth = &client_cert_key_pair,         // Optional mTLS client certificate + key
            .alpn_protocols = &.{"http/1.1"},
        },
        .address_filter = kite.Connection.blockPrivateAddresses(), // Blocks private/loopback/metadata IPs
    },
});
defer client.deinit();
```

Verification modes available on `TlsConfig.Verification`:

- `.{ .system = &ca }` (default when `Pool.Config.tls == null`): lazily loads OS root CAs and preserves any custom CAs added to `ca` beforehand.
- `.{ .custom_ca = &ca }`: verifies certificate chains and hostnames strictly against `ca` without scanning OS roots.
- `.{ .verify_ca = &ca }`: verifies the CA chain without hostname matching (useful for private CAs or IP endpoints without IP SANs).
- `.self_signed` / `.no_verification`: development and testing only.

> **SSRF boundary with proxies:** `address_filter` validates resolved IPs for direct connections, explicit IP literals, and locally resolved `socks5://` targets. When a hostname is forwarded through an HTTP/HTTPS proxy or `socks5h://` (remote DNS), DNS resolution happens on the proxy—enforce matching SSRF rules on the proxy itself.

### 2.6 Proxies & Unix Domain Sockets

- **Opt in to environment proxies** (`http_proxy`, `https_proxy`, `all_proxy`, `no_proxy`; lowercase takes precedence):

  ```zig
  try client.initDefaultProxies(init.environ_map);
  ```

- **Configure proxies programmatically** (must be called when no requests are active, otherwise returns `error.PoolBusy`):

  ```zig
  try client.setProxy("socks5h://alice:secret@127.0.0.1:1080");
  // Or route by scheme:
  // try client.setHttpProxy("http://proxy.internal:8080");
  // try client.setHttpsProxy("https://secure-proxy.internal:8443");
  // try client.setNoProxy("localhost,127.0.0.0/8,*.internal");
  ```

- **Unix Domain Sockets (POSIX only):** Either use URL routing (`http+unix://%2Fvar%2Frun%2Fdocker.sock/version`) or bind the pool via `Pool.Config.unix_socket_path = "/var/run/docker.sock"` so you can keep ordinary `http://localhost/...` URLs and custom `Host` headers. Network origins (`http://` / `https://`) are blocked from redirecting to `http+unix://` (`error.UnixSocketRedirectBlocked`).

---

## 3. Composing Middleware (`Transport` Decorators)

All built-in middlewares implement `kite.Transport`. Stack them from outer to inner in this order:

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

// Pass &pool so setProxy*, initDefaultProxies, and ws.openWithClient keep working
var client = kite.Client.initWithTransportAndPool(gpa, rt.io(), cache.transport(), &pool, .{});
defer client.deinit();
```

### Important Behavioral Contracts

- **`CacheTransport`**: Bypasses requests carrying `Cookie` or `Authorization` by default so authenticated callers never hit anonymous cache entries or leak validators (`ETag`). Only set `cache_cookie_requests = true` or `cache_authorized_requests = true` for a single-identity private client.
- **`RetryTransport`**: Retries only idempotent methods with rewindable request bodies by default. Stops immediately on `error.CircuitOpen`, cancellation, or local validation errors, and refunds unused `RetryBudget` tokens.
- **`CircuitBreakerTransport`**: Tracks state per `Origin`. Local client errors and `error.Canceled` never count as upstream failures. `on_state_change` runs outside internal locks, so calling `cb.stateFor(origin)` inside the hook is safe. Keep in mind that when placed inside `RetryTransport`, each retry attempt is counted as a separate failure toward `failure_threshold`.

---

## 4. Streaming Protocols: SSE & WebSocket

### 4.1 Server-Sent Events (`kite.sse`)

- **`kite.sse.connect(&client, opts)`** — convenience entry point. Returns `error.UnexpectedStatus` or `error.InvalidContentType` if the server replies with anything other than `200`/`204` or `text/event-stream`.
- **`kite.sse.open(&client, opts)`** — full-control entry point. Returns either `.stream` or a live `.response: Client.StreamResponse`, letting you read `401`/`429` error bodies or handle protocols like MCP Streamable HTTP that may fall back to `application/json`.
- **Borrowed event slices:** `stream.next()` returns a borrowed `Event` whose slices are invalidated by the next `next()` or `deinit()`. Call `ev.dupe(gpa)` to keep an event across iterations.
- **Clean server termination:** A `204 No Content` response ends the stream cleanly—`next()` returns `null` and auto-reconnect will not fire.

### 4.2 WebSocket (`kite.ws`)

- **Prefer sharing your `Client`:** Use `ws.connectWithClient(&client, opts)` or `ws.openWithClient(&client, opts)` to inherit `CaStore`, proxies, `AddressFilter`, `CookieJar`, and timeouts. (Note: if you override proxy settings explicitly in `opts`, the `Client`'s `no_proxy` rules are not inherited.)
- **Full-duplex concurrency:** One coroutine may block in `readMessage()` while multiple coroutines call `sendText`, `sendBinary`, `ping`, or `close` concurrently.
- **Borrowed message slices:** `readMessage()` returns a borrowed `Message` union; call `msg.dupe(gpa)` if you need an owned copy that outlives the next read.
- **Graceful close loop:** Calling `conn.close(.normal, "bye")` puts the connection in a half-closed state. `conn.isClosed()` stays `false` until the peer's `Close` frame arrives, so `while (!conn.isClosed())` safely drains in-flight messages.
- **Compression:** Set `enable_compression = true` to negotiate RFC 7692 `permessage-deflate` on demand (`sendFragmented` always writes uncompressed frames with `RSV1=0`).

---

## 5. Configuration Defaults, Timeouts & Testing

### 5.1 Default Configuration

| Option | Default | Notes |
| --- | --- | --- |
| `Client.Config.connect_timeout` | `5s` | Single connection dial budget (DNS, TCP, TLS, and proxy handshake) |
| `Client.Config.response_header_timeout` | `10s` | Max wait for response headers |
| `Client.Config.default_timeout` | `30s` | Total deadline for `fetch()` (all redirect hops + full body read) |
| `Client.Config.read_idle_timeout` | `.none` | Per-read idle timeout while streaming a response body (Slowloris guard) |
| `Client.Config.max_redirects` | `10` | Maximum automatic redirect hops (`0` disables redirects) |
| `Client.Config.default_max_body_bytes` | `16 MiB` | Buffered body cap for `fetch()` (`null` = unlimited) |
| `Client.Config.auto_decompress` / `enable_zstd` | `true` / `false` | Transparent `gzip`/`deflate` on by default; `zstd` is opt-in |
| `Client.Config.user_agent` | `kite/<version>` | Sent when the caller omits `User-Agent` (`null` omits it) |
| `Pool.Config.max_conns_per_origin` | `16` | Max concurrent in-flight connections per origin (`0` = unlimited) |
| `Pool.Config.max_idle_conns` / `max_idle_conns_per_origin` | `64` / `8` | Global and per-origin idle pool caps (`0` disables pooling) |
| `Pool.Config.max_idle_time` / `max_conn_lifetime` | `60s` / `300s` | Idle expiration / hard connection age cap (limits stale DNS exposure) |
| `Pool.Config.max_replay_body_bytes` | `64 KiB` | Max request body buffered for single stale-connection replay |
| `Pool.Config.happy_eyeballs_delay` | `250ms` | RFC 8305 dual-stack stagger delay |
| `Pool.Config.read_buffer_size` / `write_buffer_size` | `8 KiB` / `4 KiB` | Per-connection heap-pinned read/write buffer sizes |

### 5.2 Timeouts, Cancellation & Operational Notes

| Topic | Contract & Gotchas |
| --- | --- |
| `default_timeout` / `opts.timeout` | In `fetch()`, covers the entire logical request (redirects + headers + body). In `open()`, covers `open()` through `receiveHead()` only—it does **not** cover streaming `writer()` writes or response body reads (use `read_idle_timeout` or an outer `zio.withTimeout` for streaming). |
| `expect_continue_timeout` | Typed as `?zio.Duration`: `null` disables `Expect: 100-continue`; non-null waits up to that duration for `100 Continue`. If the wait expires with zero bytes received, both plain HTTP and HTTPS (including nested TLS proxy tunnels) recover and proceed to send the body. |
| WebSocket `read_idle_timeout` | On both `ws://` and `wss://`, hitting an idle timeout at a 0-byte frame boundary leaves the connection healthy so you can keep sending frames and call `readMessage()` again. Timing out mid-frame marks the reader failed. |
| `enable_zstd` | Off by default to avoid unexpected 8.125 MiB decoder window allocations per active response. Enable on `Client.Config` or per-request `RequestOptions` when needed. |
| Background pool reaping | `Pool` never spawns hidden background coroutines; it evicts expired connections lazily on `acquire` and `release`. Long-lived services can call `pool.pruneExpired()` periodically or explicitly run `var reaper = try pool.startReaper(interval); defer reaper.stop();` (stop before `pool.deinit()`). |
| Offline testing | Unit-test request logic with `kite.testing.MockTransport` (pair with `expectDrained()` to catch unused scripted responses). For loopback TCP/TLS integration tests, use `kite.testing.MockServer` (`.empty` initialization) and `kite.testing.tls_fixtures`. |
