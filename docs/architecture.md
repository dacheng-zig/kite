# Kite Architecture & Engineering Invariants

[English](architecture.md) | [简体中文](architecture.zh_CN.md)

Reference for maintainers, contributors, and code reviewers working inside `kite`. Focuses on module boundaries, information hiding, non-negotiable invariants, concurrency and memory constraints, and dependency evolution seams.

> Looking to use `kite` in an application? See the [User Guide](guide.md).

---

## 1. Module Layering & Dependency Direction

The codebase enforces a strict acyclic dependency graph. Protocol parsers and value types depend on neither `zio` nor sockets, keeping them deterministic and fast to test in memory.

```mermaid
flowchart TD
    Root["kite.zig (public facade)"] --> Client["Client.zig"]
    Root --> SSE["sse.zig"]
    Root --> WS["ws.zig"]
    Root --> MW["Retry / Cache / CircuitBreaker"]
    Root --> Ext["CookieJar / multipart"]

    SSE --> Client
    Client --> Transport["Transport.zig (single-method vtable)"]
    MW --> Transport
    Transport -.default impl.-> Pool["Pool.zig"]

    Pool --> Conn["Connection.zig"]
    WS --> Conn
    WS --> Pool
    WS --> H1["h1.zig"]
    Pool --> H1
    Client --> Decomp["Decompressor.zig (internal)"]
    MW --> CPolicy["cache_policy.zig (internal)"]

    Conn --> TLS["tls_config.zig"]
    Conn --> Proxy["proxy.zig"]
    Proxy --> H1

    Client & Pool & Conn & H1 & Proxy & Decomp & CPolicy & SSE & WS & Ext --> Http["http.zig"]
```

### Module Responsibilities & Information Hiding (Parnas Secrets)

| Module | Encapsulated Secret | When a Change Lands Here |
| --- | --- | --- |
| `src/http.zig` | Core value types (`Method`, `Status`, `Origin`, `Headers`), RFC token/host validation, HTTP-date/`Retry-After`, URL normalization, cross-origin redaction | Shared HTTP semantics, validation rules, and parsing primitives |
| `src/h1.zig` | HTTP/1.1 wire format, `1xx` skipping, RFC 9112 §6.3 framing and anti-smuggling, chunked/trailer state machine (zero socket / zero `zio`) | HTTP/1.1 wire encoding, header parsing, and framing bugs |
| `src/tls_config.zig` | Coroutine-safe lazy `CaStore`, atomic PEM validation, and `TlsConfig → tls.ClientConfig` mapping | Trust stores, mTLS, ALPN, and TLS verification options |
| `src/proxy.zig` | `ProxyConfig.Protocol`, env/`NO_PROXY` resolution, HTTP `CONNECT` and SOCKS5(h) tunnel handshakes | Proxy routing, proxy auth, and tunnel protocols |
| `src/Connection.zig` | Single-connection dialing (Happy Eyeballs, UDS, SSRF filter), single-allocation pinned `Plain`/`Tls`/`TunnelTls` layouts, error unwrapping chain | Physical dialing, TLS wrapping, memory layout, and low-level I/O |
| `src/Pool.zig` | Per-origin buckets, LIFO reuse / LRU eviction, cancelable queuing, single idempotent stale-connection replay, `ConfigLease`, `Trace` | Pooling, concurrency caps, expiration, and cancel-safe cleanup |
| `src/Decompressor.zig` | Heap-pinned streaming decompression (lazy window allocation, zlib/raw deflate probing, EOF chunk-terminator draining and prompt window release) | Content-Encoding decoding logic |
| `src/Client.zig` | Layered `fetch()`/`open()` API, redirect state machine, cross-origin header stripping, cookie integration, decompression wiring | High-level HTTP client policy |
| `src/cache_policy.zig` + `src/CacheTransport.zig` | Pure RFC 9111 policy evaluation (`cache_policy`) vs concurrent LRU, `Vary` variants, `304` merge, and streaming tee capture (`CacheTransport`) | Caching rules go to `cache_policy`; storage and concurrency go to `CacheTransport` |
| `src/RetryTransport.zig` / `src/CircuitBreakerTransport.zig` | Idempotent backoff + `RetryBudget` / per-origin 3-state circuit breaker + generation isolation | Fault-tolerance transport middleware |
| `src/CookieJar.zig` / `src/multipart.zig` | RFC 6265 domain-indexed cookie storage + JSON persistence / RFC 7578 buffered and streaming multipart encoders | Stateful and payload helper extensions |
| `src/sse.zig` / `src/ws.zig` | WHATWG SSE Sans-IO parser + reconnect session / RFC 6455+7692 frame engine + exclusive full-duplex connection detached from `Pool` | Long-lived streaming protocols |

---

## 2. Six Core Engineering Invariants

Verify that every invariant below still holds before landing changes to any core module:

1. **I1 — Exclusive Connection Ownership & Lease Conservation.** At any instant, a `*Connection` is either in a `Pool` idle list or exclusively owned by one `PoolExchange`. After a WebSocket upgrade, the connection detaches from `Pool` and belongs exclusively to `ws.Conn`. `Pool.deinit()` asserts `active_exchanges == 0`, `in_flight == 0`, and `waiters == 0`.
2. **I2 — Stream Framing Boundary Conservation.** Only a connection whose response body was consumed to the exact HTTP/1.1 framing boundary (including the `0\r\n\r\n` chunked terminator) with zero errors may return to the pool. On decompression EOF, `Decompressor` probes the underlying stream to drain trailing chunk terminators and reject trailing garbage bytes.
3. **I3 — Coroutine Stack Budget Safety (`zio` 256 KiB default).**
   - `Connection`'s `Plain`, `Tls`, and `TunnelTls` variants each live in a single aligned heap-pinned allocation (self-referential `Reader`/`Writer` and `tls.Connection` values must never move by value), with sizes computed via `checkedSum` to prevent overflow.
   - `Decompressor` and `ws.DeflateWorkspace` are heap-allocated so 64 KiB–8.125 MiB compression windows never touch coroutine stacks.
   - `ws.DeflateWorkspace.initCompressor` must remain `noinline` so the ~224 KiB `std.compress.flate.Compress` stack frame never inflates uncompressed send paths.
4. **I4 — Cancellation Safety & Lock Discipline.**
   - Every cleanup and release path (`Pool`, `CacheTransport`, `CircuitBreakerTransport`, `RetryBudget`) must acquire locks with `mutex.lockUncancelable()`. Never run socket `close()`, bulk heap deallocations, or user callbacks (`StateChangeHook`, `Trace`, `PublicSuffixHook`) while holding a mutex.
   - **Critical `zio` gotcha:** When `zio` returns `error.Canceled` from an I/O call, it consumes one cancellation count. If a wrapper such as `drainSmallBody` swallows `error.ReadFailed`, a subsequent `zio.checkCancel()` alone will miss the cancellation. Any timeout scope wrapping `drainSmallBody` must also check `exchange.unwrapReadError() == error.Canceled` (see `DrainOp` in `Client.zig` and `RetryTransport.zig`).
5. **I5 — Configuration Leases & OOM Atomicity.**
   - Reading `Pool` proxy configuration across I/O must hold a `Pool.acquireConfigLease()` (counted in `active_exchanges`) so concurrent `setProxy*` / `initDefaultProxies` calls cannot free and zero borrowed slices (e.g., `ws.openWithClient`).
   - `CookieJar.upsertLocked`, `Headers.set`, `CaStore.addCertsFromPem`, and `multipart.Builder.finish` must complete all fallible allocations and validation before mutating or discarding prior state.
6. **I6 — Security Boundaries.**
   - Cross-origin redirects must strip `Authorization`, `Cookie`, `Proxy-Authorization`, and `Host` via `http.stripCrossOriginSensitiveHeaders`.
   - Network origins (`.http` / `.https`) must never 3xx-redirect to `.http_unix` (`http.validateRedirectOrigin`).
   - All temporary credential buffers (Basic auth, proxy URLs, SOCKS5 auth) must be wiped with `std.crypto.secureZero` on exit.
   - `Transport.isLocalClientError` is the single source of truth for non-upstream errors: add every new local validation or configuration error there so it never triggers retries or trips circuit breakers.

---

## 3. Internal Design Notes

### 3.1 `Connection` Single-Allocation Layouts

- `Plain`: `[Plain][host/path][read_buf][write_buf]`
- `Tls`: `[Tls][host][socket_read(tls.in)][socket_write(tls.out)][app_read][app_write]`
- `TunnelTls`: `[TunnelTls][host][socket_read][socket_write][outer_read][outer_write][inner_read][inner_write]`

All internal slice pointers are pinned before handshake. `destroy()` closes the socket first, tears down TLS state (zeroizing secrets), and frees the entire slab with one `gpa.free(base[0..alloc_len])`. Error unwrapping traverses `inner → outer → stream` to recover concrete TLS alerts and `error.Canceled`, ensuring `zio.withTimeout` translates timeouts accurately.

### 3.2 Middleware State-Machine Invariants

- **`CircuitBreakerTransport`**: Increments `generation` on every state transition. `WrappedExchange` tracks a 3-state `HeadOutcome { pending, succeeded, failed }` so a `5xx` response followed by a body read error is never double-counted; `recordBodyFailure` verifies `token.generation` and accounts for `half_open` probe body failures.
- **`CacheTransport`**: `KeyBucket.variants` appends newest entries at the tail and evicts oldest from the head, so `findMatching` must scan backward from `variants.last`. `revalidateEntryWith304` merges headers outside the lock, re-acquires the lock and verifies `entry.payload == old_payload` to prevent lost concurrent writes, and delegates retention to `cache_policy.evaluateStoreability`. `CachingExchange.teeStreamImpl` uses `peekGreedy(1)` + `toss` to keep tee streaming non-blocking.

### 3.3 Dependency Boundaries & Evolution Seams

- **Transactional TLS reads (`dacheng-zig/tls 0.1.2`)**: Upstream `src/connection.zig`'s `readOneRecord()` reads transactionally via `peekArray(5)` + `peek(record_len)` + `toss(record_len)`. An underlying `error.ReadFailed` no longer poisons `state` into `.failed`, and `Connection.isAtRecordBoundary()` exposes clean frame boundaries. Both `Connection.tryResetIdleReadAfterCancel()` (HTTPS `Expect: 100-continue` timeout fallback) and `Connection.tryRecoverTransientReadError()` (`wss://` frame-boundary `read_idle_timeout` recovery) therefore work uniformly across `.plain`, `.tls`, and `.tunnel_tls`.
- **HTTP/2 (RFC 9113) seam**: `tls_config.zig` already wires `alpn_protocols` and `HandshakeInfo`, and `Transport` hides single-connection vs multiplexed execution from `Client` and all middlewares, allowing a future `h2.zig` without altering upper layers.

### 3.4 Protocol & Routing Quick Reference

- **HTTP/1.1 response framing precedence (RFC 9112 §6.3, `src/h1.zig`)** — first match wins:
  1. `HEAD`, `1xx`/`204`/`304`, or `2xx CONNECT` → `.none` (conservatively disables `keep_alive` on `101`/`CONNECT`, `1xx`/`204`/`304` carrying `Transfer-Encoding`, or `204` carrying a non-zero `Content-Length`).
  2. Both `Transfer-Encoding` and `Content-Length` present → reject with `error.ConflictingFraming` (anti-smuggling).
  3. `Transfer-Encoding` only → requires HTTP/1.1 and sole coding `chunked` (otherwise `error.UnsupportedTransferEncoding`).
  4. `Content-Length` only → all values must be identical non-negative integers (otherwise `error.InvalidContentLength` / `error.ConflictingContentLength`).
  5. Otherwise → `.close_delimited` (not reusable).
- **Redirect method & body transforms (RFC 9110 §15.4, `src/Client.zig`)**: `301`/`302` rewrite `POST → GET` only; `303` rewrites any method other than `GET`/`HEAD` to `GET`; `307`/`308` preserve method and body strictly. Rewriting to `GET` strips the body and `Content-Type`/`Content-Encoding`/`Content-Language`/`Content-Location`. Non-rewindable streaming bodies that must be preserved return `error.CannotReplayBody`.
- **Pool return & stale-connection replay (`src/Pool.zig`)**: Returning a connection requires an exact, error-free body EOF, negotiated `keep_alive`, an open pool, `max_idle_conns > 0`, `max_idle_conns_per_origin > 0`, and age within `max_conn_lifetime`. Transparent single-shot stale-connection replay triggers only when *reused connection ∧ zero response bytes received ∧ idempotent method ∧ rewindable body*; non-idempotent requests are never auto-replayed because peer side effects cannot be ruled out.
- **Proxy × target physical stack & pool bucket matrix (`src/Pool.zig`, `src/Connection.zig`)**:

| Target Scheme | Proxy Type | Physical Layout | `Pool` Bucket Key `(origin, role)` | Request Target Form |
| --- | --- | --- | --- | --- |
| `.http` / `.http_unix` | None (UDS never uses proxies) | `.plain` | `(target, .direct_or_tunnel)` | `origin-form` (`/a`) |
| `.http` | `.http` forward proxy | `.plain` | `(proxy(.http), .http_forward_proxy)` | `absolute-form` (`http://h/a`) |
| `.http` | `.https` forward proxy | `.tls` (to proxy) | `(proxy(.https), .http_forward_proxy)` | `absolute-form` (`http://h/a`) |
| `.http` | `.socks5` (incl. `socks5h`) | `.plain` (tunneled) | `(target, .direct_or_tunnel)` | `origin-form` (no `Proxy-Authorization`) |
| `.https` | None / `.http` `CONNECT` / `.socks5` | `.tls` (to target) | `(target, .direct_or_tunnel)` | `origin-form` (`/a`) |
| `.https` | `.https` `CONNECT` | `.tunnel_tls` (nested TLS) | `(target, .direct_or_tunnel)` | `origin-form` (`/a`) |

### 3.5 Key Architectural Decisions (ADR Summaries)

- **Deep modules grouped by reason to change.** HTTP/1.1 header parsing and framing share stream-boundary state and live together in `h1.zig`; physical dialing, TLS, and pinned heap layouts live together in `Connection.zig`, avoiding fragmented `protocol/` or catch-all `features/` directories. `Client.fetch()` is built on `open()`, and `receiveHead()` automatically finalizes request bodies and transfers the lease so callers cannot get ordering wrong.
- **Single-method `Transport` seam.** Keeping the boundary between `Client` and `Pool` to one `openExchange` vtable method lets high-level logic run deterministically over `MockTransport` without sockets and makes `Cache`, `Retry`, and `CircuitBreaker` cleanly composable.
- **Standalone WebSocket upgrade instead of `Transport.Exchange.hijack()`.** Post-upgrade WebSocket is an exclusive full-duplex connection orthogonal to half-duplex pooled HTTP exchanges. Adding `hijack()` to `Exchange` would leak special cases into every `Transport` middleware and `Pool` slot accounting; instead, `ws.open` / `ws.openWithClient` reuse `Connection` + `h1` directly and stay outside `Pool`.
- **Borrowed views by default for streaming protocols.** `sse.Stream.next()` and `ws.Conn.readMessage()` return views into internal buffers (with `.dupe(gpa)` for explicit ownership) to avoid per-message heap allocations on high-throughput streams.
- **Zero hidden background tasks.** `Pool` evicts expired connections lazily on `acquire`/`release` rather than spawning detached coroutines; long-running services opt in explicitly via `pruneExpired()` or `startReaper()`.

---

## 4. Testing Discipline & Release Checks

### Test Pyramid (Khorikov's Four Pillars)

1. **Sans-IO unit & fuzz tests** (`http`, `h1`, `Decompressor`, `cache_policy`, `proxy` tunnels, `CookieJar`, `multipart`, `sse.Reader`, `ws.Frame`): zero sockets, millisecond runtime, including 1-byte fragmentation and `std.testing.fuzz`.
2. **In-memory transport tests (`MockTransport`)**: cover `Client` and all three middleware state machines. Call `mock.expectDrained()` on multi-step scripts; concurrent workers must count errors explicitly rather than swallowing them with `catch return`.
3. **Loopback integration tests (`MockServer` + `tls_fixtures`)**: reserved for real TCP/TLS/UDS I/O, per-origin queuing, cancellation, and timeouts. Synchronize with condition variables or atomics rather than tight `zio.sleep` margins.
4. **Regression floor**: assert observable contracts rather than private struct internals; every test runs under `std.testing.allocator` with zero leaks.

### Required Pre-Commit / Pre-Release Checks

```bash
zig fmt --check build.zig build.zig.zon rig.zon src/ examples/
zig build test --summary all
zig build test -Doptimize=ReleaseSafe --summary all
zig build examples
zig build example-retry && zig build example-cookies && zig build example-proxy \
  && zig build example-sse && zig build example-websocket && zig build example-middleware && zig build example-uds
```
