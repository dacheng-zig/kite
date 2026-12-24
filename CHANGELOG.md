# Changelog

All notable changes to Kite are documented in this file.

## [0.3.0] - 2026-12-23

### Added
- **TLS Backend (`dacheng-zig/tls v0.1.2`) & Diagnostics (`kite.tls_config`)**:
  - Replaced `std.crypto.tls` with [`dacheng-zig/tls`](https://github.com/dacheng-zig/tls) (`v0.1.2`), adding TLS 1.2/1.3 mTLS (`CertKeyPair`), ALPN (`alpn_protocols`), `verify_ca` / `self_signed` verification modes, `KeyLog` (`SSLKEYLOGFILE`), `Alert`, and `HandshakeInfo` (`Connection.tlsInfo()`, `ws.Conn.tlsInfo()`).
  - Transactional TLS record reads enable idle-read recovery on encrypted connections (HTTPS `Expect: 100-continue` timeouts and `wss://` `read_idle_timeout` at frame boundaries) via `Connection.tryResetIdleReadAfterCancel()` and `Connection.tryRecoverTransientReadError()`.
- **Scheme-Aware Proxy Routing & Explicit Proxy DX (`kite.proxy`)**:
  - Extracted proxy parsing and tunneling into `kite.proxy` with `ProxyConfig.parse()` / `ProxyConfig.resolve()`, lowercase-first env lookup precedence, and extended `NO_PROXY` matching (IPv4/IPv6 CIDR, `*.` wildcards, canonical IPv6 literals, FQDN trailing dots).
  - Added separate `http_proxy`, `https_proxy`, fallback `proxy`, and `no_proxy` fields on `Pool.Config` and `ws.ConnectOptions`, plus runtime helpers `initDefaultProxies()`, `setProxy()`, `setHttpProxy()`, `setHttpsProxy()`, and `setNoProxy()` on `Client` and `Pool` (guarded by `Pool.acquireConfigLease()`).
  - Added `Client.initWithTransportAndPool()` so middleware-wrapped clients retain proxy configuration and `ws.openWithClient()` / `ws.connectWithClient()` inheritance.
- **Full-Control SSE & WebSocket Open APIs**:
  - Added `sse.open()` returning `OpenResult` (`.stream` or live `.response: Client.StreamResponse`) and `sse.Stream.takeRejectedResponse()` for inspecting non-SSE/error responses (e.g., `401`/`429` or MCP JSON fallbacks).
  - Added `ws.open()` and `ws.openWithClient()` returning `OpenResult` (`.conn` or live `RejectedResponse` with `.status()`, `.headers()`, `.reader()`, `.readAll()`), plus `Message.dupe()` → `OwnedMessage`.
- **Compression, Caching, Cookies & Multipart**:
  - Added opt-in checksum-verified `zstd` decompression (`Client.Config.enable_zstd` / `RequestOptions.enable_zstd`, default `false`) via the internal `Decompressor` module with lazy window allocation and keep-alive chunk-terminator draining.
  - Added `CacheTransport.invalidate(origin, target)`, `CacheTransport.Config.cache_cookie_requests` (default `false`), and extracted RFC 9111 rules into the internal `cache_policy` module.
  - Added `RetryBudget.refundRetry()` / `availableTokens()`, `CookieJar.PublicSuffixHook` for stateful PSL checks, `StreamResponse.finalUrl()`, and `multipart.Boundary` (`generate`, `fromSlice`, `contentTypeHeader`) with build-options-derived boundary prefix.
- **Testing Helpers & Documentation**:
  - Exported `kite.testing` (`MockTransport` with `expectDrained()` / `remainingCount()`, `MockServer` with `startTls()` / `TlsStream` / `httpsOrigin()`, and `tls_fixtures`).
  - Added bilingual documentation ([docs/guide.md](docs/guide.md), [docs/guide.zh_CN.md](docs/guide.zh_CN.md), [docs/architecture.md](docs/architecture.md), [docs/architecture.zh_CN.md](docs/architecture.zh_CN.md), [README.zh_CN.md](README.zh_CN.md)), refreshed [README.md](README.md), and added GitHub Actions CI.

### Changed
- **Breaking — Standard Library Type Alignment (`kite.http`)**:
  - Aliased `Status` to `std.http.Status`, `Version` to `std.http.Version`, and `Header` to `std.http.Header`; replaced `Status` methods with top-level helpers (`statusCode`, `statusFromInt`, `statusIsInformational`, `statusIsSuccess`, `statusIsRedirect`, `statusForbidsResponseBody`, `statusReasonPhrase`).
  - Refactored `Origin` into a tagged union (`.net` / `.unix`) with `NetScheme`, `Origin.initNet()`, and `Origin.initUnix()`.
- **Breaking — API Refinements**:
  - Changed `ws.Message` from a struct with `Kind` to a tagged union (`.text`, `.binary`, `.pong`, `.close`), and changed `ws.Conn.close()` to accept `?CloseCode` instead of `?u16`.
  - Changed `RequestOptions.expect_continue_timeout` from `?zio.Timeout` to `?zio.Duration`.
  - Refactored `multipart.Builder` and `multipart.StreamWriter` to take explicit `io: std.Io` / `Boundary` (removing allocator ownership and `deinit()` from `StreamWriter`).
  - Renamed `CaStore.ensureLoaded` / `reloadSystem` to `ensureSystemLoaded` / `loadSystem` and moved TLS types into `kite.tls_config` (re-exported at package root).
  - Lowered `minimum_zig_version` in `build.zig.zon` from `0.17.1` to `0.17.0` and updated the `zio` dependency URL to the GitHub tag archive tarball.

### Fixed
- **Cancellation, Pool & Privacy Hardening**:
  - Preserved `zio` cancellation across `Transport.drainSmallBody()` timeout scopes via `unwrapReadError()`, and enforced cancel-safe `lockUncancelable` cleanup across `Pool`, `CacheTransport`, `CircuitBreakerTransport`, and `RetryBudget`.
  - Made `CaStore.addCertsFromPem()` / `addCertsFromFile()` atomic on malformed PEM or OOM, and preserved custom CAs added before lazy system-root loading.
  - Hardened `CacheTransport` to bypass both `Cookie` and `Authorization` requests by default and guarded `304` revalidation against concurrent write races.
  - Centralized `Transport.isLocalClientError()` so local validation/config errors never trigger retries or trip `CircuitBreakerTransport`.

## [0.2.0] - 2026-11-23

### Added
- **Server-Sent Events (`kite.sse`)**:
  - Sans-IO WHATWG §9.2 `text/event-stream` incremental `sse.Reader` with SIMD slice scanning, stream-start UTF-8 BOM stripping, split CRLF/CR/LF handling, and `max_line_bytes` / `max_event_bytes` OOM caps.
  - High-level `sse.Stream` supporting GET and POST+body (LLM token streams & MCP Streamable HTTP), `Content-Type` validation, `204 No Content` clean termination, `Last-Event-ID` + `retry:` auto-reconnect, transient `429`/`502`/`503`/`504` `Retry-After` recovery, and `rejected_status` diagnostics.
- **Full-Duplex WebSocket Client (`kite.ws`)**:
  - RFC 6455 client supporting `ws://`, `wss://`, and `ws+unix://` via `ws.connect` and `ws.connectWithClient` (inheriting CA store, proxy, UDS, SSRF `AddressFilter`, and `CookieJar`).
  - Zero-loss HTTP/1.1 `101 Switching Protocols` handoff preserving piggybacked leftover bytes, handshake redirects, subprotocol validation, `rejected_status` diagnostics, `read_idle_timeout`, `sendFragmented`, concurrent write mutex, fragmented UTF-8 reassembly, interleaved Ping/auto-Pong, and IANA `1012`/`1013`/`1014` close codes.
  - RFC 7692 `permessage-deflate` bidirectional compression (`client_no_context_takeover; server_no_context_takeover`) with lazily heap-allocated workspace (protects `zio`'s 256 KiB coroutine stacks), Zip Bomb decompression cap, and 64 KiB incremental frame reads against memory-amplification DoS.
- **Unix Domain Socket Support**:
  - `http+unix://<percent-encoded-path>/...` URL routing with case-sensitive path pooling and default `Host: localhost`.
  - Explicit `Pool.Config.unix_socket_path` / `Connection.ConnectOptions.unix_socket_path` preserving logical URL `Host` headers and Keep-Alive reuse.
  - Security guard blocking network `http://`/`https://` 3xx redirects to `http+unix://` (`error.UnixSocketRedirectBlocked`).
- **Proxy Extensions (SOCKS5 / SOCKS5h & HTTPS TLS-to-Proxy)**:
  - `ProxyConfig.Scheme` supporting `.http`, `.https`, `.socks5`, and `.socks5h` with full `ProxyConfig.fromEnv()` parsing.
  - RFC 1928 + RFC 1929 SOCKS5/SOCKS5h handshakes (remote DNS via `ATYP=0x03`, local DNS with `AddressFilter`, zero `Proxy-Authorization` header leakage).
  - HTTPS TLS-to-Proxy support for plain HTTP targets (single outer TLS), `ws://` CONNECT tunnels over outer TLS, and HTTPS targets via single-allocation heap-pinned double-TLS `TunnelTls`.
- **Composable `Transport` Middlewares**:
  - `CacheTransport`: RFC 9111 private in-memory HTTP cache (`Cache-Control` `max-age`/`no-store`/`no-cache`/`only-if-cached`, `Expires`/`Date`/`Age`, multi-variant `Vary` buckets with empty-bucket reclamation, `ETag`/`Last-Modified` `304` revalidation, unsafe-method + `Location`/`Content-Location` invalidation, LRU caps, EOF-only commit).
  - `CircuitBreakerTransport`: per-origin 3-state circuit breaker (`closed` / `open` / `half_open`) with concurrent probe limits, cancel-safe slot release, LRU origin bounds, lock-free `StateChangeHook`, and fail-fast synergy with `RetryTransport`.
- **Examples**:
  - New offline runnable examples (`example-sse`, `example-websocket`, `example-middleware`, `example-uds`, plus expanded SOCKS5h coverage in `example-proxy`).

## [0.1.0] - 2026-11-23

### Added
- Initial production-hardened async HTTP/1.1 client for Zig `0.17.1` + `zio` `v0.20.1`:
  - Core modules: `http`, `h1`, `Transport`, `Connection`, `Pool`, `Client`.
  - Extensions: `RetryTransport` (+ `RetryBudget`), `CookieJar` (RFC 6265), `multipart` (`Builder` + `StreamWriter`), HTTP forward / `CONNECT` proxy (`NO_PROXY` + `fromEnv`), `Trace` timing hooks, Happy Eyeballs, SSRF `AddressFilter`, and 10 runnable examples.
