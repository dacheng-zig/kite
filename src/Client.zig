//! High-level async HTTP/1.1 client facade.
//!
//! Orchestrates logical requests across:
//! - Automatic redirects (301/302/303/307/308, RFC 3986 relative resolution,
//!   cross-origin stripping of `Authorization`, `Cookie`, `Proxy-Authorization`, `Host`)
//! - Transparent content decompression (`gzip`, `deflate`, `zstd`) using
//!   heap-pinned decompression buffers (keeping zio coroutine stacks small)
//! - Scoped total / connect / response-header timeouts via `zio.withTimeout`
//! - Dual API: one-shot `fetch()` (buffered with default 16 MiB OOM cap) and
//!   streaming `open()` -> `PendingRequest` -> `StreamResponse`.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

const kite_build_options = @import("kite_build_options");
const zio = @import("zio");
const http = @import("http.zig");
const h1 = @import("h1.zig");
const Pool = @import("Pool.zig");
const Transport = @import("Transport.zig");
const CookieJar = @import("CookieJar.zig");
const Decompressor = @import("Decompressor.zig");

const Client = @This();

const default_max_body_bytes_val: usize = 16 * 1024 * 1024;
pub const default_max_body_bytes: usize = default_max_body_bytes_val;
const redirect_drain_limit: usize = 4 * 1024;
const redirect_drain_timeout: zio.Duration = .fromSeconds(1);

pub const MaxBody = union(enum) {
    /// Uses `Client.Config.default_max_body_bytes` (default 16 MiB).
    default,
    /// Explicit byte cap for this `fetch()` call.
    limited: usize,
    /// Disables the buffered body cap for this call.
    unlimited,
};

pub const RedirectDecision = enum {
    /// Proceed with following the redirect.
    follow,
    /// Stop following and return the 3xx response directly to the caller.
    stop,
};

/// Borrowed redirect metadata passed to `CheckRedirect.check`.
/// `from_url`, `to_url`, and `to_origin` borrow temporary hop buffers and are valid
/// only for the duration of the callback.
pub const RedirectInfo = struct {
    status: http.Status,
    from_url: []const u8,
    to_url: []const u8,
    to_origin: http.Origin,
    /// 1-based redirect hop count.
    hops: u8,
};

/// Optional callback invoked before following each HTTP redirect.
/// Return `.follow` to proceed, `.stop` to return the 3xx response directly,
/// or an error (e.g. `error.RedirectBlocked`) to abort the request.
pub const CheckRedirect = struct {
    ctx: ?*anyopaque = null,
    check: *const fn (ctx: ?*anyopaque, info: RedirectInfo) anyerror!RedirectDecision,
};

pub const Config = struct {
    connect_timeout: zio.Timeout = .fromSeconds(5),
    response_header_timeout: zio.Timeout = .fromSeconds(10),
    /// Per-read idle timeout while streaming a response body (guards against Slowloris).
    read_idle_timeout: zio.Timeout = .none,
    /// Total deadline covering redirects, headers, and body reading in `fetch()`.
    default_timeout: zio.Timeout = .fromSeconds(30),
    /// Maximum automatic redirect hops (0 disables redirect following).
    max_redirects: u8 = 10,
    /// Optional redirect policy hook (e.g. block cross-domain or private-host redirects).
    check_redirect: ?CheckRedirect = null,
    /// Automatically send `Accept-Encoding: gzip, deflate` (plus `zstd` when `enable_zstd = true`)
    /// unless the caller set `Accept-Encoding` or `Range`, and transparently decompress matching responses.
    auto_decompress: bool = true,
    /// Opt-in for `zstd` in `Accept-Encoding` and transparent `zstd` decompression.
    /// Disabled by default because Zig's `std.compress.zstd` requires an 8.125 MiB window per
    /// active non-empty zstd response.
    enable_zstd: bool = false,
    /// Default body size cap for `fetch()` (`null` = unlimited).
    default_max_body_bytes: ?usize = default_max_body_bytes,
    /// Default `User-Agent` header sent when caller did not specify one (`null` omits it).
    user_agent: ?[]const u8 = kite_build_options.name ++ "/" ++ kite_build_options.version,
    /// Optional RFC 6265 cookie jar shared across requests and redirect hops.
    /// Skipped on a request (and same-origin redirects) if the caller supplies an explicit `Cookie` header.
    cookie_jar: ?*CookieJar = null,
    parse_options: h1.ParseOptions = .{},
    pool: Pool.Config = .{},
};

pub const RequestOptions = struct {
    method: http.Method = .GET,
    url: []const u8,
    headers: []const http.Header = &.{},
    body: Transport.RequestBody = .none,
    /// In `fetch()`: overrides `Config.default_timeout` for the full request + redirects + body read.
    /// In `open()`: when explicitly set, enforces a shared deadline across `open()` and `receiveHead()`
    /// (including redirects); body streaming after `receiveHead()` uses `read_idle_timeout` or
    /// caller-scoped `zio.withTimeout`.
    timeout: ?zio.Timeout = null,
    /// Overrides `Config.connect_timeout` for this request.
    connect_timeout: ?zio.Timeout = null,
    /// Overrides `Config.response_header_timeout` for this request.
    response_header_timeout: ?zio.Timeout = null,
    /// Overrides `Config.read_idle_timeout` for this request.
    read_idle_timeout: ?zio.Timeout = null,
    /// When non-null on a body-bearing request, sends `Expect: 100-continue` and waits
    /// up to this duration for `100 Continue` or an early rejection before sending the body.
    expect_continue_timeout: ?zio.Duration = null,
    /// Overrides `Config.max_redirects` for this request.
    max_redirects: ?u8 = null,
    /// Overrides `Config.check_redirect` for this request.
    check_redirect: ?CheckRedirect = null,
    /// Overrides `Config.auto_decompress` for this request (always suppressed when `Range` is set).
    auto_decompress: ?bool = null,
    /// Overrides `Config.enable_zstd` for this request.
    enable_zstd: ?bool = null,
    /// Overrides `Config.default_max_body_bytes` for `fetch()` (ignored by streaming `open()`).
    max_body_bytes: MaxBody = .default,
    /// Sends `Connection: close` and disables keep-alive reuse for this request.
    close_connection: bool = false,
};

pub const FormField = struct {
    name: []const u8,
    value: []const u8,
};

/// Buffered response returned by `Client.fetch()`.
///
/// The underlying network connection has already been returned to the pool (or
/// closed) before `fetch()` returns; `deinit()` simply frees owned memory.
pub const Response = struct {
    gpa: Allocator,
    status: http.Status,
    reason: []const u8,
    headers: http.Headers,
    body: []u8,
    final_url: []u8,
    /// True when Kite transparently decompressed the response body (in which case
    /// the original `Content-Encoding` and compressed `Content-Length` headers
    /// have been removed from `headers`).
    decompressed: bool = false,

    pub fn deinit(self: *Response) void {
        self.gpa.free(self.reason);
        self.headers.deinit(self.gpa);
        self.gpa.free(self.body);
        self.gpa.free(self.final_url);
        self.* = undefined;
    }

    /// Parses the buffered response body as JSON using `std.json.parseFromSlice`.
    pub fn json(
        self: *const Response,
        comptime T: type,
        gpa: Allocator,
        options: std.json.ParseOptions,
    ) !std.json.Parsed(T) {
        return std.json.parseFromSlice(T, gpa, self.body, options);
    }
};

/// Active streaming response holding a linear `Transport.Exchange` lease.
///
/// Always `defer stream.deinit()`. Dropping before reading the body to EOF
/// discards the underlying connection instead of returning it dirty.
pub const StreamResponse = struct {
    gpa: Allocator,
    exchange: Transport.Exchange,
    head: *const h1.ResponseHead,
    /// Present when `isDecompressed() == true` (with compressed `Content-Encoding`
    /// and `Content-Length` stripped, matching `Client.fetch()`).
    cleaned_headers: ?http.Headers = null,
    final_url: []u8,
    decompressor: ?*Decompressor = null,

    pub fn status(self: *const StreamResponse) http.Status {
        return self.head.status;
    }

    pub fn reason(self: *const StreamResponse) []const u8 {
        return self.head.reason;
    }

    pub fn finalUrl(self: *const StreamResponse) []const u8 {
        return self.final_url;
    }

    pub fn headers(self: *const StreamResponse) *const http.Headers {
        if (self.cleaned_headers) |*h| return h;
        return &self.head.headers;
    }

    /// True if `reader()` transparently decompresses the wire response body.
    pub fn isDecompressed(self: *const StreamResponse) bool {
        return self.decompressor != null;
    }

    pub fn reader(self: *StreamResponse) *Reader {
        if (self.decompressor) |dec| return dec.reader();
        return self.exchange.reader();
    }

    pub fn unwrapReadError(self: *const StreamResponse) ?anyerror {
        if (self.decompressor) |dec| {
            // Skip generic `ReadFailed` from the codec wrapper so we fall back to the
            // underlying transport's concrete socket/timeout/framing error.
            if (dec.unwrapError()) |de_err| {
                if (de_err != error.ReadFailed) return de_err;
            }
        }
        return self.exchange.unwrapReadError();
    }

    /// Reads the entire remaining stream into an owned slice, enforcing `max_bytes`.
    pub fn readAll(self: *StreamResponse, gpa: Allocator, max_bytes: ?usize) ![]u8 {
        const limit: std.Io.Limit = if (max_bytes) |n| .limited(n) else .unlimited;
        return self.reader().allocRemaining(gpa, limit) catch |err| switch (err) {
            error.StreamTooLong => return error.BodyTooLarge,
            error.ReadFailed => return self.unwrapReadError() orelse error.ReadFailed,
            error.OutOfMemory => return error.OutOfMemory,
        };
    }

    pub fn deinit(self: *StreamResponse) void {
        if (self.decompressor) |dec| {
            dec.destroy();
            self.decompressor = null;
        }
        if (self.cleaned_headers) |*h| {
            h.deinit(self.gpa);
            self.cleaned_headers = null;
        }
        self.exchange.deinit();
        if (self.final_url.len > 0) {
            self.gpa.free(self.final_url);
            self.final_url = &.{};
        }
    }
};

/// In-flight streaming request returned by `Client.open()`.
///
/// For streaming bodies (`stream_fixed` / `stream_chunked`), write via `writer()`
/// and then call `receiveHead()` (which auto-finishes the request body and transfers
/// ownership of the connection lease into `StreamResponse`).
pub const PendingRequest = struct {
    client: *Client,
    exchange: ?Transport.Exchange,
    current_url: []u8,
    current_origin: ?http.Origin,
    /// Borrowed slice into `current_url` (or static `"/"`) for the active hop's request-target.
    current_target: []const u8,
    method: http.Method,
    headers: http.Headers,
    body: Transport.RequestBody,
    connect_timeout: zio.Timeout,
    response_header_timeout: zio.Timeout,
    read_idle_timeout: zio.Timeout,
    expect_continue_timeout: ?zio.Duration,
    open_deadline: ?zio.Timestamp = null,
    max_redirects: u8,
    check_redirect: ?CheckRedirect = null,
    auto_decompress: bool,
    enable_zstd: bool,
    caller_set_accept_encoding: bool,
    caller_set_cookie: bool,
    close_connection: bool,

    /// Returns the framed request body writer.
    /// Precondition: only valid for `.stream_fixed` / `.stream_chunked` requests before `receiveHead()`.
    pub fn writer(self: *PendingRequest) *Writer {
        return self.exchange.?.writer();
    }

    pub fn unwrapWriteError(self: *const PendingRequest) ?anyerror {
        const ex = &(self.exchange orelse return null);
        return ex.unwrapWriteError();
    }

    /// Finishes sending any open request body, follows redirects according to
    /// RFC 9110 §15.4, sets up transparent decompression when negotiated, and
    /// transfers ownership of the connection lease to the returned `StreamResponse`.
    pub fn receiveHead(self: *PendingRequest) !StreamResponse {
        if (self.open_deadline) |dl| {
            return zio.withTimeout(.{ .deadline = dl }, receiveHeadInner, .{self});
        }
        return self.receiveHeadInner();
    }

    fn receiveHeadInner(self: *PendingRequest) !StreamResponse {
        var hops: u8 = 0;

        while (true) {
            var ex = self.exchange orelse return error.AlreadyReceived;
            const head = ex.receiveHead() catch |err| {
                self.exchange = ex;
                return err;
            };

            // Persist any Set-Cookie headers into the optional CookieJar before
            // deciding whether to follow a redirect so login-then-redirect works seamlessly.
            if (self.client.config.cookie_jar) |jar| {
                try jar.storeFromHeaders(self.current_origin.?, self.current_target, &head.headers);
            }

            if (http.statusIsRedirect(head.status) and self.max_redirects > 0) {
                if (head.headers.get("Location")) |location| {
                    if (hops >= self.max_redirects) {
                        self.exchange = ex;
                        return error.TooManyRedirects;
                    }
                    hops += 1;

                    const follow_next = try self.prepareRedirectHop(head.status, location, hops);
                    if (follow_next) |next| {
                        var next_owned = true;
                        errdefer if (next_owned) {
                            self.client.gpa.free(next.url);
                            var next_o = next.origin;
                            next_o.deinitOwned(self.client.gpa);
                        };

                        // Drain only small 3xx stubs (up to redirect_drain_limit, capped at 1s)
                        // so keep-alive stays reusable without slow 3xx bodies stalling redirects.
                        const DrainOp = struct {
                            fn run(exchange: *Transport.Exchange) zio.Cancelable!void {
                                exchange.drainSmallBody(redirect_drain_limit);
                                if (exchange.unwrapReadError()) |read_err| {
                                    if (read_err == error.Canceled) return error.Canceled;
                                }
                                try zio.checkCancel();
                            }
                        };
                        const drain_timeout: zio.Timeout = switch (self.response_header_timeout) {
                            .none => .{ .duration = redirect_drain_timeout },
                            .duration => |d| .{ .duration = .fromNanoseconds(@min(d.toNanoseconds(), redirect_drain_timeout.toNanoseconds())) },
                            .deadline => self.response_header_timeout,
                        };
                        zio.withTimeout(drain_timeout, DrainOp.run, .{&ex}) catch |err| switch (err) {
                            error.Timeout => {},
                            error.Canceled => {
                                ex.deinit();
                                self.exchange = null;
                                return error.Canceled;
                            },
                        };
                        ex.deinit();
                        self.exchange = null;

                        self.client.gpa.free(self.current_url);
                        if (self.current_origin) |*old_o| old_o.deinitOwned(self.client.gpa);
                        self.current_url = next.url;
                        self.current_origin = next.origin;
                        self.current_target = next.target;
                        self.method = next.method;
                        self.body = next.body;
                        next_owned = false;

                        self.exchange = try self.openHopExchange(self.current_origin.?, self.current_target);
                        continue;
                    }
                    // `check_redirect` returned `.stop`: fall through and return this 3xx response.
                }
            }

            // Final non-redirect response: linearly transfer Exchange and URL to StreamResponse.
            self.exchange = null;
            errdefer ex.deinit();

            const final_url = self.current_url;
            self.current_url = &.{};
            self.current_target = &.{};
            errdefer self.client.gpa.free(final_url);

            var dec: ?*Decompressor = null;
            errdefer if (dec) |d| d.destroy();
            var cleaned_headers: ?http.Headers = null;
            errdefer if (cleaned_headers) |*h| h.deinit(self.client.gpa);

            const has_body = switch (head.framing) {
                .none => false,
                .fixed => |n| n > 0,
                .chunked, .close_delimited => true,
            };
            if (self.auto_decompress and !self.caller_set_accept_encoding and has_body) {
                if (Decompressor.parseContentEncoding(&head.headers)) |kind| {
                    if (kind != .zstd or self.enable_zstd) {
                        dec = try Decompressor.create(self.client.gpa, ex.reader(), kind);
                        var ch = try head.headers.clone(self.client.gpa);
                        _ = ch.removeAll("Content-Encoding");
                        _ = ch.removeAll("Content-Length");
                        cleaned_headers = ch;
                    }
                }
            }

            return .{
                .gpa = self.client.gpa,
                .exchange = ex,
                .head = head,
                .cleaned_headers = cleaned_headers,
                .final_url = final_url,
                .decompressor = dec,
            };
        }
    }

    pub fn deinit(self: *PendingRequest) void {
        if (self.exchange) |*ex| {
            ex.deinit();
            self.exchange = null;
        }
        if (self.current_origin) |*o| {
            o.deinitOwned(self.client.gpa);
            self.current_origin = null;
        }
        if (self.current_url.len > 0) {
            self.client.gpa.free(self.current_url);
            self.current_url = &.{};
        }
        self.headers.deinit(self.client.gpa);
    }

    const NextHop = struct {
        url: []u8,
        origin: http.Origin,
        target: []const u8,
        method: http.Method,
        body: Transport.RequestBody,
    };

    fn prepareRedirectHop(self: *PendingRequest, status: http.Status, location: []const u8, hops: u8) !?NextHop {
        const gpa = self.client.gpa;

        const prev_uri = try std.Uri.parse(self.current_url);
        const prev_origin = self.current_origin.?;

        const next_url = try http.resolveRedirectUrl(gpa, prev_uri, location);
        errdefer gpa.free(next_url);

        const next_uri = try std.Uri.parse(next_url);
        var next_host_buf: [http.Origin.max_host_len]u8 = undefined;
        const next_origin = try http.Origin.fromUri(next_uri, &next_host_buf);

        try http.validateRedirectOrigin(prev_origin, next_origin);

        if (self.check_redirect) |hook| {
            const decision = try hook.check(hook.ctx, .{
                .status = status,
                .from_url = self.current_url,
                .to_url = next_url,
                .to_origin = next_origin,
                .hops = hops,
            });
            if (decision == .stop) {
                gpa.free(next_url);
                return null;
            }
        }

        // RFC 9110 §15.4 method and body transition rules:
        // - 301/302: rewrite POST -> GET and drop body; preserve other methods.
        // - 303: rewrite any non-GET/HEAD -> GET and drop body.
        // - 307/308: strictly preserve method and body.
        const convert_to_get = switch (status) {
            .moved_permanently, .found => self.method.eql(.POST),
            .see_other => !self.method.eql(.GET) and !self.method.eql(.HEAD),
            .temporary_redirect, .permanent_redirect => false,
            else => false,
        };

        const next_method: http.Method = if (convert_to_get) .GET else self.method;
        const next_body: Transport.RequestBody = if (convert_to_get) .none else self.body;

        if (!next_body.isRewindable()) {
            return error.CannotReplayBody;
        }

        if (convert_to_get) {
            _ = self.headers.removeAll("Content-Type");
            _ = self.headers.removeAll("Content-Encoding");
            _ = self.headers.removeAll("Content-Language");
            _ = self.headers.removeAll("Content-Location");
        }

        if (!prev_origin.eql(next_origin)) {
            http.stripCrossOriginSensitiveHeaders(&self.headers);
            self.caller_set_cookie = false;
        }

        const next_target = try http.extractRequestTarget(next_url);

        // Refresh jar-managed Cookie header for the next hop's exact (origin, path).
        if (self.client.config.cookie_jar) |jar| {
            if (!self.caller_set_cookie) {
                _ = self.headers.removeAll("Cookie");
                if (try jar.cookieHeaderAlloc(gpa, next_origin, next_target)) |cookie_val| {
                    defer gpa.free(cookie_val);
                    try self.headers.append(gpa, "Cookie", cookie_val);
                }
            }
        }

        var next_origin_owned = try next_origin.dupeOwned(gpa);
        errdefer next_origin_owned.deinitOwned(gpa);

        return .{
            .url = next_url,
            .origin = next_origin_owned,
            .target = next_target,
            .method = next_method,
            .body = next_body,
        };
    }

    fn openHopExchange(self: *PendingRequest, origin: http.Origin, target: []const u8) !Transport.Exchange {
        return self.client.activeTransport().openExchange(.{
            .method = self.method,
            .origin = origin,
            .target = target,
            .headers = self.headers.items(),
            .body = self.body,
            .parse_options = self.client.config.parse_options,
            .connect_timeout = self.connect_timeout,
            .response_header_timeout = self.response_header_timeout,
            .read_idle_timeout = self.read_idle_timeout,
            .expect_continue_timeout = self.expect_continue_timeout,
            .close_connection = self.close_connection,
        });
    }
};

/// Transport ownership model for `Client`: either an embedded `Pool` owned and
/// destroyed by `Client`, or a caller-supplied `Transport` (with an optional
/// attached `*Pool` for proxy configuration and `ws.connectWithClient`).
pub const Backend = union(enum) {
    owned: Pool,
    custom: struct {
        transport: Transport,
        pool: ?*Pool = null,
    },
};

gpa: Allocator,
io: std.Io,
config: Config,
backend: Backend,

/// Initializes a `Client` backed by its own built-in `Pool`.
/// Safe to return by value (never stores internal self-pointers).
pub fn init(gpa: Allocator, io: std.Io, config: Config) Client {
    return .{
        .gpa = gpa,
        .io = io,
        .config = config,
        .backend = .{ .owned = Pool.init(gpa, io, config.pool) },
    };
}

/// Initializes a `Client` backed by a caller-supplied `Transport` (e.g. `MockTransport`
/// or a middleware chain).
pub fn initWithTransport(gpa: Allocator, io: std.Io, tr: Transport, config: Config) Client {
    return .{
        .gpa = gpa,
        .io = io,
        .config = config,
        .backend = .{ .custom = .{ .transport = tr, .pool = null } },
    };
}

/// Initializes a `Client` backed by a caller-supplied `Transport` that wraps `pool`
/// (e.g. `CacheTransport -> RetryTransport -> CircuitBreakerTransport -> Pool`), attaching
/// `pool` so proxy setters and `ws.openWithClient`/`ws.connectWithClient` act on it.
pub fn initWithTransportAndPool(gpa: Allocator, io: std.Io, tr: Transport, pool: *Pool, config: Config) Client {
    return .{
        .gpa = gpa,
        .io = io,
        .config = config,
        .backend = .{ .custom = .{ .transport = tr, .pool = pool } },
    };
}

pub fn deinit(self: *Client) void {
    switch (self.backend) {
        .owned => |*p| p.deinit(),
        .custom => {},
    }
    self.* = undefined;
}

/// Returns the active `Pool` if this `Client` owns one or was constructed with
/// `initWithTransportAndPool`, or `null` for standalone custom transports.
pub fn activePool(self: *Client) ?*Pool {
    return switch (self.backend) {
        .owned => |*p| p,
        .custom => |c| c.pool,
    };
}

/// Explicitly populates unset proxy settings on the active `Pool` from standard environment
/// variables (`http_proxy`/`HTTP_PROXY`, `https_proxy`/`HTTPS_PROXY`,
/// `all_proxy`/`ALL_PROXY`, `no_proxy`/`NO_PROXY`).
///
/// Fails with `error.NoPoolAttached` when no `Pool` is attached, or `error.PoolBusy` if
/// exchanges are active; closes idle pooled connections on success.
pub fn initDefaultProxies(self: *Client, env_map: *const std.process.Environ.Map) !void {
    const p = self.activePool() orelse return error.NoPoolAttached;
    return p.initDefaultProxies(env_map);
}

/// Parses a proxy URL (`http://`, `https://`, `socks5://`, `socks5h://`, or bare `host:port`)
/// and installs it as the fallback proxy on the active `Pool` (closes idle connections; fails
/// with `error.PoolBusy` if exchanges are active).
pub fn setProxy(self: *Client, raw_url: []const u8) !void {
    const p = self.activePool() orelse return error.NoPoolAttached;
    return p.setProxy(raw_url);
}

/// Installs a proxy specifically for `http://` (and `ws://`) requests on the active `Pool`.
pub fn setHttpProxy(self: *Client, raw_url: []const u8) !void {
    const p = self.activePool() orelse return error.NoPoolAttached;
    return p.setHttpProxy(raw_url);
}

/// Installs a proxy specifically for `https://` (and `wss://`) requests on the active `Pool`.
pub fn setHttpsProxy(self: *Client, raw_url: []const u8) !void {
    const p = self.activePool() orelse return error.NoPoolAttached;
    return p.setHttpsProxy(raw_url);
}

/// Installs a comma-separated `NO_PROXY` rule list on the active `Pool`.
pub fn setNoProxy(self: *Client, raw_list: []const u8) !void {
    const p = self.activePool() orelse return error.NoPoolAttached;
    return p.setNoProxy(raw_list);
}

pub fn activeTransport(self: *Client) Transport {
    return switch (self.backend) {
        .owned => |*p| p.transport(),
        .custom => |c| c.transport,
    };
}

/// Opens a streaming HTTP request. Caller must `defer req.deinit()`.
/// Precondition: borrowed slices in `opts.body.bytes` and custom `opts.method` must
/// remain alive until `receiveHead()` finishes (needed if a 307/308 redirect replays them).
/// Unlike `fetch()`, `Config.default_timeout` is not applied automatically; pass `opts.timeout`
/// or `opts.read_idle_timeout` to bound streaming operations.
pub fn open(self: *Client, opts: RequestOptions) !PendingRequest {
    const deadline: ?zio.Timestamp = if (opts.timeout) |t| switch (t) {
        .none => null,
        .duration => |d| .{ .value = zio.Timestamp.now(.awake).value +| d.value },
        .deadline => |dl| dl,
    } else null;

    if (deadline) |dl| {
        return zio.withTimeout(.{ .deadline = dl }, openInner, .{ self, opts, deadline });
    }
    return self.openInner(opts, null);
}

fn openInner(self: *Client, opts: RequestOptions, open_deadline: ?zio.Timestamp) !PendingRequest {
    const uri = try std.Uri.parse(opts.url);
    var host_buf: [http.Origin.max_host_len]u8 = undefined;
    const origin = try http.Origin.fromUri(uri, &host_buf);

    const url_copy = try http.formatNormalizedUri(self.gpa, uri);
    errdefer self.gpa.free(url_copy);

    const auto_decompress = opts.auto_decompress orelse self.config.auto_decompress;
    const enable_zstd = opts.enable_zstd orelse self.config.enable_zstd;
    var headers: http.Headers = .empty;
    errdefer headers.deinit(self.gpa);

    var caller_set_accept_encoding = false;
    var caller_set_range = false;
    var caller_set_user_agent = false;
    var caller_set_cookie = false;
    for (opts.headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "Accept-Encoding")) caller_set_accept_encoding = true;
        if (std.ascii.eqlIgnoreCase(h.name, "Range")) caller_set_range = true;
        if (std.ascii.eqlIgnoreCase(h.name, "User-Agent")) caller_set_user_agent = true;
        if (std.ascii.eqlIgnoreCase(h.name, "Cookie")) caller_set_cookie = true;
        try headers.append(self.gpa, h.name, h.value);
    }

    // Do not advertise Accept-Encoding on Range requests so servers apply byte offsets
    // to the uncompressed representation rather than compressed bytes.
    const effective_auto_decompress = auto_decompress and !caller_set_range;
    if (effective_auto_decompress and !caller_set_accept_encoding) {
        const ae = if (enable_zstd) "gzip, deflate, zstd" else "gzip, deflate";
        try headers.append(self.gpa, "Accept-Encoding", ae);
    }
    if (!caller_set_user_agent) {
        if (self.config.user_agent) |ua| {
            try headers.append(self.gpa, "User-Agent", ua);
        }
    }

    const target = try http.extractRequestTarget(url_copy);
    if (self.config.cookie_jar) |jar| {
        if (!caller_set_cookie) {
            if (try jar.cookieHeaderAlloc(self.gpa, origin, target)) |cookie_val| {
                defer self.gpa.free(cookie_val);
                try headers.append(self.gpa, "Cookie", cookie_val);
            }
        }
    }

    var origin_owned = try origin.dupeOwned(self.gpa);
    errdefer origin_owned.deinitOwned(self.gpa);

    var req: PendingRequest = .{
        .client = self,
        .exchange = null,
        .current_url = url_copy,
        .current_origin = origin_owned,
        .current_target = target,
        .method = opts.method,
        .headers = headers,
        .body = opts.body,
        .connect_timeout = opts.connect_timeout orelse self.config.connect_timeout,
        .response_header_timeout = opts.response_header_timeout orelse self.config.response_header_timeout,
        .read_idle_timeout = opts.read_idle_timeout orelse self.config.read_idle_timeout,
        .expect_continue_timeout = opts.expect_continue_timeout,
        .open_deadline = open_deadline,
        .max_redirects = opts.max_redirects orelse self.config.max_redirects,
        .check_redirect = opts.check_redirect orelse self.config.check_redirect,
        .auto_decompress = effective_auto_decompress,
        .enable_zstd = enable_zstd,
        .caller_set_accept_encoding = caller_set_accept_encoding,
        .caller_set_cookie = caller_set_cookie,
        .close_connection = opts.close_connection,
    };
    req.exchange = try req.openHopExchange(origin_owned, target);
    return req;
}

/// Executes a complete HTTP request (including redirects, decompression, and
/// total timeout) and returns an owned buffered `Response`.
/// Rejects streaming body modes (`.stream_fixed` / `.stream_chunked`) with
/// `error.UnsupportedBodyMode`; use `open()` for streaming uploads.
pub fn fetch(self: *Client, opts: RequestOptions) !Response {
    if (!opts.body.isRewindable()) return error.UnsupportedBodyMode;
    const total_timeout = opts.timeout orelse self.config.default_timeout;
    return zio.withTimeout(total_timeout, fetchInner, .{ self, opts });
}

fn fetchInner(self: *Client, opts: RequestOptions) !Response {
    var req = try self.openInner(opts, null);
    defer req.deinit();

    var stream = try req.receiveHead();
    defer stream.deinit();

    const max_bytes: ?usize = switch (opts.max_body_bytes) {
        .default => self.config.default_max_body_bytes,
        .limited => |n| n,
        .unlimited => null,
    };

    const body = try stream.readAll(self.gpa, max_bytes);
    errdefer self.gpa.free(body);

    const status = stream.status();
    const was_decompressed = stream.isDecompressed();

    const final_url = stream.final_url;
    stream.final_url = &.{};
    errdefer self.gpa.free(final_url);

    var headers: http.Headers = if (stream.cleaned_headers) |ch| blk: {
        stream.cleaned_headers = null;
        break :blk ch;
    } else try stream.headers().clone(self.gpa);
    errdefer headers.deinit(self.gpa);

    const reason = try self.gpa.dupe(u8, stream.reason());

    return .{
        .gpa = self.gpa,
        .status = status,
        .reason = reason,
        .headers = headers,
        .body = body,
        .final_url = final_url,
        .decompressed = was_decompressed,
    };
}

/// Convenience shortcut for a plain `GET` request.
pub fn get(self: *Client, url: []const u8) !Response {
    return self.fetch(.{ .method = .GET, .url = url });
}

/// Convenience shortcut that serializes `payload` as JSON and sends `POST` with
/// `Content-Type: application/json`.
pub fn postJson(
    self: *Client,
    url: []const u8,
    payload: anytype,
    extra_headers: []const http.Header,
) !Response {
    const json_body = try self.gpa.print("{f}", .{std.json.fmt(payload, .{})});
    defer self.gpa.free(json_body);

    const default_ct = [_]http.Header{.{ .name = "Content-Type", .value = "application/json" }};
    if (extra_headers.len == 0) {
        return self.fetch(.{
            .method = .POST,
            .url = url,
            .headers = &default_ct,
            .body = .{ .bytes = json_body },
        });
    }

    var hdr_stack: [16 * @sizeOf(http.Header)]u8 = undefined;
    var hdr_bfa: std.heap.BufferFirstAllocator = .init(&hdr_stack, self.gpa);
    const hdr_alloc = hdr_bfa.allocator();
    var combined: std.ArrayList(http.Header) = .empty;
    defer combined.deinit(hdr_alloc);

    const req_headers: []const http.Header = if (http.findHeaderValue(extra_headers, "Content-Type") != null)
        extra_headers
    else blk: {
        try combined.ensureTotalCapacity(hdr_alloc, extra_headers.len + 1);
        combined.appendSliceAssumeCapacity(extra_headers);
        combined.appendAssumeCapacity(default_ct[0]);
        break :blk combined.items;
    };

    return self.fetch(.{
        .method = .POST,
        .url = url,
        .headers = req_headers,
        .body = .{ .bytes = json_body },
    });
}

/// Builds an owned `Authorization: Basic ...` header value. Caller frees returned slice.
pub const basicAuthValue = http.basicAuthValue;

/// Builds an owned `Authorization: Bearer ...` header value. Caller frees returned slice.
pub const bearerAuthValue = http.bearerAuthValue;

/// Encodes key/value pairs into an owned `application/x-www-form-urlencoded` string
/// (usable as either a URL query string or POST form body).
pub fn encodeForm(gpa: Allocator, fields: []const FormField) Allocator.Error![]u8 {
    var out: Writer.Allocating = .init(gpa);
    errdefer out.deinit();

    for (fields, 0..) |field, i| {
        if (i > 0) out.writer.writeByte('&') catch return error.OutOfMemory;
        (std.Uri.Component{ .raw = field.name }).formatEscaped(&out.writer) catch return error.OutOfMemory;
        out.writer.writeByte('=') catch return error.OutOfMemory;
        (std.Uri.Component{ .raw = field.value }).formatEscaped(&out.writer) catch return error.OutOfMemory;
    }
    return out.toOwnedSlice();
}

// ===========================================================================
// Unit & Integration Tests (MockTransport + real loopback MockServer)
// ===========================================================================

const MockTransport = @import("testing/MockTransport.zig");
const MockServer = @import("testing/MockServer.zig");
const flate = std.compress.flate;

test "Client redirect matrix: 302 POST->GET, 307 preserves POST, cross-origin strips Authorization/Cookie" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    // Scenario A: POST https://auth.a.com/login -> 302 relative /step2 (same origin, keeps Auth, drops POST body)
    //          -> 302 https://app.b.com/home (cross origin, strips Authorization & Cookie) -> 200 OK
    {
        var mock = MockTransport.init(gpa);
        defer mock.deinit();

        try mock.pushResponse(.{
            .status = .found,
            .headers = &.{.{ .name = "Location", .value = "../step2?ok=1" }},
        });
        try mock.pushResponse(.{
            .status = .found,
            .headers = &.{.{ .name = "Location", .value = "https://app.b.com/home" }},
        });
        try mock.pushResponse(.{
            .status = .ok,
            .body = "welcome",
        });

        var client = Client.initWithTransport(gpa, rt.io(), mock.transport(), .{});
        defer client.deinit();

        var res = try client.fetch(.{
            .method = .POST,
            .url = "https://auth.a.com/v1/login",
            .headers = &.{
                .{ .name = "Authorization", .value = "Bearer secret-token" },
                .{ .name = "Cookie", .value = "sid=123" },
                .{ .name = "Content-Type", .value = "application/json" },
                .{ .name = "X-Trace", .value = "trace-1" },
            },
            .body = .{ .bytes = "{\"user\":\"alice\"}" },
        });
        defer res.deinit();

        try std.testing.expectEqual(http.Status.ok, res.status);
        try std.testing.expectEqualStrings("welcome", res.body);
        try std.testing.expectEqualStrings("https://app.b.com/home", res.final_url);

        const reqs = mock.requests();
        try std.testing.expectEqual(@as(usize, 3), reqs.len);

        // Hop 1: original POST with credentials & body
        try std.testing.expectEqual(http.Method.POST, reqs[0].method);
        try std.testing.expectEqualStrings("/v1/login", reqs[0].target);
        try std.testing.expectEqualStrings("{\"user\":\"alice\"}", reqs[0].body);

        // Hop 2: same-origin relative redirect => converted to GET, body & Content-Type dropped, Auth kept!
        try std.testing.expectEqual(http.Method.GET, reqs[1].method);
        try std.testing.expectEqualStrings("/step2?ok=1", reqs[1].target);
        try std.testing.expectEqualStrings("", reqs[1].body);
        try std.testing.expect(!reqs[1].headers.has("Content-Type"));
        try std.testing.expectEqualStrings("Bearer secret-token", reqs[1].headers.get("Authorization").?);
        try std.testing.expectEqualStrings("sid=123", reqs[1].headers.get("Cookie").?);

        // Hop 3: cross-origin redirect => Authorization & Cookie STRIPPED, X-Trace preserved!
        try std.testing.expectEqual(http.Method.GET, reqs[2].method);
        try std.testing.expectEqualStrings("app.b.com", reqs[2].origin.asNet().?.host);
        try std.testing.expect(!reqs[2].headers.has("Authorization"));
        try std.testing.expect(!reqs[2].headers.has("Cookie"));
        try std.testing.expectEqualStrings("trace-1", reqs[2].headers.get("X-Trace").?);
    }

    // Scenario B: 307 Temporary Redirect strictly preserves POST method and body
    {
        var mock = MockTransport.init(gpa);
        defer mock.deinit();

        try mock.pushResponse(.{
            .status = .temporary_redirect,
            .headers = &.{.{ .name = "Location", .value = "/v2/items" }},
        });
        try mock.pushResponse(.{ .status = .created, .body = "created" });

        var client = Client.initWithTransport(gpa, rt.io(), mock.transport(), .{});
        defer client.deinit();

        var res = try client.fetch(.{
            .method = .POST,
            .url = "https://api.example.com/v1/items",
            .body = .{ .bytes = "payload=42" },
        });
        defer res.deinit();

        try std.testing.expectEqual(http.Status.created, res.status);
        try std.testing.expectEqual(http.Method.POST, mock.requests()[1].method);
        try std.testing.expectEqualStrings("payload=42", mock.requests()[1].body);
    }

    // Scenario C: Redirect loop hits max_redirects -> error.TooManyRedirects
    {
        var mock = MockTransport.init(gpa);
        defer mock.deinit();
        for (0..4) |_| {
            try mock.pushResponse(.{
                .status = .found,
                .headers = &.{.{ .name = "Location", .value = "/loop" }},
            });
        }

        var client = Client.initWithTransport(gpa, rt.io(), mock.transport(), .{ .max_redirects = 2 });
        defer client.deinit();

        try std.testing.expectError(
            error.TooManyRedirects,
            client.get("https://example.com/loop"),
        );
    }
}

test "Client transparent gzip/deflate decompression respects manual Accept-Encoding and enforces max_body_bytes" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    // Helper to produce valid gzip and deflate (zlib) payloads using std.compress.flate.
    const CompressHelper = struct {
        fn compress(alloc: Allocator, input: []const u8, container: flate.Container) ![]u8 {
            var out: Writer.Allocating = .init(alloc);
            errdefer out.deinit();
            var buf: [256]u8 = undefined;
            var raw = try flate.Compress.Raw.init(&out.writer, &buf, container);
            try raw.writer.writeAll(input);
            try raw.finish();
            return out.toOwnedSlice();
        }
    };

    const plaintext =
        "Hello Kite compressed HTTP response! " ++
        "Hello Kite compressed HTTP response! " ++
        "Hello Kite compressed HTTP response! " ++
        "Hello Kite compressed HTTP response! ";
    const gzipped = try CompressHelper.compress(gpa, plaintext, .gzip);
    defer gpa.free(gzipped);
    const deflated = try CompressHelper.compress(gpa, plaintext, .zlib);
    defer gpa.free(deflated);
    const raw_deflated = try CompressHelper.compress(gpa, "raw-deflate-payload", .raw);
    defer gpa.free(raw_deflated);

    // 1. Auto-decompresses gzip, zlib deflate, raw deflate, and 0-byte deflate while stripping framing headers
    {
        var mock = MockTransport.init(gpa);
        defer mock.deinit();
        try mock.pushResponse(.{
            .headers = &.{
                .{ .name = "Content-Encoding", .value = "gzip" },
                .{ .name = "Content-Type", .value = "text/plain" },
            },
            .body = gzipped,
        });
        try mock.pushResponse(.{
            .headers = &.{.{ .name = "Content-Encoding", .value = "deflate" }},
            .body = deflated,
        });
        try mock.pushResponse(.{
            .headers = &.{.{ .name = "Content-Encoding", .value = "deflate" }},
            .body = raw_deflated,
        });
        try mock.pushResponse(.{
            .headers = &.{.{ .name = "Content-Encoding", .value = "deflate" }},
            .body = "",
        });

        var client = Client.initWithTransport(gpa, rt.io(), mock.transport(), .{});
        defer client.deinit();

        var r1 = try client.get("https://example.com/gz");
        defer r1.deinit();
        try std.testing.expectEqualStrings(plaintext, r1.body);
        try std.testing.expect(r1.decompressed);
        try std.testing.expect(!r1.headers.has("Content-Encoding"));
        try std.testing.expect(!r1.headers.has("Content-Length"));
        try std.testing.expectEqualStrings("text/plain", r1.headers.get("Content-Type").?);
        try std.testing.expect(mock.requests()[0].headers.has("Accept-Encoding"));

        var r2 = try client.get("https://example.com/df");
        defer r2.deinit();
        try std.testing.expectEqualStrings(plaintext, r2.body);

        var r3 = try client.get("https://example.com/raw-df");
        defer r3.deinit();
        try std.testing.expectEqualStrings("raw-deflate-payload", r3.body);

        var r4 = try client.get("https://example.com/empty-df");
        defer r4.deinit();
        try std.testing.expectEqualStrings("", r4.body);
    }

    // 2. When caller explicitly sets Accept-Encoding, raw compressed bytes are preserved untouched
    {
        var mock = MockTransport.init(gpa);
        defer mock.deinit();
        try mock.pushResponse(.{
            .headers = &.{.{ .name = "Content-Encoding", .value = "gzip" }},
            .body = gzipped,
        });

        var client = Client.initWithTransport(gpa, rt.io(), mock.transport(), .{});
        defer client.deinit();

        var res = try client.fetch(.{
            .url = "https://example.com/raw-gz",
            .headers = &.{.{ .name = "Accept-Encoding", .value = "gzip" }},
        });
        defer res.deinit();
        try std.testing.expectEqualSlices(u8, gzipped, res.body);
    }

    // 3. max_body_bytes protects against OOM on oversized responses
    {
        var mock = MockTransport.init(gpa);
        defer mock.deinit();
        try mock.pushResponse(.{ .body = plaintext });

        var client = Client.initWithTransport(gpa, rt.io(), mock.transport(), .{});
        defer client.deinit();

        try std.testing.expectError(error.BodyTooLarge, client.fetch(.{
            .url = "https://example.com/big",
            .max_body_bytes = .{ .limited = 32 },
        }));
    }
}

test "Client end-to-end over real zio MockServer: JSON POST, gzip+chunked keep-alive reuse, and total timeout" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const E2eServer = struct {
        accepted: std.atomic.Value(usize) = .init(0),

        fn handle(ctx: ?*anyopaque, stream: zio.net.Stream) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            _ = self.accepted.fetchAdd(1, .acq_rel);

            var rbuf: [1024]u8 = undefined;
            var wbuf: [1024]u8 = undefined;
            var r = stream.reader(&rbuf);
            var w = stream.writer(&wbuf);

            while (true) {
                const req_line = r.interface.takeDelimiterInclusive('\n') catch return;
                var content_len: usize = 0;
                while (true) {
                    const line = r.interface.takeDelimiterInclusive('\n') catch return;
                    if (std.mem.eql(u8, line, "\r\n")) break;
                    if (std.ascii.startsWithIgnoreCase(line, "Content-Length:")) {
                        const val = std.mem.trim(u8, line["Content-Length:".len..], " \t\r\n");
                        content_len = std.fmt.parseInt(usize, val, 10) catch 0;
                    }
                }
                if (content_len > 0) {
                    var discard_buf: [256]u8 = undefined;
                    var left = content_len;
                    while (left > 0) {
                        const step = @min(left, discard_buf.len);
                        r.interface.readSliceAll(discard_buf[0..step]) catch return;
                        left -= step;
                    }
                }

                if (std.mem.startsWith(u8, req_line, "GET /slow ")) {
                    zio.sleep(.fromSeconds(5)) catch {};
                    return;
                }

                if (std.mem.startsWith(u8, req_line, "GET /gz-chunked ")) {
                    // Build a real gzipped payload and send it over Transfer-Encoding: chunked.
                    var gz_storage: [256]u8 = undefined;
                    var gz_out: Writer = .fixed(&gz_storage);
                    var cbuf: [128]u8 = undefined;
                    var raw = flate.Compress.Raw.init(&gz_out, &cbuf, .gzip) catch return;
                    raw.writer.writeAll("chunked-gzip-ok") catch return;
                    raw.finish() catch return;
                    const gz = gz_out.buffered();

                    w.interface.print(
                        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n{x}\r\n",
                        .{gz.len},
                    ) catch return;
                    w.interface.writeAll(gz) catch return;
                    w.interface.writeAll("\r\n0\r\n\r\n") catch return;
                    w.interface.flush() catch return;
                    continue;
                }

                // Echo a JSON response for POST /json
                const json_resp = "{\"ok\":true,\"count\":7}";
                w.interface.print(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}",
                    .{ json_resp.len, json_resp },
                ) catch return;
                w.interface.flush() catch return;
            }
        }
    };

    var e2e: E2eServer = .{};
    var srv: MockServer = undefined;
    try srv.start(&e2e, E2eServer.handle);
    defer srv.stop();

    var client = Client.init(gpa, rt.io(), .{});
    defer client.deinit();

    // 1. Manual StreamResponse.reader() AND buffered fetch() on gzip+chunked both drain `0\r\n\r\n` so the socket stays pooled!
    const url_gz = try gpa.print("http://127.0.0.1:{d}/gz-chunked", .{srv.port()});
    defer gpa.free(url_gz);
    {
        var req = try client.open(.{ .method = .GET, .url = url_gz });
        defer req.deinit();
        var stream = try req.receiveHead();
        defer stream.deinit();

        var out_buf: [64]u8 = undefined;
        var total: usize = 0;
        while (true) {
            const n = try stream.reader().readSliceShort(out_buf[total..]);
            if (n == 0) break;
            total += n;
        }
        try std.testing.expectEqualStrings("chunked-gzip-ok", out_buf[0..total]);
    }
    {
        var res = try client.get(url_gz);
        defer res.deinit();
        try std.testing.expectEqual(http.Status.ok, res.status);
        try std.testing.expectEqualStrings("chunked-gzip-ok", res.body);
    }

    // 2. JSON POST reuses the EXACT SAME keep-alive TCP connection!
    const url_json = try gpa.print("http://127.0.0.1:{d}/json", .{srv.port()});
    defer gpa.free(url_json);
    {
        const Payload = struct { name: []const u8 };
        const Reply = struct { ok: bool, count: u32 };

        var res = try client.postJson(url_json, Payload{ .name = "kite" }, &.{});
        defer res.deinit();

        const parsed = try res.json(Reply, gpa, .{});
        defer parsed.deinit();
        try std.testing.expect(parsed.value.ok);
        try std.testing.expectEqual(@as(u32, 7), parsed.value.count);
    }
    // All 3 requests shared 1 single TCP connection!
    try std.testing.expectEqual(@as(usize, 1), e2e.accepted.load(.acquire));

    // 3. Total request timeout interrupts a stalled server cleanly.
    const url_slow = try gpa.print("http://127.0.0.1:{d}/slow", .{srv.port()});
    defer gpa.free(url_slow);
    try std.testing.expectError(error.Timeout, client.fetch(.{
        .url = url_slow,
        .timeout = .fromMilliseconds(30),
    }));
}

test "Client auth and form encoding helpers" {
    const gpa = std.testing.allocator;

    const basic = try Client.basicAuthValue(gpa, "aladdin", "opensesame");
    defer gpa.free(basic);
    try std.testing.expectEqualStrings("Basic YWxhZGRpbjpvcGVuc2VzYW1l", basic);

    const bearer = try Client.bearerAuthValue(gpa, "tok_123");
    defer gpa.free(bearer);
    try std.testing.expectEqualStrings("Bearer tok_123", bearer);

    const encoded = try Client.encodeForm(gpa, &.{
        .{ .name = "q", .value = "hello world&more=1" },
        .{ .name = "lang", .value = "zig" },
    });
    defer gpa.free(encoded);
    try std.testing.expectEqualStrings("q=hello%20world%26more%3D1&lang=zig", encoded);

    // Empty-path URL with query and fragment normalizes to valid origin-form target
    const norm = try http.normalizeUrl(gpa, "https://example.com?a=1#section");
    defer gpa.free(norm);
    try std.testing.expectEqualStrings("https://example.com/?a=1", norm);
    try std.testing.expectEqualStrings("/?a=1", try http.extractRequestTarget(norm));
}

test "Client CheckRedirect, Location spaces, and open timeout" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    // 1. CheckRedirect hook (.stop returns 302 directly; error aborts) + unescaped spaces in Location
    {
        var mock = MockTransport.init(gpa);
        defer mock.deinit();

        try mock.pushResponse(.{
            .status = .found,
            .headers = &.{.{ .name = "Location", .value = "/files/my report.pdf" }},
        });
        try mock.pushResponse(.{ .status = .ok, .body = "pdf-bytes" });

        var client = Client.initWithTransport(gpa, rt.io(), mock.transport(), .{});
        defer client.deinit();

        // Unescaped space in Location is percent-encoded cleanly
        var res_space = try client.get("https://example.com/dl");
        defer res_space.deinit();
        try std.testing.expectEqualStrings("https://example.com/files/my%20report.pdf", res_space.final_url);
        try std.testing.expectEqualStrings("pdf-bytes", res_space.body);

        // CheckRedirect returning .stop returns the 302 response directly
        try mock.pushResponse(.{
            .status = .found,
            .headers = &.{.{ .name = "Location", .value = "http://169.254.169.254/latest/meta-data" }},
        });
        const StopHook = struct {
            fn check(_: ?*anyopaque, info: RedirectInfo) anyerror!RedirectDecision {
                if (std.mem.eql(u8, info.to_origin.hostOrPath(), "169.254.169.254")) return .stop;
                return .follow;
            }
        };
        var res_stop = try client.fetch(.{
            .url = "https://example.com/ssrf",
            .check_redirect = .{ .check = StopHook.check },
        });
        defer res_stop.deinit();
        try std.testing.expectEqual(http.Status.found, res_stop.status);

        // CheckRedirect returning an error aborts the request immediately
        try mock.pushResponse(.{
            .status = .found,
            .headers = &.{.{ .name = "Location", .value = "http://127.0.0.1/admin" }},
        });
        const BlockHook = struct {
            fn check(_: ?*anyopaque, info: RedirectInfo) anyerror!RedirectDecision {
                if (std.mem.eql(u8, info.to_origin.hostOrPath(), "127.0.0.1")) return error.RedirectBlocked;
                return .follow;
            }
        };
        try std.testing.expectError(
            error.RedirectBlocked,
            client.fetch(.{
                .url = "https://example.com/ssrf2",
                .check_redirect = .{ .check = BlockHook.check },
            }),
        );
    }

    // 2. open(.{ .timeout = ... }) enforces deadline across open() + receiveHead()
    {
        const SlowHeadServer = struct {
            fn handle(_: ?*anyopaque, stream: zio.net.Stream) void {
                var rbuf: [256]u8 = undefined;
                var r = stream.reader(&rbuf);
                MockServer.drainHeaders(&r.interface) catch return;
                zio.sleep(.fromMilliseconds(200)) catch return;
            }
        };

        var srv: MockServer = undefined;
        try srv.start(null, SlowHeadServer.handle);
        defer srv.stop();

        var client = Client.init(gpa, rt.io(), .{
            .response_header_timeout = .fromSeconds(5),
        });
        defer client.deinit();

        const url = try gpa.print("http://127.0.0.1:{d}/slow", .{srv.port()});
        defer gpa.free(url);

        var req = try client.open(.{
            .url = url,
            .timeout = .fromMilliseconds(25),
        });
        defer req.deinit();

        try std.testing.expectError(error.Timeout, req.receiveHead());
    }
}

test "Unix domain socket: http+unix URL, explicit unix_socket_path, Keep-Alive, and redirect security" {
    if (!zio.net.has_unix_sockets) return error.SkipZigTest;

    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    // Create a unique short path under /tmp (macOS sun_path max is 104 bytes).
    var rand_bytes: [6]u8 = undefined;
    try zio.randomSecure(&rand_bytes);
    const hex = std.fmt.bytesToHex(rand_bytes, .lower);
    var path_buf: [64]u8 = undefined;
    const sock_path = try std.fmt.bufPrint(&path_buf, "/tmp/kite-uds-{s}.sock", .{hex});
    std.Io.Dir.cwd().deleteFile(rt.io(), sock_path) catch {};
    defer std.Io.Dir.cwd().deleteFile(rt.io(), sock_path) catch {};

    const UdsServer = struct {
        server: zio.net.Server,
        group: zio.Group = .init,
        stopped: std.atomic.Value(bool) = .init(false),
        accepts: std.atomic.Value(u32) = .init(0),
        requests: std.atomic.Value(u32) = .init(0),

        fn acceptLoop(self: *@This()) void {
            while (!self.stopped.load(.acquire)) {
                const stream = self.server.accept(.{}) catch break;
                _ = self.accepts.fetchAdd(1, .acq_rel);
                self.group.spawn(handleConn, .{ self, stream }) catch stream.close();
            }
        }

        fn handleConn(self: *@This(), stream: zio.net.Stream) void {
            defer stream.close();
            var rbuf: [1024]u8 = undefined;
            var wbuf: [1024]u8 = undefined;
            var sr = stream.reader(&rbuf);
            var sw = stream.writer(&wbuf);

            while (true) {
                var host_buf: [128]u8 = undefined;
                var host_len: usize = 0;
                var first_line_seen = false;
                while (true) {
                    const line = sr.interface.takeDelimiterInclusive('\n') catch return;
                    if (std.mem.eql(u8, line, "\r\n")) break;
                    if (!first_line_seen) {
                        first_line_seen = true;
                        continue;
                    }
                    if (std.ascii.startsWithIgnoreCase(line, "host:")) {
                        const v = std.mem.trim(u8, line[5..], " \t\r\n");
                        host_len = @min(v.len, host_buf.len);
                        @memcpy(host_buf[0..host_len], v[0..host_len]);
                    }
                }
                _ = self.requests.fetchAdd(1, .acq_rel);
                const host_val = host_buf[0..host_len];
                sw.interface.print(
                    "HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n{s}",
                    .{ host_val.len, host_val },
                ) catch return;
                sw.interface.flush() catch return;
            }
        }
    };

    const addr = try zio.net.UnixAddress.init(sock_path);
    var uds_srv: UdsServer = .{
        .server = try addr.listen(.{}),
    };
    try uds_srv.group.spawn(UdsServer.acceptLoop, .{&uds_srv});
    defer {
        uds_srv.stopped.store(true, .release);
        uds_srv.group.cancel();
        uds_srv.server.close();
    }

    // 1. `http+unix://` URL routing bypasses configured proxy & reuses Keep-Alive socket.
    {
        var client = Client.init(gpa, rt.io(), .{
            .pool = .{
                // Deliberately unreachable proxy to prove UDS always bypasses proxies.
                .proxy = .{ .host = "127.0.0.1", .port = 1 },
            },
        });
        defer client.deinit();

        const url = try gpa.print("http+unix://%2Ftmp%2Fkite-uds-{s}.sock/v1/ping", .{hex});
        defer gpa.free(url);

        var r1 = try client.get(url);
        defer r1.deinit();
        try std.testing.expectEqual(http.Status.ok, r1.status);
        try std.testing.expectEqualStrings("localhost", r1.body);

        var r2 = try client.get(url);
        defer r2.deinit();
        try std.testing.expectEqual(http.Status.ok, r2.status);
        try std.testing.expectEqualStrings("localhost", r2.body);

        // Reused the single UDS connection across both requests.
        try std.testing.expectEqual(@as(u32, 1), uds_srv.accepts.load(.acquire));
        try std.testing.expectEqual(@as(u32, 2), uds_srv.requests.load(.acquire));
    }

    // 2. Explicit `Pool.Config.unix_socket_path` preserves logical URL `Host` header.
    {
        var client = Client.init(gpa, rt.io(), .{
            .pool = .{ .unix_socket_path = sock_path },
        });
        defer client.deinit();

        var res = try client.get("http://docker.local/v1.43/info");
        defer res.deinit();
        try std.testing.expectEqual(http.Status.ok, res.status);
        try std.testing.expectEqualStrings("docker.local", res.body);
    }

    // 3. Network HTTP 302 redirecting to `http+unix://` is blocked.
    {
        var mock: MockTransport = .init(gpa);
        defer mock.deinit();
        try mock.pushResponse(.{
            .status = .found,
            .headers = &.{.{ .name = "Location", .value = "http+unix://%2Fvar%2Frun%2Fdocker.sock/info" }},
        });

        var client = Client.initWithTransport(gpa, rt.io(), mock.transport(), .{});
        defer client.deinit();

        try std.testing.expectError(
            error.UnixSocketRedirectBlocked,
            client.get("http://untrusted.example/redirect"),
        );
    }
}

test "Client.initDefaultProxies and set*Proxy route http/https separately and honor NO_PROXY CIDR" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const ProxyStub = struct {
        label: []const u8,
        hits: std.atomic.Value(u32) = .init(0),
        reject_connect_407: bool = false,

        fn handle(ctx: ?*anyopaque, stream: zio.net.Stream) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            var rbuf: [1024]u8 = undefined;
            var wbuf: [1024]u8 = undefined;
            var sr = stream.reader(&rbuf);
            var sw = stream.writer(&wbuf);

            var line_buf: [128]u8 = undefined;
            const req_line = MockServer.readRequestHead(&sr.interface, &line_buf) catch return;
            _ = self.hits.fetchAdd(1, .acq_rel);

            if (self.reject_connect_407 and std.mem.startsWith(u8, req_line, "CONNECT ")) {
                sw.interface.writeAll(
                    "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                ) catch return;
                sw.interface.flush() catch return;
                return;
            }

            sw.interface.print(
                "HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
                .{ self.label.len, self.label },
            ) catch return;
            sw.interface.flush() catch return;
        }
    };

    var http_proxy_st: ProxyStub = .{ .label = "via-http-proxy" };
    var https_proxy_st: ProxyStub = .{ .label = "via-https-proxy", .reject_connect_407 = true };
    var direct_st: ProxyStub = .{ .label = "via-direct" };

    var http_proxy_srv: MockServer = undefined;
    try http_proxy_srv.start(&http_proxy_st, ProxyStub.handle);
    defer http_proxy_srv.stop();

    var https_proxy_srv: MockServer = undefined;
    try https_proxy_srv.start(&https_proxy_st, ProxyStub.handle);
    defer https_proxy_srv.stop();

    var direct_srv: MockServer = undefined;
    try direct_srv.start(&direct_st, ProxyStub.handle);
    defer direct_srv.stop();

    // 1. initDefaultProxies loads HTTP_PROXY, HTTPS_PROXY, and NO_PROXY independently
    {
        const http_proxy_url = try gpa.print("http://127.0.0.1:{d}", .{http_proxy_srv.port()});
        defer gpa.free(http_proxy_url);
        const https_proxy_url = try gpa.print("http://127.0.0.1:{d}", .{https_proxy_srv.port()});
        defer gpa.free(https_proxy_url);

        var env_map: std.process.Environ.Map = .init(gpa);
        defer env_map.deinit();
        try env_map.put("HTTP_PROXY", http_proxy_url);
        try env_map.put("HTTPS_PROXY", https_proxy_url);
        try env_map.put("NO_PROXY", "127.0.0.0/8, *.direct.local");

        var client = Client.init(gpa, rt.io(), .{});
        defer client.deinit();
        try client.initDefaultProxies(&env_map);

        // Plain HTTP target -> routed through HTTP_PROXY
        var r_http = try client.get("http://external.example/path");
        defer r_http.deinit();
        try std.testing.expectEqualStrings("via-http-proxy", r_http.body);

        // HTTPS target -> routed through HTTPS_PROXY (CONNECT -> 407 ProxyAuthRequired)
        try std.testing.expectError(
            error.ProxyAuthRequired,
            client.get("https://secure.example/path"),
        );

        // Loopback target -> bypassed via NO_PROXY=127.0.0.0/8 CIDR and reaches direct_srv directly
        const direct_url = try gpa.print("http://127.0.0.1:{d}/local", .{direct_srv.port()});
        defer gpa.free(direct_url);
        var r_direct = try client.get(direct_url);
        defer r_direct.deinit();
        try std.testing.expectEqualStrings("via-direct", r_direct.body);

        try std.testing.expectEqual(@as(u32, 1), http_proxy_st.hits.load(.acquire));
        try std.testing.expectEqual(@as(u32, 1), https_proxy_st.hits.load(.acquire));
        try std.testing.expectEqual(@as(u32, 1), direct_st.hits.load(.acquire));
    }

    // 2. initDefaultProxies preserves already-configured explicit proxy while filling unset scheme
    {
        const https_proxy_url = try gpa.print("http://127.0.0.1:{d}", .{https_proxy_srv.port()});
        defer gpa.free(https_proxy_url);

        var env_map: std.process.Environ.Map = .init(gpa);
        defer env_map.deinit();
        try env_map.put("HTTP_PROXY", "http://127.0.0.1:1"); // unreachable, must NOT overwrite explicit http_proxy
        try env_map.put("HTTPS_PROXY", https_proxy_url);

        var client = Client.init(gpa, rt.io(), .{
            .pool = .{
                .http_proxy = .{ .host = "127.0.0.1", .port = http_proxy_srv.port() },
            },
        });
        defer client.deinit();
        try client.initDefaultProxies(&env_map);

        var r_http = try client.get("http://external.example/kept");
        defer r_http.deinit();
        try std.testing.expectEqualStrings("via-http-proxy", r_http.body);

        try std.testing.expectError(
            error.ProxyAuthRequired,
            client.get("https://secure.example/env-filled"),
        );
    }

    // 3. Ergonomic URL setters (setProxy / setHttpProxy / setHttpsProxy / setNoProxy) + error safety
    {
        const http_proxy_url = try gpa.print("http://127.0.0.1:{d}", .{http_proxy_srv.port()});
        defer gpa.free(http_proxy_url);
        const https_proxy_url = try gpa.print("http://127.0.0.1:{d}", .{https_proxy_srv.port()});
        defer gpa.free(https_proxy_url);

        var client = Client.init(gpa, rt.io(), .{});
        defer client.deinit();

        try client.setProxy(http_proxy_url);
        try client.setHttpsProxy(https_proxy_url);
        try client.setNoProxy("127.0.0.0/8");
        // Invalid URL fails cleanly without corrupting existing proxy or leaking memory.
        try std.testing.expectError(error.UnsupportedProxyScheme, client.setProxy("ftp://bad:21"));

        var r_http = try client.get("http://external.example/via-set");
        defer r_http.deinit();
        try std.testing.expectEqualStrings("via-http-proxy", r_http.body);

        try std.testing.expectError(
            error.ProxyAuthRequired,
            client.get("https://secure.example/via-set-https"),
        );
    }
}

test "StreamResponse strips decompressed headers, handles 0-byte chunked gzip, and Client guards NoPoolAttached" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    // 1. Standalone initWithTransport has no pool attached -> proxy setters return error.NoPoolAttached
    {
        var mock = MockTransport.init(gpa);
        defer mock.deinit();

        var client = Client.initWithTransport(gpa, rt.io(), mock.transport(), .{});
        defer client.deinit();

        try std.testing.expectEqual(@as(?*Pool, null), client.activePool());
        try std.testing.expectError(error.NoPoolAttached, client.setProxy("http://127.0.0.1:8080"));
        try std.testing.expectError(error.NoPoolAttached, client.setNoProxy("localhost"));
    }

    // 2. StreamResponse strips Content-Encoding/Content-Length when decompressed & handles 0-byte chunked gzip
    const GzServer = struct {
        fn handle(_: ?*anyopaque, stream: zio.net.Stream) void {
            var rbuf: [512]u8 = undefined;
            var wbuf: [512]u8 = undefined;
            var r = stream.reader(&rbuf);
            var w = stream.writer(&wbuf);

            while (true) {
                var line_buf: [128]u8 = undefined;
                const req_line = MockServer.readRequestHead(&r.interface, &line_buf) catch return;

                if (std.mem.startsWith(u8, req_line, "GET /empty-gz ")) {
                    w.interface.writeAll(
                        "HTTP/1.1 200 OK\r\n" ++
                            "Content-Encoding: gzip\r\n" ++
                            "Transfer-Encoding: chunked\r\n\r\n" ++
                            "0\r\n\r\n",
                    ) catch return;
                    w.interface.flush() catch return;
                    continue;
                }

                var gz_storage: [256]u8 = undefined;
                var gz_out: Writer = .fixed(&gz_storage);
                var cbuf: [128]u8 = undefined;
                var raw = flate.Compress.Raw.init(&gz_out, &cbuf, .gzip) catch return;
                raw.writer.writeAll("streamed-gzip") catch return;
                raw.finish() catch return;
                const gz = gz_out.buffered();

                w.interface.print(
                    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {d}\r\nContent-Type: text/plain\r\n\r\n",
                    .{gz.len},
                ) catch return;
                w.interface.writeAll(gz) catch return;
                w.interface.flush() catch return;
            }
        }
    };

    var srv: MockServer = undefined;
    try srv.start(null, GzServer.handle);
    defer srv.stop();

    var pool = Pool.init(gpa, rt.io(), .{});
    defer pool.deinit();

    var client = Client.initWithTransportAndPool(gpa, rt.io(), pool.transport(), &pool, .{});
    defer client.deinit();
    try std.testing.expectEqual(&pool, client.activePool().?);

    const url_gz = try gpa.print("http://127.0.0.1:{d}/gz", .{srv.port()});
    defer gpa.free(url_gz);
    {
        var req = try client.open(.{ .url = url_gz });
        defer req.deinit();
        var stream = try req.receiveHead();
        defer stream.deinit();

        try std.testing.expect(stream.isDecompressed());
        try std.testing.expect(!stream.headers().has("Content-Encoding"));
        try std.testing.expect(!stream.headers().has("Content-Length"));
        try std.testing.expectEqualStrings("text/plain", stream.headers().get("Content-Type").?);

        const body = try stream.readAll(gpa, 1024);
        defer gpa.free(body);
        try std.testing.expectEqualStrings("streamed-gzip", body);
    }

    const url_empty = try gpa.print("http://127.0.0.1:{d}/empty-gz", .{srv.port()});
    defer gpa.free(url_empty);
    {
        var res = try client.get(url_empty);
        defer res.deinit();
        try std.testing.expectEqual(http.Status.ok, res.status);
        try std.testing.expectEqualStrings("", res.body);
    }
}

test "Client decompression policies: Range, multi-encoding, zstd opt-in, and zip-bomb cap" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    // 1. Range omits Accept-Encoding; non-Range multi-layer Content-Encoding is NOT decoded or stripped.
    {
        var mock = MockTransport.init(gpa);
        defer mock.deinit();

        try mock.pushResponse(.{ .status = .partial_content, .body = "range-bytes" });
        try mock.pushResponse(.{
            .status = .ok,
            .headers = &.{
                .{ .name = "Content-Encoding", .value = "gzip" },
                .{ .name = "Content-Encoding", .value = "br" },
            },
            .body = "raw-multi-encoded",
        });

        var client = Client.initWithTransport(gpa, rt.io(), mock.transport(), .{});
        defer client.deinit();

        var r_range = try client.fetch(.{
            .url = "https://cdn.example.com/file.bin",
            .headers = &.{.{ .name = "Range", .value = "bytes=0-10" }},
        });
        defer r_range.deinit();
        try std.testing.expect(!mock.requests()[0].headers.has("Accept-Encoding"));

        var r_multi = try client.fetch(.{ .url = "https://cdn.example.com/multi" });
        defer r_multi.deinit();
        try std.testing.expectEqualStrings("gzip, deflate", mock.requests()[1].headers.get("Accept-Encoding").?);
        try std.testing.expectEqualStrings("raw-multi-encoded", r_multi.body);
        try std.testing.expect(!r_multi.decompressed);
        try std.testing.expect(r_multi.headers.has("Content-Encoding"));
    }

    // 2. zstd is opt-in: ignored by default (protects against 8.125 MiB window DoS), decoded when enabled.
    {
        const zstd_frame = [_]u8{
            0x28, 0xB5, 0x2F, 0xFD,
            0x20, 0x0A, 0x51, 0x00,
            0x00,
        } ++ "hello zstd".*;

        var mock = MockTransport.init(gpa);
        defer mock.deinit();
        try mock.pushResponse(.{
            .status = .ok,
            .headers = &.{.{ .name = "Content-Encoding", .value = "zstd" }},
            .body = &zstd_frame,
        });
        try mock.pushResponse(.{
            .status = .ok,
            .headers = &.{.{ .name = "Content-Encoding", .value = "zstd" }},
            .body = &zstd_frame,
        });

        var client = Client.initWithTransport(gpa, rt.io(), mock.transport(), .{});
        defer client.deinit();

        var r_default = try client.fetch(.{ .url = "https://api.example.com/z1" });
        defer r_default.deinit();
        try std.testing.expect(!r_default.decompressed);
        try std.testing.expectEqualStrings(&zstd_frame, r_default.body);

        var r_optin = try client.fetch(.{ .url = "https://api.example.com/z2", .enable_zstd = true });
        defer r_optin.deinit();
        try std.testing.expectEqualStrings("gzip, deflate, zstd", mock.requests()[1].headers.get("Accept-Encoding").?);
        try std.testing.expect(r_optin.decompressed);
        try std.testing.expectEqualStrings("hello zstd", r_optin.body);
    }

    // 3. Zip-bomb cap: small gzip payload expanding past max_body_bytes returns BodyTooLarge.
    {
        var gz_out: Writer.Allocating = .init(gpa);
        defer gz_out.deinit();
        try gz_out.ensureUnusedCapacity(64);
        const flate_buf = try gpa.alloc(u8, std.compress.flate.max_window_len);
        defer gpa.free(flate_buf);
        const comp = try gpa.create(std.compress.flate.Compress);
        defer gpa.destroy(comp);
        comp.* = try std.compress.flate.Compress.init(&gz_out.writer, flate_buf, .gzip, .default);
        const zeros: [4096]u8 = @splat('A');
        try comp.writer.writeAll(&zeros);
        try comp.finish();

        var mock = MockTransport.init(gpa);
        defer mock.deinit();
        try mock.pushResponse(.{
            .status = .ok,
            .headers = &.{.{ .name = "Content-Encoding", .value = "gzip" }},
            .body = gz_out.written(),
        });

        var client = Client.initWithTransport(gpa, rt.io(), mock.transport(), .{});
        defer client.deinit();

        try std.testing.expectError(error.BodyTooLarge, client.fetch(.{
            .url = "https://api.example.com/bomb",
            .max_body_bytes = .{ .limited = 128 },
        }));
    }
}

test "Client redirect policies: Host/credential strip, 303/308, CannotReplayBody, CookieJar, and PendingRequest" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    // 1. Same-origin preserves explicit Host; https->http downgrade and cross-origin strip credentials & Host.
    {
        var mock = MockTransport.init(gpa);
        defer mock.deinit();
        try mock.pushResponse(.{ .status = .found, .headers = &.{.{ .name = "Location", .value = "/next" }} });
        try mock.pushResponse(.{ .status = .found, .headers = &.{.{ .name = "Location", .value = "http://api.example.com/downgrade" }} });
        try mock.pushResponse(.{ .status = .ok, .body = "done" });

        var client = Client.initWithTransport(gpa, rt.io(), mock.transport(), .{});
        defer client.deinit();

        var res = try client.fetch(.{
            .url = "https://api.example.com/start",
            .headers = &.{
                .{ .name = "Host", .value = "virtual.example.com" },
                .{ .name = "Authorization", .value = "Bearer s" },
                .{ .name = "Proxy-Authorization", .value = "Basic abc" },
            },
        });
        defer res.deinit();

        try std.testing.expectEqualStrings("virtual.example.com", mock.requests()[1].headers.get("Host").?);
        try std.testing.expect(!mock.requests()[2].headers.has("Host"));
        try std.testing.expect(!mock.requests()[2].headers.has("Authorization"));
        try std.testing.expect(!mock.requests()[2].headers.has("Proxy-Authorization"));
    }

    // 2. 303 rewrites POST->GET (keeps HEAD as HEAD); 308 preserves POST+body; streaming 308 -> CannotReplayBody.
    {
        var mock = MockTransport.init(gpa);
        defer mock.deinit();

        try mock.pushResponse(.{ .status = .see_other, .headers = &.{.{ .name = "Location", .value = "/after-303" }} });
        try mock.pushResponse(.{ .status = .ok, .body = "ok-303" });
        try mock.pushResponse(.{ .status = .see_other, .headers = &.{.{ .name = "Location", .value = "/head-303" }} });
        try mock.pushResponse(.{ .status = .ok });
        try mock.pushResponse(.{ .status = .permanent_redirect, .headers = &.{.{ .name = "Location", .value = "/after-308" }} });
        try mock.pushResponse(.{ .status = .ok, .body = "ok-308" });
        try mock.pushResponse(.{ .status = .permanent_redirect, .headers = &.{.{ .name = "Location", .value = "/cannot-replay" }} });

        var client = Client.initWithTransport(gpa, rt.io(), mock.transport(), .{});
        defer client.deinit();

        var r1 = try client.fetch(.{
            .method = .POST,
            .url = "https://api.example.com/submit",
            .headers = &.{.{ .name = "Content-Type", .value = "text/plain" }},
            .body = .{ .bytes = "payload" },
        });
        defer r1.deinit();
        try std.testing.expectEqual(http.Method.GET, mock.requests()[1].method);
        try std.testing.expectEqualStrings("", mock.requests()[1].body);
        try std.testing.expect(!mock.requests()[1].headers.has("Content-Type"));

        var r_head = try client.fetch(.{ .method = .HEAD, .url = "https://api.example.com/h" });
        defer r_head.deinit();
        try std.testing.expectEqual(http.Method.HEAD, mock.requests()[3].method);

        var r2 = try client.fetch(.{
            .method = .POST,
            .url = "https://api.example.com/keep",
            .body = .{ .bytes = "payload-308" },
        });
        defer r2.deinit();
        try std.testing.expectEqual(http.Method.POST, mock.requests()[5].method);
        try std.testing.expectEqualStrings("payload-308", mock.requests()[5].body);

        var streaming = try client.open(.{
            .method = .POST,
            .url = "https://api.example.com/stream",
            .body = .stream_chunked,
        });
        defer streaming.deinit();
        try streaming.writer().writeAll("non-rewindable");
        try std.testing.expectError(error.CannotReplayBody, streaming.receiveHead());
    }

    // 3. CookieJar carries Set-Cookie across same-origin redirect and isolates cross-origin redirect.
    {
        var mock = MockTransport.init(gpa);
        defer mock.deinit();
        try mock.pushResponse(.{
            .status = .see_other,
            .headers = &.{
                .{ .name = "Set-Cookie", .value = "sid=secret42; Path=/; Secure" },
                .{ .name = "Location", .value = "/dashboard" },
            },
        });
        try mock.pushResponse(.{
            .status = .found,
            .headers = &.{.{ .name = "Location", .value = "https://partner.b.com/landing" }},
        });
        try mock.pushResponse(.{ .status = .ok, .body = "landed" });

        var jar = CookieJar.init(gpa);
        defer jar.deinit();
        var client = Client.initWithTransport(gpa, rt.io(), mock.transport(), .{ .cookie_jar = &jar });
        defer client.deinit();

        var res = try client.fetch(.{ .method = .POST, .url = "https://auth.a.com/login", .body = .{ .bytes = "u=alice" } });
        defer res.deinit();
        try std.testing.expect(!mock.requests()[0].headers.has("Cookie"));
        try std.testing.expectEqualStrings("sid=secret42", mock.requests()[1].headers.get("Cookie").?);
        try std.testing.expect(!mock.requests()[2].headers.has("Cookie"));
    }

    // 4. postJson with extra headers + PendingRequest streaming upload + StreamResponse.takeDelimiter.
    {
        var mock = MockTransport.init(gpa);
        defer mock.deinit();
        try mock.pushResponse(.{ .status = .ok, .body = "created" });
        try mock.pushResponse(.{ .status = .ok, .body = "lineA\nlineB\n" });

        var client = Client.initWithTransport(gpa, rt.io(), mock.transport(), .{});
        defer client.deinit();

        var r_json = try client.postJson("https://api.example.com/items", .{ .id = 7 }, &.{.{ .name = "X-Trace", .value = "t1" }});
        defer r_json.deinit();
        try std.testing.expectEqualStrings("t1", mock.requests()[0].headers.get("X-Trace").?);
        try std.testing.expectEqualStrings("application/json", mock.requests()[0].headers.get("Content-Type").?);

        var pending = try client.open(.{ .method = .PUT, .url = "https://api.example.com/upload", .body = .stream_chunked });
        defer pending.deinit();
        try pending.writer().writeAll("streamed-upload");
        var stream = try pending.receiveHead();
        defer stream.deinit();
        try std.testing.expectError(error.AlreadyReceived, pending.receiveHead());
        try std.testing.expectEqualStrings("https://api.example.com/upload", stream.finalUrl());
        try std.testing.expectEqualStrings("streamed-upload", mock.requests()[1].body);
        try std.testing.expectEqualStrings("lineA", (try stream.reader().takeDelimiter('\n')).?);
        try std.testing.expectEqualStrings("lineB", (try stream.reader().takeDelimiter('\n')).?);
    }
}

test "Client.fetch rejects streaming body modes and redirect drain cancel frees next-hop allocations" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    // 1. fetch() fails fast on streaming body modes without touching the transport.
    {
        var mock = MockTransport.init(gpa);
        defer mock.deinit();
        var client = Client.initWithTransport(gpa, rt.io(), mock.transport(), .{});
        defer client.deinit();

        try std.testing.expectError(
            error.UnsupportedBodyMode,
            client.fetch(.{ .method = .POST, .url = "http://example.com/u", .body = .stream_chunked }),
        );
        try std.testing.expectError(
            error.UnsupportedBodyMode,
            client.fetch(.{ .method = .PUT, .url = "http://example.com/u", .body = .{ .stream_fixed = 5 } }),
        );
        try std.testing.expectEqual(@as(usize, 0), mock.requests().len);
    }

    // 2. Timeout/cancel while draining a stalled 3xx redirect body leaks zero memory.
    {
        const SlowRedirectServer = struct {
            fn handle(_: ?*anyopaque, stream: zio.net.Stream) void {
                var rbuf: [512]u8 = undefined;
                var wbuf: [512]u8 = undefined;
                var r = stream.reader(&rbuf);
                var w = stream.writer(&wbuf);
                MockServer.drainHeaders(&r.interface) catch return;
                w.interface.writeAll(
                    "HTTP/1.1 302 Found\r\n" ++
                        "Location: /next\r\n" ++
                        "Content-Length: 100\r\n\r\n" ++
                        "partial",
                ) catch return;
                w.interface.flush() catch return;
                zio.sleep(.fromSeconds(5)) catch {};
            }
        };

        var srv: MockServer = undefined;
        try srv.start(null, SlowRedirectServer.handle);
        defer srv.stop();

        var client = Client.init(gpa, rt.io(), .{});
        defer client.deinit();

        const url = try gpa.print("http://127.0.0.1:{d}/start", .{srv.port()});
        defer gpa.free(url);

        try std.testing.expectError(
            error.Timeout,
            client.fetch(.{ .url = url, .timeout = .fromMilliseconds(30) }),
        );
    }
}
