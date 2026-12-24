//! Thin single-exchange transport boundary (`Transport` & `Exchange`).
//!
//! Decouples high-level HTTP client policy (redirects, decompression, cookies,
//! retries) from physical connection pooling and wire execution. Mirrors the
//! fat-pointer vtable idiom of `std.Io` and `std.mem.Allocator`.

const std = @import("std");
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

const zio = @import("zio");
const http = @import("http.zig");
const h1 = @import("h1.zig");

const Transport = @This();

/// Timing and outcome snapshot emitted per physical HTTP exchange when `Trace` is set.
/// `origin` and `target` are borrowed slices valid only during the `on_exchange` callback.
pub const ExchangeMetrics = struct {
    method: http.Method,
    origin: http.Origin,
    target: []const u8,
    reused_connection: bool,
    proxied: bool,
    /// Time spent resolving DNS for a fresh connection (0 for IP literals or reused connections).
    dns_ns: u64 = 0,
    /// Time spent completing TCP/UDS dial plus any proxy `CONNECT` or SOCKS5 tunnel handshake.
    tcp_ns: u64 = 0,
    /// Time spent completing TLS handshake(s) (0 for plain HTTP or reused connections).
    tls_ns: u64 = 0,
    /// Total time spent acquiring a pool slot and establishing the connection (wait + DNS + TCP + TLS).
    connect_ns: u64,
    /// Time from finishing request head write to receiving final (non-1xx) response headers.
    ttfb_ns: u64,
    /// Total exchange duration from `openExchange` to `deinit`.
    total_ns: u64,
    status: ?http.Status,
    err: ?anyerror,
};

/// Optional observability hook invoked once each physical exchange completes or aborts.
pub const Trace = struct {
    ctx: ?*anyopaque = null,
    on_exchange: *const fn (ctx: ?*anyopaque, metrics: ExchangeMetrics) void,

    pub fn record(self: Trace, metrics: ExchangeMetrics) void {
        self.on_exchange(self.ctx, metrics);
    }
};

/// Request payload mode for a single physical HTTP exchange.
pub const RequestBody = union(enum) {
    none,
    bytes: []const u8,
    stream_fixed: u64,
    stream_chunked,

    /// True iff the payload can be sent again from byte 0 (needed for stale-connection
    /// retry or 307/308 redirects).
    pub fn isRewindable(self: RequestBody) bool {
        return switch (self) {
            .none, .bytes => true,
            .stream_fixed, .stream_chunked => false,
        };
    }

    pub fn toRequestFraming(self: RequestBody) h1.RequestFraming {
        return switch (self) {
            .none => .none,
            .bytes => |b| if (b.len == 0) .none else .{ .content_length = b.len },
            .stream_fixed => |len| .{ .content_length = len },
            .stream_chunked => .chunked,
        };
    }
};

/// Parameters describing one physical HTTP roundtrip.
pub const ExchangeRequest = struct {
    method: http.Method,
    origin: http.Origin,
    /// Origin-form request-target (e.g. "/v1/items?a=1"). Empty defaults to "/".
    target: []const u8 = "/",
    headers: []const http.Header = &.{},
    body: RequestBody = .none,
    parse_options: h1.ParseOptions = .{},
    /// Timeout scoped to TCP/TLS dial + pool wait when opening the connection.
    connect_timeout: zio.Timeout = .none,
    /// Timeout scoped to waiting for response status-line and headers.
    response_header_timeout: zio.Timeout = .none,
    /// Per-read idle timeout while streaming the response body (guards against Slowloris).
    read_idle_timeout: zio.Timeout = .none,
    /// When non-null on a body-bearing request, sends `Expect: 100-continue` and waits
    /// at most this duration for `100 Continue` or an early rejection before sending the body.
    expect_continue_timeout: ?zio.Duration = null,
    /// When true, sends `Connection: close` and never returns the socket to the pool.
    close_connection: bool = false,
};

/// Handle to one active HTTP/1.1 exchange owning a linear connection lease.
///
/// Always `defer exchange.deinit()`. Calling `deinit()` more than once is a safe no-op.
pub const Exchange = struct {
    ptr: ?*anyopaque,
    vtable: *const Exchange.VTable,

    pub const VTable = struct {
        writer: *const fn (ptr: *anyopaque) *Writer,
        unwrapWriteError: *const fn (ptr: *const anyopaque) ?anyerror,
        receiveHead: *const fn (ptr: *anyopaque) anyerror!*const h1.ResponseHead,
        reader: *const fn (ptr: *anyopaque) *Reader,
        unwrapReadError: *const fn (ptr: *const anyopaque) ?anyerror,
        deinit: *const fn (ptr: *anyopaque) void,
    };

    /// Returns the framed request body writer.
    /// Precondition: exchange is active (not deinited), uses a streaming body mode,
    /// and `receiveHead()` has not yet been called.
    pub fn writer(self: *Exchange) *Writer {
        return self.vtable.writer(self.ptr.?);
    }

    /// Recovers the concrete error after `writer()` returned `error.WriteFailed`.
    pub fn unwrapWriteError(self: *const Exchange) ?anyerror {
        const p = self.ptr orelse return null;
        return self.vtable.unwrapWriteError(p);
    }

    /// Finishes any open request body stream, flushes the request, performs a transparent
    /// stale-connection retry when safe, and returns the final (non-1xx) response head.
    /// Precondition: exchange is active (not deinited).
    pub fn receiveHead(self: *Exchange) anyerror!*const h1.ResponseHead {
        return self.vtable.receiveHead(self.ptr.?);
    }

    /// Returns the framed response body reader.
    /// Precondition: exchange is active (not deinited) and `receiveHead()` succeeded.
    pub fn reader(self: *Exchange) *Reader {
        return self.vtable.reader(self.ptr.?);
    }

    /// Recovers the concrete error after `reader()` returned `error.ReadFailed`.
    pub fn unwrapReadError(self: *const Exchange) ?anyerror {
        const p = self.ptr orelse return null;
        return self.vtable.unwrapReadError(p);
    }

    /// Best-effort drains up to `max_bytes` of an unread response body so keep-alive
    /// connections remain reusable. Performs one trailing 1-byte probe (including at
    /// `max_bytes == 0`) so exact-length or empty chunked responses consume `0\r\n\r\n`.
    /// Precondition: `receiveHead()` succeeded (no-op if already deinited).
    pub fn drainSmallBody(self: *Exchange, max_bytes: usize) void {
        if (self.ptr == null) return;
        const r = self.reader();
        var buf: [512]u8 = undefined;
        var drained: usize = 0;
        while (drained < max_bytes) {
            const step = @min(buf.len, max_bytes - drained);
            const n = r.readSliceShort(buf[0..step]) catch return;
            if (n == 0) return;
            drained += n;
        }
        // Probe 1 byte so exact-length chunked responses reach `.done` (EOF).
        _ = r.readSliceShort(buf[0..1]) catch {};
    }

    /// Releases or discards the underlying connection and frees exchange state.
    /// Safe to call multiple times (idempotent).
    pub fn deinit(self: *Exchange) void {
        const p = self.ptr orelse return;
        self.ptr = null;
        self.vtable.deinit(p);
    }
};

ptr: *anyopaque,
vtable: *const VTable,

pub const VTable = struct {
    openExchange: *const fn (ptr: *anyopaque, req: ExchangeRequest) anyerror!Exchange,
};

pub fn openExchange(self: Transport, req: ExchangeRequest) anyerror!Exchange {
    return self.vtable.openExchange(self.ptr, req);
}

/// True for local client, validation, configuration, or cancellation errors that must
/// neither trip a circuit breaker nor deposit into a retry budget.
pub fn isLocalClientError(err: anyerror) bool {
    return switch (err) {
        error.Canceled,
        error.OutOfMemory,
        error.PoolClosed,
        error.PoolBusy,
        error.NoPoolAttached,
        error.CircuitOpen,
        error.InvalidMethod,
        error.InvalidRequestTarget,
        error.InvalidHeaderName,
        error.InvalidHeaderValue,
        error.ManagedHeaderConflict,
        error.DuplicateHostHeader,
        error.AddressBlocked,
        error.UnsupportedScheme,
        error.InvalidUri,
        error.InvalidCredentials,
        error.MissingHost,
        error.InvalidHost,
        error.HostTooLong,
        error.InvalidPort,
        error.BodyNotAllowed,
        error.UnsupportedBodyMode,
        error.ContentLengthExceeded,
        error.ContentLengthMismatch,
        error.AlreadyFinished,
        error.UnixSocketsUnsupported,
        error.UnixSocketRedirectBlocked,
        error.InvalidProxyUrl,
        error.InvalidProxyCredentials,
        error.UnsupportedProxyScheme,
        error.InvalidCaCert,
        error.InvalidClientAuth,
        error.TlsServerNameRequired,
        => true,
        else => false,
    };
}

test "RequestBody rewindability, framing conversion, and isLocalClientError classification" {
    const b_none: RequestBody = .none;
    const b_chunked: RequestBody = .stream_chunked;
    try std.testing.expect(b_none.isRewindable());
    try std.testing.expect((RequestBody{ .bytes = "abc" }).isRewindable());
    try std.testing.expect(!(RequestBody{ .stream_fixed = 10 }).isRewindable());
    try std.testing.expect(!b_chunked.isRewindable());

    try std.testing.expectEqual(h1.RequestFraming.none, b_none.toRequestFraming());
    try std.testing.expectEqual(h1.RequestFraming.none, (RequestBody{ .bytes = "" }).toRequestFraming());
    try std.testing.expectEqual(h1.RequestFraming{ .content_length = 3 }, (RequestBody{ .bytes = "abc" }).toRequestFraming());
    try std.testing.expectEqual(h1.RequestFraming{ .content_length = 42 }, (RequestBody{ .stream_fixed = 42 }).toRequestFraming());
    try std.testing.expectEqual(h1.RequestFraming.chunked, b_chunked.toRequestFraming());

    // Local validation/config/cancellation errors must be classified as local, never upstream.
    try std.testing.expect(isLocalClientError(error.InvalidProxyCredentials));
    try std.testing.expect(isLocalClientError(error.InvalidUri));
    try std.testing.expect(isLocalClientError(error.UnsupportedBodyMode));
    try std.testing.expect(isLocalClientError(error.Canceled));
    try std.testing.expect(!isLocalClientError(error.ConnectionResetByPeer));
    try std.testing.expect(!isLocalClientError(error.Timeout));
}

test "Exchange.drainSmallBody handles exact chunked boundary, oversize cap, and idempotent deinit" {
    const DummyEx = struct {
        br: *h1.BodyReader,
        deinit_calls: usize = 0,
        fn w(_: *anyopaque) *Writer {
            unreachable;
        }
        fn uw(_: *const anyopaque) ?anyerror {
            return null;
        }
        fn rh(_: *anyopaque) anyerror!*const h1.ResponseHead {
            unreachable;
        }
        fn rd(p: *anyopaque) *Reader {
            const self: *@This() = @ptrCast(@alignCast(p));
            return &self.br.interface;
        }
        fn ur(_: *const anyopaque) ?anyerror {
            return null;
        }
        fn di(p: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(p));
            self.deinit_calls += 1;
        }
    };
    const vt: Exchange.VTable = .{
        .writer = DummyEx.w,
        .unwrapWriteError = DummyEx.uw,
        .receiveHead = DummyEx.rh,
        .reader = DummyEx.rd,
        .unwrapReadError = DummyEx.ur,
        .deinit = DummyEx.di,
    };

    // Exact-length chunked body (4 bytes) drained with max_bytes = 4 must consume `0\r\n\r\n`.
    {
        var wire = Reader.fixed("4\r\nabcd\r\n0\r\n\r\n");
        var br_buf: [64]u8 = undefined;
        var br: h1.BodyReader = undefined;
        br.init(&wire, .chunked, &br_buf);

        var dummy: DummyEx = .{ .br = &br };
        var ex: Exchange = .{ .ptr = &dummy, .vtable = &vt };
        ex.drainSmallBody(4);
        try std.testing.expect(br.isComplete());

        ex.deinit();
        ex.deinit();
        try std.testing.expectEqual(@as(usize, 1), dummy.deinit_calls);
        ex.drainSmallBody(4);
    }

    // Body exceeding max_bytes + reader buffer stops draining early and leaves `!isComplete()`.
    {
        const payload: [64]u8 = @splat('a');
        var wire = Reader.fixed(&payload);
        var br_buf: [8]u8 = undefined;
        var br: h1.BodyReader = undefined;
        br.init(&wire, .{ .fixed = payload.len }, &br_buf);

        var dummy: DummyEx = .{ .br = &br };
        var ex: Exchange = .{ .ptr = &dummy, .vtable = &vt };
        ex.drainSmallBody(4);
        try std.testing.expect(!br.isComplete());
    }

    // max_bytes = 0 still probes empty chunked terminator.
    {
        var wire = Reader.fixed("0\r\n\r\n");
        var br_buf: [16]u8 = undefined;
        var br: h1.BodyReader = undefined;
        br.init(&wire, .chunked, &br_buf);

        var dummy: DummyEx = .{ .br = &br };
        var ex: Exchange = .{ .ptr = &dummy, .vtable = &vt };
        ex.drainSmallBody(0);
        try std.testing.expect(br.isComplete());
    }
}
