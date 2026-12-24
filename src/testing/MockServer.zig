//! Scriptable local loopback TCP & TLS server built on `zio` and `dacheng-zig/tls`.
//!
//! Binds to `127.0.0.1:0` so concurrent test runs never collide on ports.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

const zio = @import("zio");
const tls = @import("tls");
const http = @import("../http.zig");
pub const tls_fixtures = @import("tls_fixtures.zig");

const MockServer = @This();

server: ?zio.net.Server = null,
group: zio.Group = .init,
stopped: std.atomic.Value(bool) = .init(true),

pub const empty: MockServer = .{};

pub const HandlerFn = *const fn (ctx: ?*anyopaque, stream: zio.net.Stream) void;
pub const TlsHandlerFn = *const fn (ctx: ?*anyopaque, stream: *TlsStream) void;

/// Heap-pinned TLS server connection handed to `TlsHandlerFn` so handlers keep
/// coroutine stacks small while performing full-duplex TLS reads and writes.
/// Handlers MUST call `try ts.flush()` after writing; `deinit()` does not auto-flush.
pub const TlsStream = struct {
    tcp: zio.net.Stream,
    raw_reader: zio.net.Stream.Reader,
    raw_writer: zio.net.Stream.Writer,
    tls_conn: tls.Connection,
    tls_reader: tls.Connection.Reader,
    tls_writer: tls.Connection.Writer,
    in_buf: [tls.input_buffer_len]u8,
    out_buf: [tls.output_buffer_len]u8,
    app_r_buf: [4096]u8,
    app_w_buf: [4096]u8,

    pub fn reader(self: *TlsStream) *Reader {
        return &self.tls_reader.interface;
    }

    pub fn writer(self: *TlsStream) *Writer {
        return &self.tls_writer.interface;
    }

    pub fn flush(self: *TlsStream) !void {
        try self.tls_writer.interface.flush();
    }

    pub fn info(self: *const TlsStream) tls.HandshakeInfo {
        return self.tls_conn.info;
    }

    pub fn closeTls(self: *TlsStream) void {
        self.tls_conn.close() catch {};
    }
};

/// Starts accepting plain TCP connections in a background task owned by `self.group`.
/// Caller must keep `self` pinned in memory until `stop()` returns.
pub fn start(self: *MockServer, ctx: ?*anyopaque, handler: HandlerFn) !void {
    const bind_addr = try zio.net.IpAddress.parseIp4("127.0.0.1", 0);
    const server = try bind_addr.listen(.{});
    errdefer {
        server.close();
        self.* = .empty;
    }

    self.* = .{
        .server = server,
        .group = .init,
        .stopped = .init(false),
    };

    try self.group.spawn(acceptLoop, .{ self, ctx, handler });
}

/// Starts accepting TLS connections in a background task owned by `self.group`.
/// `server_cfg` (including any referenced `CertKeyPair` / `TrustStore`) must outlive `stop()`.
pub fn startTls(
    self: *MockServer,
    gpa: Allocator,
    server_cfg: tls.ServerConfig,
    ctx: ?*anyopaque,
    handler: TlsHandlerFn,
) !void {
    const bind_addr = try zio.net.IpAddress.parseIp4("127.0.0.1", 0);
    const server = try bind_addr.listen(.{});
    errdefer {
        server.close();
        self.* = .empty;
    }

    self.* = .{
        .server = server,
        .group = .init,
        .stopped = .init(false),
    };

    try self.group.spawn(acceptTlsLoop, .{ self, gpa, server_cfg, ctx, handler });
}

/// Stops accepting new connections, cancels active server tasks, and closes the listener.
/// Idempotent and safe on an unstarted `.empty` `MockServer`.
pub fn stop(self: *MockServer) void {
    if (self.stopped.swap(true, .acq_rel)) return;
    // Cancel tasks BEFORE closing the listener so acceptLoop/handlers never touch a closed fd.
    self.group.cancel();
    if (self.server) |srv| {
        srv.close();
        self.server = null;
    }
}

pub fn port(self: *const MockServer) u16 {
    return self.server.?.socket.address.ip.getPort();
}

pub fn origin(self: *const MockServer) http.Origin {
    return .initNet(.http, "127.0.0.1", self.port());
}

pub fn httpsOrigin(self: *const MockServer, host: []const u8) http.Origin {
    return .initNet(.https, host, self.port());
}

/// Drains HTTP header lines until the empty `\r\n` terminator.
pub fn drainHeaders(r: *Reader) !void {
    while (true) {
        const line = try r.takeDelimiterInclusive('\n');
        if (std.mem.eql(u8, line, "\r\n")) return;
    }
}

/// Reads the HTTP request line (including trailing `\r\n`) into `buf` and drains
/// remaining headers until the empty `\r\n` terminator.
/// Returns `error.BufferTooSmall` if the request line exceeds `buf.len`.
pub fn readRequestHead(r: *Reader, buf: []u8) ![]const u8 {
    const first = try r.takeDelimiterInclusive('\n');
    if (first.len > buf.len) return error.BufferTooSmall;
    @memcpy(buf[0..first.len], first);
    try drainHeaders(r);
    return buf[0..first.len];
}

fn acceptLoop(self: *MockServer, ctx: ?*anyopaque, handler: HandlerFn) void {
    const srv = self.server orelse return;
    while (!self.stopped.load(.acquire)) {
        const stream = srv.accept(.{}) catch break;
        self.group.spawn(runHandler, .{ handler, ctx, stream }) catch {
            stream.close();
        };
    }
}

fn runHandler(handler: HandlerFn, ctx: ?*anyopaque, stream: zio.net.Stream) void {
    defer stream.close();
    handler(ctx, stream);
}

fn acceptTlsLoop(
    self: *MockServer,
    gpa: Allocator,
    server_cfg: tls.ServerConfig,
    ctx: ?*anyopaque,
    handler: TlsHandlerFn,
) void {
    const srv = self.server orelse return;
    while (!self.stopped.load(.acquire)) {
        const stream = srv.accept(.{}) catch break;
        self.group.spawn(runTlsHandler, .{ gpa, server_cfg, handler, ctx, stream }) catch {
            stream.close();
        };
    }
}

fn runTlsHandler(
    gpa: Allocator,
    server_cfg: tls.ServerConfig,
    handler: TlsHandlerFn,
    ctx: ?*anyopaque,
    tcp: zio.net.Stream,
) void {
    defer tcp.close();

    const ts = gpa.create(TlsStream) catch return;
    defer gpa.destroy(ts);

    ts.tcp = tcp;
    ts.raw_reader = tcp.reader(&ts.in_buf);
    ts.raw_writer = tcp.writer(&ts.out_buf);
    ts.tls_conn = tls.server(&ts.raw_reader.interface, &ts.raw_writer.interface, server_cfg) catch return;
    defer ts.tls_conn.deinit();

    ts.tls_reader = ts.tls_conn.reader(&ts.app_r_buf);
    ts.tls_writer = ts.tls_conn.writer(&ts.app_w_buf);

    handler(ctx, ts);
}

test "MockServer.stop is idempotent and readRequestHead rejects oversized lines" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const Noop = struct {
        fn handle(_: ?*anyopaque, _: zio.net.Stream) void {}
    };
    var srv: MockServer = undefined;
    try srv.start(null, Noop.handle);
    srv.stop();
    srv.stop();

    var r = Reader.fixed("GET /very-long-path HTTP/1.1\r\nHost: x\r\n\r\n");
    var tiny: [8]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, readRequestHead(&r, &tiny));
}
