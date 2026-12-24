//! Single physical TCP/UDS/TLS connection with single-allocation heap-pinned buffers.
//!
//! Design invariants:
//! - Packs struct state, normalized host/path bytes, socket buffers, and TLS state/buffers
//!   into one aligned heap allocation (`*Connection`). Keeps `zio` coroutine stacks small
//!   and guarantees self-referential `std.Io.Reader`/`Writer` and `tls.Connection` pointers
//!   never move.
//! - Uses `dacheng-zig/tls` (in-place AEAD, lock-free full-duplex read/write halves, ALPN,
//!   mTLS, RFC 6066 IP-literal SNI omission, secret zeroization on `destroy()`).
//! - Unwraps `error.ReadFailed`/`error.WriteFailed` through inner TLS -> outer TLS -> socket
//!   so callers and `zio.withTimeout` recover concrete TLS alerts and `error.Canceled`.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const assert = std.debug.assert;

const zio = @import("zio");
const tls = @import("tls");
const http = @import("http.zig");
const h1 = @import("h1.zig");
const tls_config = @import("tls_config.zig");
const proxy_mod = @import("proxy.zig");

const Connection = @This();

pub const CaStore = tls_config.CaStore;
pub const TlsConfig = tls_config.TlsConfig;
pub const CertKeyPair = tls_config.CertKeyPair;
pub const KeyLog = tls_config.KeyLog;
pub const Alert = tls_config.Alert;
pub const HandshakeInfo = tls_config.HandshakeInfo;
pub const ProxyConfig = proxy_mod.ProxyConfig;

pub const default_read_buffer_size: usize = 8 * 1024;
pub const default_write_buffer_size: usize = 4 * 1024;

/// Post-DNS IP address filter hook invoked before connecting to a target address.
/// Prevents SSRF and DNS-rebinding by validating resolved IP addresses.
///
/// Note: when routing hostnames through an HTTP/HTTPS proxy or `socks5h://` (remote DNS),
/// the target hostname is resolved on the proxy side, so `AddressFilter` only validates
/// explicit target IP literals; enforce SSRF policy on the proxy itself for hostname targets.
pub const AddressFilter = struct {
    ctx: ?*anyopaque = null,
    allow: *const fn (ctx: ?*anyopaque, addr: zio.net.IpAddress) bool,
};

/// Returns true if `addr` is loopback, private (RFC 1918 / ULA), link-local
/// (incl. `169.254.169.254`), CGNAT (`100.64.0.0/10`), documentation/benchmarking,
/// unspecified, multicast, NAT64-wrapped private IPv4, or IPv4-mapped private IPv6.
pub fn isPrivateOrLoopback(addr: zio.net.IpAddress) bool {
    return switch (addr.getFamily()) {
        .ipv4 => isPrivateIpv4(@bitCast(addr.in.addr)),
        .ipv6 => isPrivateIpv6(addr.in6.addr),
    };
}

/// Ready-to-use `AddressFilter` blocking non-public IPv4/IPv6 ranges for SSRF defense.
pub fn blockPrivateAddresses() AddressFilter {
    const Impl = struct {
        fn allow(_: ?*anyopaque, addr: zio.net.IpAddress) bool {
            return !isPrivateOrLoopback(addr);
        }
    };
    return .{ .allow = Impl.allow };
}

fn isPrivateIpv4(b: [4]u8) bool {
    return b[0] == 0 or // 0.0.0.0/8 unspecified
        b[0] == 10 or // 10.0.0.0/8 RFC 1918
        b[0] == 127 or // 127.0.0.0/8 loopback
        (b[0] == 100 and (b[1] & 0xC0) == 64) or // 100.64.0.0/10 CGNAT
        (b[0] == 169 and b[1] == 254) or // 169.254.0.0/16 link-local / metadata
        (b[0] == 172 and (b[1] & 0xF0) == 16) or // 172.16.0.0/12 RFC 1918
        (b[0] == 192 and b[1] == 0 and b[2] == 0) or // 192.0.0.0/24 IETF protocol assignments
        (b[0] == 192 and b[1] == 0 and b[2] == 2) or // 192.0.2.0/24 TEST-NET-1
        (b[0] == 192 and b[1] == 168) or // 192.168.0.0/16 RFC 1918
        (b[0] == 198 and (b[1] & 0xFE) == 18) or // 198.18.0.0/15 benchmarking
        (b[0] == 198 and b[1] == 51 and b[2] == 100) or // 198.51.100.0/24 TEST-NET-2
        (b[0] == 203 and b[1] == 0 and b[2] == 113) or // 203.0.113.0/24 TEST-NET-3
        b[0] >= 224; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + broadcast
}

fn isPrivateIpv6(b: [16]u8) bool {
    // Unspecified (::), loopback (::1), and deprecated IPv4-compatible (::a.b.c.d)
    const zero12: [12]u8 = @splat(0);
    if (std.mem.eql(u8, b[0..12], &zero12)) {
        const tail = b[12..16].*;
        if ((tail[0] == 0 and tail[1] == 0 and tail[2] == 0 and (tail[3] == 0 or tail[3] == 1))) return true;
        return isPrivateIpv4(tail);
    }

    // IPv4-mapped (::ffff:a.b.c.d) and IPv4-translated (::ffff:0:a.b.c.d)
    const v4_mapped = [12]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    if (std.mem.eql(u8, b[0..12], &v4_mapped)) return isPrivateIpv4(b[12..16].*);
    const v4_trans = [12]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0 };
    if (std.mem.eql(u8, b[0..12], &v4_trans)) return isPrivateIpv4(b[12..16].*);

    // Well-known NAT64 prefix (64:ff9b::/96) and local-use NAT64 (64:ff9b:1::/48)
    const nat64_wk = [12]u8{ 0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0 };
    if (std.mem.eql(u8, b[0..12], &nat64_wk)) return isPrivateIpv4(b[12..16].*);
    if (b[0] == 0x00 and b[1] == 0x64 and b[2] == 0xff and b[3] == 0x9b and b[4] == 0x00 and b[5] == 0x01) {
        return true;
    }

    // Discard-only (100::/64)
    const discard64 = [8]u8{ 0x01, 0x00, 0, 0, 0, 0, 0, 0 };
    if (std.mem.eql(u8, b[0..8], &discard64)) return true;

    // IETF protocol assignments (2001::/23, incl. Teredo 2001:0000::/32, Benchmarking 2001:2::/48,
    // ORCHID 2001:10::/28, ORCHIDv2 2001:20::/28) and documentation (2001:db8::/32, 3fff::/20).
    if (b[0] == 0x20 and b[1] == 0x01 and (b[2] & 0xFE) == 0x00) return true;
    if (b[0] == 0x20 and b[1] == 0x01 and b[2] == 0x0d and b[3] == 0xb8) return true;
    if (b[0] == 0x3f and b[1] == 0xff and (b[2] & 0xF0) == 0x00) return true;
    // SRv6 SIDs (5f00::/16) and 6to4 (2002::/16) embedded private IPv4.
    if (b[0] == 0x5f and b[1] == 0x00) return true;
    if (b[0] == 0x20 and b[1] == 0x02) {
        if (isPrivateIpv4(b[2..6].*)) return true;
    }

    // Unique local (fc00::/7), link-local (fe80::/10), deprecated site-local (fec0::/10), multicast (ff00::/8)
    if ((b[0] & 0xFE) == 0xFC) return true;
    if (b[0] == 0xFE and (b[1] & 0xC0) == 0x80) return true;
    if (b[0] == 0xFE and (b[1] & 0xC0) == 0xC0) return true;
    if (b[0] == 0xFF) return true;

    return false;
}

/// Phase timings recorded when a fresh `Connection` is dialed.
pub const ConnectTimings = struct {
    dns_ns: u64 = 0,
    tcp_ns: u64 = 0,
    tls_ns: u64 = 0,
};

pub const ConnectOptions = struct {
    io: std.Io,
    tls: TlsConfig,
    proxy: ?ProxyConfig = null,
    /// Optional Unix domain socket path overriding TCP dialing, proxy, and `address_filter`
    /// for plain `.http` targets (`.https` targets return `error.UnsupportedScheme`).
    unix_socket_path: ?[]const u8 = null,
    /// When true and routing plain `.http` through an HTTP/HTTPS proxy (e.g. `ws://`),
    /// establish a `CONNECT` tunnel instead of forward-proxying.
    force_connect_tunnel: bool = false,
    /// Optional post-DNS IP address filter applied to direct target connections, explicit
    /// target IP literals, and locally resolved `socks5://` targets (never blocks a
    /// configured proxy's own IP; hostname targets via HTTP/HTTPS/`socks5h` proxies are
    /// resolved remotely and must be filtered on the proxy).
    address_filter: ?AddressFilter = null,
    /// RFC 8305 Happy Eyeballs stagger delay between dual-stack attempts.
    happy_eyeballs_delay: zio.Duration = .fromMilliseconds(250),
    read_buffer_size: usize = default_read_buffer_size,
    write_buffer_size: usize = default_write_buffer_size,
};

const Kind = enum {
    plain,
    tls,
    tunnel_tls,
};

const TunnelMode = union(enum) {
    none,
    http_connect: struct { target: http.Origin, proxy: ProxyConfig },
    socks5: struct { target: http.Origin, proxy: ProxyConfig },
};

stream: zio.net.Stream,
stream_reader: zio.net.Stream.Reader,
stream_writer: zio.net.Stream.Writer,
/// Intrusive linked-list hook for the per-origin LIFO idle stack in `Pool`.
origin_node: std.DoublyLinkedList.Node = .{},
/// Intrusive linked-list hook for the global LRU idle eviction list in `Pool`.
global_idle_node: std.DoublyLinkedList.Node = .{},
kind: Kind,
scheme: http.Scheme,
port: u16,
host_slice: []const u8,
alloc_len: usize,
created_at: zio.Timestamp,
last_used_at: zio.Timestamp,
connect_timings: ConnectTimings = .{},
/// True once checked out from the pool after prior use.
reused: bool = false,
/// True when routed through any proxy (HTTP/HTTPS forward, CONNECT tunnel, or SOCKS5).
proxied: bool = false,
/// True only for HTTP/HTTPS forward-proxy connections pooled by proxy origin.
forward_proxy: bool = false,

const Plain = struct {
    connection: Connection,

    fn create(
        gpa: Allocator,
        origin_val: http.Origin,
        stream: zio.net.Stream,
        now: zio.Timestamp,
        opts: ConnectOptions,
        tunnel_mode: TunnelMode,
        proxied: bool,
        forward_proxy: bool,
    ) !*Plain {
        const read_buf_len = @max(opts.read_buffer_size, 1);
        const write_buf_len = @max(opts.write_buffer_size, 1);
        const host_or_path = origin_val.hostOrPath();
        const port_val: u16 = if (origin_val.asNet()) |n| n.port else 0;
        const len = try checkedSum(&.{ @sizeOf(Plain), host_or_path.len, read_buf_len, write_buf_len });
        const base = try gpa.alignedAlloc(u8, .of(Plain), len);
        errdefer gpa.free(base);

        const host_buf = base[@sizeOf(Plain)..][0..host_or_path.len];
        const read_buf = host_buf.ptr[host_buf.len..][0..read_buf_len];
        const write_buf = read_buf.ptr[read_buf.len..][0..write_buf_len];
        assert(base.ptr + len == write_buf.ptr + write_buf.len);

        switch (origin_val) {
            .unix => @memcpy(host_buf, host_or_path),
            .net => copyLowercase(host_buf, host_or_path),
        }

        const plain: *Plain = @ptrCast(base);
        plain.* = .{
            .connection = .{
                .stream = stream,
                .stream_reader = stream.reader(read_buf),
                .stream_writer = stream.writer(write_buf),
                .kind = .plain,
                .scheme = origin_val.scheme(),
                .port = port_val,
                .host_slice = host_buf,
                .alloc_len = len,
                .created_at = now,
                .last_used_at = now,
                .proxied = proxied,
                .forward_proxy = forward_proxy,
            },
        };

        try runTunnel(
            gpa,
            &plain.connection.stream_reader.interface,
            &plain.connection.stream_writer.interface,
            &plain.connection,
            tunnel_mode,
            opts.address_filter,
        );
        return plain;
    }

    fn destroy(self: *Plain, gpa: Allocator) void {
        const base: [*]align(@alignOf(Plain)) u8 = @ptrCast(self);
        gpa.free(base[0..self.connection.alloc_len]);
    }
};

const Tls = struct {
    tls_conn: tls.Connection,
    tls_reader: tls.Connection.Reader,
    tls_writer: tls.Connection.Writer,
    initialized: bool,
    connection: Connection,

    /// Creates a heap-pinned single-TLS connection.
    /// `bucket_origin` identifies the connection in `conn.origin()` / `Pool`, while
    /// `tls_host` is used for SNI and certificate verification (they differ when
    /// tunneling plain `ws://` through an `https://` proxy with `force_connect_tunnel`).
    fn create(
        gpa: Allocator,
        bucket_origin: http.Origin,
        tls_host: []const u8,
        stream: zio.net.Stream,
        now: zio.Timestamp,
        opts: ConnectOptions,
        tls_cfg: TlsConfig,
        tunnel_mode: TunnelMode,
        proxied: bool,
        forward_proxy: bool,
    ) !*Tls {
        const net = bucket_origin.asNet() orelse return error.UnsupportedScheme;
        const app_read_len = @max(opts.read_buffer_size, 1);
        const app_write_len = @max(opts.write_buffer_size, 1);

        const len = try checkedSum(&.{
            @sizeOf(Tls),
            net.host.len,
            tls.input_buffer_len,
            tls.output_buffer_len,
            app_read_len,
            app_write_len,
        });
        const base = try gpa.alignedAlloc(u8, .of(Tls), len);
        errdefer gpa.free(base);

        const host_buf = base[@sizeOf(Tls)..][0..net.host.len];
        const socket_read_buf = host_buf.ptr[host_buf.len..][0..tls.input_buffer_len];
        const socket_write_buf = socket_read_buf.ptr[socket_read_buf.len..][0..tls.output_buffer_len];
        const app_read_buf = socket_write_buf.ptr[socket_write_buf.len..][0..app_read_len];
        const app_write_buf = app_read_buf.ptr[app_read_buf.len..][0..app_write_len];
        assert(base.ptr + len == app_write_buf.ptr + app_write_buf.len);

        copyLowercase(host_buf, net.host);

        const tls_conn: *Tls = @ptrCast(base);
        // `tls_conn`, `tls_reader`, and `tls_writer` stay undefined until handshake completes;
        // `initialized == false` guards both `destroy()` and `unwrap*Error()` during `runTunnel`.
        tls_conn.initialized = false;
        tls_conn.connection = .{
            .stream = stream,
            .stream_reader = stream.reader(socket_read_buf),
            .stream_writer = stream.writer(socket_write_buf),
            .kind = .tls,
            .scheme = net.scheme.toScheme(),
            .port = net.port,
            .host_slice = host_buf,
            .alloc_len = len,
            .created_at = now,
            .last_used_at = now,
            .proxied = proxied,
            .forward_proxy = forward_proxy,
        };

        try runTunnel(
            gpa,
            &tls_conn.connection.stream_reader.interface,
            &tls_conn.connection.stream_writer.interface,
            &tls_conn.connection,
            tunnel_mode,
            opts.address_filter,
        );

        var tls_host_lower: [http.Origin.max_host_len]u8 = undefined;
        if (tls_host.len > tls_host_lower.len) return error.HostTooLong;
        copyLowercase(tls_host_lower[0..tls_host.len], tls_host);

        const t_tls_start = zio.Timestamp.now(.awake);
        const client_cfg = try tls_cfg.toClientConfig(gpa, opts.io, tls_host_lower[0..tls_host.len]);

        tls_conn.tls_conn = tls.client(
            &tls_conn.connection.stream_reader.interface,
            &tls_conn.connection.stream_writer.interface,
            client_cfg,
        ) catch |err| switch (err) {
            error.WriteFailed => return tls_conn.connection.stream_writer.err orelse error.WriteFailed,
            error.ReadFailed => return tls_conn.connection.stream_reader.err orelse error.ReadFailed,
            else => |e| return e,
        };
        tls_conn.initialized = true;
        tls_conn.tls_reader = tls_conn.tls_conn.reader(app_read_buf);
        tls_conn.tls_writer = tls_conn.tls_conn.writer(app_write_buf);
        tls_conn.connection.connect_timings.tls_ns =
            zio.Timestamp.now(.awake).toNanoseconds() -| t_tls_start.toNanoseconds();

        return tls_conn;
    }

    fn destroy(self: *Tls, gpa: Allocator) void {
        if (self.initialized) self.tls_conn.deinit();
        const base: [*]align(@alignOf(Tls)) u8 = @ptrCast(self);
        gpa.free(base[0..self.connection.alloc_len]);
    }
};

/// Double-TLS connection (`https://` proxy outer TLS + `CONNECT` + target inner TLS)
/// packed into a single heap-pinned allocation.
const TunnelTls = struct {
    outer_conn: tls.Connection,
    outer_reader: tls.Connection.Reader,
    outer_writer: tls.Connection.Writer,
    inner_conn: tls.Connection,
    inner_reader: tls.Connection.Reader,
    inner_writer: tls.Connection.Writer,
    outer_initialized: bool,
    inner_initialized: bool,
    connection: Connection,

    fn create(
        gpa: Allocator,
        target_origin: http.Origin,
        proxy: ProxyConfig,
        stream: zio.net.Stream,
        now: zio.Timestamp,
        opts: ConnectOptions,
    ) !*TunnelTls {
        const net = target_origin.asNet() orelse return error.UnsupportedScheme;
        const app_read_len = @max(opts.read_buffer_size, 1);
        const app_write_len = @max(opts.write_buffer_size, 1);

        // Inner TLS decrypts/encrypts in-place inside `outer_read_buf` and `outer_write_buf`,
        // so those buffers must meet `tls.input_buffer_len` / `tls.output_buffer_len`.
        const len = try checkedSum(&.{
            @sizeOf(TunnelTls),
            net.host.len,
            tls.input_buffer_len,
            tls.output_buffer_len,
            tls.input_buffer_len,
            tls.output_buffer_len,
            app_read_len,
            app_write_len,
        });
        const base = try gpa.alignedAlloc(u8, .of(TunnelTls), len);
        errdefer gpa.free(base);

        const host_buf = base[@sizeOf(TunnelTls)..][0..net.host.len];
        const socket_read_buf = host_buf.ptr[host_buf.len..][0..tls.input_buffer_len];
        const socket_write_buf = socket_read_buf.ptr[socket_read_buf.len..][0..tls.output_buffer_len];
        const outer_read_buf = socket_write_buf.ptr[socket_write_buf.len..][0..tls.input_buffer_len];
        const outer_write_buf = outer_read_buf.ptr[outer_read_buf.len..][0..tls.output_buffer_len];
        const inner_read_buf = outer_write_buf.ptr[outer_write_buf.len..][0..app_read_len];
        const inner_write_buf = inner_read_buf.ptr[inner_read_buf.len..][0..app_write_len];
        assert(base.ptr + len == inner_write_buf.ptr + inner_write_buf.len);

        copyLowercase(host_buf, net.host);

        const tunnel: *TunnelTls = @ptrCast(base);
        tunnel.outer_initialized = false;
        tunnel.inner_initialized = false;
        tunnel.connection = .{
            .stream = stream,
            .stream_reader = stream.reader(socket_read_buf),
            .stream_writer = stream.writer(socket_write_buf),
            .kind = .tunnel_tls,
            .scheme = .https,
            .port = net.port,
            .host_slice = host_buf,
            .alloc_len = len,
            .created_at = now,
            .last_used_at = now,
            .proxied = true,
            .forward_proxy = false,
        };
        errdefer {
            if (tunnel.inner_initialized) tunnel.inner_conn.deinit();
            if (tunnel.outer_initialized) tunnel.outer_conn.deinit();
        }

        // 1. Outer TLS handshake with the HTTPS proxy.
        var proxy_host_lower: [http.Origin.max_host_len]u8 = undefined;
        if (proxy.host.len > proxy_host_lower.len) return error.HostTooLong;
        copyLowercase(proxy_host_lower[0..proxy.host.len], proxy.host);

        const proxy_tls_cfg = switch (proxy.protocol) {
            .https => |h| h.tls orelse opts.tls,
            else => opts.tls,
        };
        const t_outer_tls = zio.Timestamp.now(.awake);
        const outer_cfg = try proxy_tls_cfg.toClientConfig(gpa, opts.io, proxy_host_lower[0..proxy.host.len]);

        tunnel.outer_conn = tls.client(
            &tunnel.connection.stream_reader.interface,
            &tunnel.connection.stream_writer.interface,
            outer_cfg,
        ) catch |err| switch (err) {
            error.WriteFailed => return tunnel.connection.stream_writer.err orelse error.WriteFailed,
            error.ReadFailed => return tunnel.connection.stream_reader.err orelse error.ReadFailed,
            else => |e| return e,
        };
        tunnel.outer_initialized = true;
        tunnel.outer_reader = tunnel.outer_conn.reader(outer_read_buf);
        tunnel.outer_writer = tunnel.outer_conn.writer(outer_write_buf);
        const outer_tls_ns = zio.Timestamp.now(.awake).toNanoseconds() -| t_outer_tls.toNanoseconds();

        // 2. HTTP CONNECT inside the outer TLS tunnel (billed to tcp_ns).
        const t_connect = zio.Timestamp.now(.awake);
        proxy_mod.establishConnectTunnel(
            gpa,
            &tunnel.outer_reader.interface,
            &tunnel.outer_writer.interface,
            target_origin,
            proxy,
        ) catch |err| switch (err) {
            error.WriteFailed => return unwrapTlsWriteErr(&tunnel.outer_writer, &tunnel.connection.stream_writer) orelse error.WriteFailed,
            error.ReadFailed => return unwrapTlsReadErr(&tunnel.outer_reader, &tunnel.connection.stream_reader) orelse error.ReadFailed,
            else => |e| return e,
        };
        tunnel.connection.connect_timings.tcp_ns +|=
            zio.Timestamp.now(.awake).toNanoseconds() -| t_connect.toNanoseconds();

        // 3. Inner end-to-end TLS handshake with the destination origin.
        const t_inner_tls = zio.Timestamp.now(.awake);
        const inner_cfg = try opts.tls.toClientConfig(gpa, opts.io, host_buf);

        tunnel.inner_conn = tls.client(
            &tunnel.outer_reader.interface,
            &tunnel.outer_writer.interface,
            inner_cfg,
        ) catch |err| switch (err) {
            error.WriteFailed => return unwrapTlsWriteErr(&tunnel.outer_writer, &tunnel.connection.stream_writer) orelse error.WriteFailed,
            error.ReadFailed => return unwrapTlsReadErr(&tunnel.outer_reader, &tunnel.connection.stream_reader) orelse error.ReadFailed,
            else => |e| return e,
        };
        tunnel.inner_initialized = true;
        tunnel.inner_reader = tunnel.inner_conn.reader(inner_read_buf);
        tunnel.inner_writer = tunnel.inner_conn.writer(inner_write_buf);
        const inner_tls_ns = zio.Timestamp.now(.awake).toNanoseconds() -| t_inner_tls.toNanoseconds();

        tunnel.connection.connect_timings.tls_ns = outer_tls_ns +| inner_tls_ns;
        return tunnel;
    }

    fn destroy(self: *TunnelTls, gpa: Allocator) void {
        if (self.inner_initialized) self.inner_conn.deinit();
        if (self.outer_initialized) self.outer_conn.deinit();
        const base: [*]align(@alignOf(TunnelTls)) u8 = @ptrCast(self);
        gpa.free(base[0..self.connection.alloc_len]);
    }
};

fn unwrapTlsReadErr(tls_r: *const tls.Connection.Reader, raw_r: *const zio.net.Stream.Reader) ?anyerror {
    if (tls_r.err) |e| {
        if (e != error.ReadFailed) return e;
    }
    return raw_r.err;
}

fn unwrapTlsWriteErr(tls_w: *const tls.Connection.Writer, raw_w: *const zio.net.Stream.Writer) ?anyerror {
    if (tls_w.err) |e| {
        if (e != error.WriteFailed) return e;
    }
    return raw_w.err;
}

fn runTunnel(
    gpa: Allocator,
    r: *Reader,
    w: *Writer,
    conn: *Connection,
    mode: TunnelMode,
    address_filter: ?AddressFilter,
) !void {
    switch (mode) {
        .none => {},
        .http_connect => |hc| {
            const t0 = zio.Timestamp.now(.awake);
            proxy_mod.establishConnectTunnel(gpa, r, w, hc.target, hc.proxy) catch |err| switch (err) {
                error.WriteFailed => return conn.unwrapWriteError() orelse error.WriteFailed,
                error.ReadFailed => return conn.unwrapReadError() orelse error.ReadFailed,
                else => |e| return e,
            };
            conn.connect_timings.tcp_ns +|= zio.Timestamp.now(.awake).toNanoseconds() -| t0.toNanoseconds();
        },
        .socks5 => |s5| {
            const net = s5.target.asNet() orelse return error.UnsupportedScheme;
            const s5_cfg = switch (s5.proxy.protocol) {
                .socks5 => |s| s,
                else => return error.ProxyConnectFailed,
            };

            // Explicit target IP literals were already checked by `connect()` against `address_filter`.
            const dest: proxy_mod.Socks5Destination = if (zio.net.IpAddress.parseIp(net.host, net.port)) |ip_addr|
                .{ .ip = ip_addr }
            else |_| if (s5_cfg.resolve_remote)
                .{ .domain = net.host }
            else blk: {
                var ordered: [32]zio.net.IpAddress = undefined;
                var dns_ns: u64 = 0;
                _ = try resolveFilteredAddresses(net.host, net.port, address_filter, &ordered, &dns_ns);
                conn.connect_timings.dns_ns +|= dns_ns;
                break :blk .{ .ip = ordered[0] };
            };

            const t0 = zio.Timestamp.now(.awake);
            proxy_mod.establishSocks5Tunnel(r, w, dest, net.port, s5_cfg.auth) catch |err| switch (err) {
                error.WriteFailed => return conn.unwrapWriteError() orelse error.WriteFailed,
                error.ReadFailed => return conn.unwrapReadError() orelse error.ReadFailed,
                else => |e| return e,
            };
            conn.connect_timings.tcp_ns +|= zio.Timestamp.now(.awake).toNanoseconds() -| t0.toNanoseconds();
        },
    }
}

/// Dials a TCP/UDS connection (directly or via proxy), completes any proxy tunnel and
/// TLS handshake(s), and returns a heap-pinned `*Connection`.
pub fn connect(gpa: Allocator, origin_val: http.Origin, opts: ConnectOptions) !*Connection {
    const uds_path: ?[]const u8 = switch (origin_val) {
        .unix => |path| path,
        .net => |net| if (opts.unix_socket_path) |p| blk: {
            if (net.scheme != .http) return error.UnsupportedScheme;
            break :blk p;
        } else null,
    };

    if (uds_path) |path| {
        var timings: ConnectTimings = .{};
        const stream = try dialUnixSocket(path, &timings);
        errdefer stream.close();
        const plain = try Plain.create(gpa, origin_val, stream, zio.Timestamp.now(.awake), opts, .none, false, false);
        plain.connection.connect_timings = timings;
        return &plain.connection;
    }

    const net = origin_val.asNet().?;
    const active_proxy: ?ProxyConfig = if (opts.proxy) |p|
        if (p.bypasses(origin_val)) null else p
    else
        null;

    // For proxied requests, apply `address_filter` to explicit target IP literals
    // rather than blocking a trusted local/corporate proxy's own address.
    if (active_proxy != null) {
        if (opts.address_filter) |f| {
            if (zio.net.IpAddress.parseIp(net.host, net.port)) |target_ip| {
                if (!f.allow(f.ctx, target_ip)) return error.AddressBlocked;
            } else |_| {}
        }
    }

    var timings: ConnectTimings = .{};
    const dial_host = if (active_proxy) |p| p.host else net.host;
    const dial_port = if (active_proxy) |p| p.port else net.port;
    const dial_filter: ?AddressFilter = if (active_proxy != null) null else opts.address_filter;
    const stream = try dialHostPort(dial_host, dial_port, opts.happy_eyeballs_delay, dial_filter, &timings);
    errdefer stream.close();

    const now = zio.Timestamp.now(.awake);

    const conn: *Connection = switch (net.scheme) {
        .http => if (active_proxy) |proxy| switch (proxy.protocol) {
            .http => blk: {
                const use_tunnel = opts.force_connect_tunnel;
                const bucket_origin: http.Origin = if (use_tunnel)
                    origin_val
                else
                    .initNet(.http, proxy.host, proxy.port);
                const tunnel: TunnelMode = if (use_tunnel)
                    .{ .http_connect = .{ .target = origin_val, .proxy = proxy } }
                else
                    .none;
                break :blk &(try Plain.create(gpa, bucket_origin, stream, now, opts, tunnel, true, !use_tunnel)).connection;
            },
            .https => |https_cfg| blk: {
                const use_tunnel = opts.force_connect_tunnel;
                const bucket_origin: http.Origin = if (use_tunnel)
                    origin_val
                else
                    .initNet(.https, proxy.host, proxy.port);
                const tls_conn = try Tls.create(
                    gpa,
                    bucket_origin,
                    proxy.host,
                    stream,
                    now,
                    opts,
                    https_cfg.tls orelse opts.tls,
                    .none,
                    true,
                    !use_tunnel,
                );
                errdefer tls_conn.destroy(gpa);
                if (use_tunnel) {
                    try runTunnel(
                        gpa,
                        &tls_conn.tls_reader.interface,
                        &tls_conn.tls_writer.interface,
                        &tls_conn.connection,
                        .{ .http_connect = .{ .target = origin_val, .proxy = proxy } },
                        opts.address_filter,
                    );
                }
                break :blk &tls_conn.connection;
            },
            .socks5 => &(try Plain.create(
                gpa,
                origin_val,
                stream,
                now,
                opts,
                .{ .socks5 = .{ .target = origin_val, .proxy = proxy } },
                true,
                false,
            )).connection,
        } else &(try Plain.create(gpa, origin_val, stream, now, opts, .none, false, false)).connection,

        .https => if (active_proxy) |proxy| switch (proxy.protocol) {
            .http => &(try Tls.create(
                gpa,
                origin_val,
                net.host,
                stream,
                now,
                opts,
                opts.tls,
                .{ .http_connect = .{ .target = origin_val, .proxy = proxy } },
                true,
                false,
            )).connection,
            .https => &(try TunnelTls.create(gpa, origin_val, proxy, stream, now, opts)).connection,
            .socks5 => &(try Tls.create(
                gpa,
                origin_val,
                net.host,
                stream,
                now,
                opts,
                opts.tls,
                .{ .socks5 = .{ .target = origin_val, .proxy = proxy } },
                true,
                false,
            )).connection,
        } else &(try Tls.create(gpa, origin_val, net.host, stream, now, opts, opts.tls, .none, false, false)).connection,
    };

    conn.connect_timings.dns_ns +|= timings.dns_ns;
    conn.connect_timings.tcp_ns +|= timings.tcp_ns;
    return conn;
}

fn dialUnixSocket(path: []const u8, timings: *ConnectTimings) !zio.net.Stream {
    if (!zio.net.has_unix_sockets) return error.UnixSocketsUnsupported;
    const t_start = zio.Timestamp.now(.awake);
    const addr = try zio.net.UnixAddress.init(path);
    const stream = try addr.connect(.{});
    timings.tcp_ns = zio.Timestamp.now(.awake).toNanoseconds() -| t_start.toNanoseconds();
    return stream;
}

/// Zeroizes any TLS keys, closes the underlying socket, and frees the pinned allocation.
/// Safe to invoke inside `defer` even when the current coroutine is canceled.
pub fn destroy(self: *Connection, gpa: Allocator) void {
    self.stream.close();
    switch (self.kind) {
        .plain => {
            const plain: *Plain = @fieldParentPtr("connection", self);
            plain.destroy(gpa);
        },
        .tls => {
            const tls_conn: *Tls = @fieldParentPtr("connection", self);
            tls_conn.destroy(gpa);
        },
        .tunnel_tls => {
            const tunnel: *TunnelTls = @fieldParentPtr("connection", self);
            tunnel.destroy(gpa);
        },
    }
}

pub fn host(self: *const Connection) []const u8 {
    return self.host_slice;
}

pub fn origin(self: *const Connection) http.Origin {
    return switch (self.scheme) {
        .http => .initNet(.http, self.host(), self.port),
        .https => .initNet(.https, self.host(), self.port),
        .http_unix => .initUnix(self.host()),
    };
}

/// Returns negotiated TLS handshake parameters (inner session for double-TLS tunnels,
/// outer proxy TLS session for plain `http://` over an `https://` forward or `CONNECT`
/// proxy), or `null` for plain TCP / UDS connections.
pub fn tlsInfo(self: *const Connection) ?HandshakeInfo {
    return switch (self.kind) {
        .plain => null,
        .tls => {
            const tls_conn: *const Tls = @fieldParentPtr("connection", self);
            return tls_conn.tls_conn.info;
        },
        .tunnel_tls => {
            const tunnel: *const TunnelTls = @fieldParentPtr("connection", self);
            return tunnel.inner_conn.info;
        },
    };
}

/// Returns the plaintext application reader.
pub fn reader(self: *Connection) *Reader {
    return switch (self.kind) {
        .plain => &self.stream_reader.interface,
        .tls => {
            const tls_conn: *Tls = @fieldParentPtr("connection", self);
            return &tls_conn.tls_reader.interface;
        },
        .tunnel_tls => {
            const tunnel: *TunnelTls = @fieldParentPtr("connection", self);
            return &tunnel.inner_reader.interface;
        },
    };
}

/// Returns the plaintext application writer.
pub fn writer(self: *Connection) *Writer {
    return switch (self.kind) {
        .plain => &self.stream_writer.interface,
        .tls => {
            const tls_conn: *Tls = @fieldParentPtr("connection", self);
            return &tls_conn.tls_writer.interface;
        },
        .tunnel_tls => {
            const tunnel: *TunnelTls = @fieldParentPtr("connection", self);
            return &tunnel.inner_writer.interface;
        },
    };
}

/// Flushes every TLS framing layer (inner -> outer) and the underlying socket buffer.
pub fn flush(self: *Connection) !void {
    switch (self.kind) {
        .plain => {
            self.stream_writer.interface.flush() catch {
                return self.unwrapWriteError() orelse error.WriteFailed;
            };
        },
        .tls => {
            const tls_conn: *Tls = @fieldParentPtr("connection", self);
            tls_conn.tls_writer.interface.flush() catch {
                return self.unwrapWriteError() orelse error.WriteFailed;
            };
        },
        .tunnel_tls => {
            const tunnel: *TunnelTls = @fieldParentPtr("connection", self);
            // `inner_writer.flush` encrypts into `outer_writer` and calls `outer_writer.flush`,
            // which encrypts into `stream_writer` and flushes the TCP socket.
            tunnel.inner_writer.interface.flush() catch {
                return self.unwrapWriteError() orelse error.WriteFailed;
            };
        },
    }
}

/// Recovers the concrete underlying read error (TLS alert/protocol error or socket
/// `Canceled`/`ConnectionResetByPeer`) after `reader()` returned `error.ReadFailed`.
pub fn unwrapReadError(self: *const Connection) ?anyerror {
    switch (self.kind) {
        .plain => {},
        .tls => {
            const tls_conn: *const Tls = @fieldParentPtr("connection", self);
            if (tls_conn.initialized) {
                if (tls_conn.tls_reader.err) |e| {
                    if (e != error.ReadFailed) return e;
                }
            }
        },
        .tunnel_tls => {
            const tunnel: *const TunnelTls = @fieldParentPtr("connection", self);
            if (tunnel.inner_initialized) {
                if (tunnel.inner_reader.err) |e| {
                    if (e != error.ReadFailed) return e;
                }
            }
            if (tunnel.outer_initialized) {
                if (tunnel.outer_reader.err) |e| {
                    if (e != error.ReadFailed) return e;
                }
            }
        },
    }
    return self.stream_reader.err;
}

/// Recovers the concrete underlying write error after `writer()` returned `error.WriteFailed`.
pub fn unwrapWriteError(self: *const Connection) ?anyerror {
    switch (self.kind) {
        .plain => {},
        .tls => {
            const tls_conn: *const Tls = @fieldParentPtr("connection", self);
            if (tls_conn.initialized) {
                if (tls_conn.tls_writer.err) |e| {
                    if (e != error.WriteFailed) return e;
                }
            }
        },
        .tunnel_tls => {
            const tunnel: *const TunnelTls = @fieldParentPtr("connection", self);
            if (tunnel.inner_initialized) {
                if (tunnel.inner_writer.err) |e| {
                    if (e != error.WriteFailed) return e;
                }
            }
            if (tunnel.outer_initialized) {
                if (tunnel.outer_writer.err) |e| {
                    if (e != error.WriteFailed) return e;
                }
            }
        },
    }
    return self.stream_writer.err;
}

/// Returns true iff this connection wraps one or two TLS sessions.
pub fn isTls(self: *const Connection) bool {
    return self.kind != .plain;
}

/// Checks whether the connection has zero unread bytes buffered across all layers
/// after a canceled/timed-out idle read (e.g. `Expect: 100-continue` wait timeout)
/// and clears stale transient read errors so the connection can safely proceed.
pub fn tryResetIdleReadAfterCancel(self: *Connection) bool {
    if (self.stream_reader.interface.bufferedLen() != 0) return false;
    switch (self.kind) {
        .plain => {},
        .tls => {
            const tls_conn: *Tls = @fieldParentPtr("connection", self);
            if (!tls_conn.initialized) return false;
            if (tls_conn.tls_conn.state.load(.acquire) != .open) return false;
            if (!tls_conn.tls_conn.isAtRecordBoundary()) return false;
            if (tls_conn.tls_reader.interface.bufferedLen() != 0) return false;
        },
        .tunnel_tls => {
            const tunnel: *TunnelTls = @fieldParentPtr("connection", self);
            if (!tunnel.outer_initialized or !tunnel.inner_initialized) return false;
            if (tunnel.outer_conn.state.load(.acquire) != .open or
                tunnel.inner_conn.state.load(.acquire) != .open) return false;
            if (!tunnel.outer_conn.isAtRecordBoundary() or
                !tunnel.inner_conn.isAtRecordBoundary()) return false;
            if (tunnel.outer_reader.interface.bufferedLen() != 0 or
                tunnel.inner_reader.interface.bufferedLen() != 0) return false;
        },
    }
    return self.tryRecoverTransientReadError();
}

/// Clears stale transient `Timeout`/`Canceled` read errors when every TLS layer
/// remains unfailed (`dacheng-zig/tls >= 0.1.2`), allowing callers to retry reading
/// over both plaintext and TLS connections.
pub fn tryRecoverTransientReadError(self: *Connection) bool {
    if (self.stream_reader.err) |e| {
        if (e != error.Canceled and e != error.Timeout) return false;
    }
    switch (self.kind) {
        .plain => {},
        .tls => {
            const tls_conn: *Tls = @fieldParentPtr("connection", self);
            if (!tls_conn.initialized) return false;
            if (tls_conn.tls_conn.state.load(.acquire) == .failed) return false;
            if (tls_conn.tls_reader.err) |e| {
                if (e != error.ReadFailed) return false;
            }
            tls_conn.tls_reader.err = null;
        },
        .tunnel_tls => {
            const tunnel: *TunnelTls = @fieldParentPtr("connection", self);
            if (!tunnel.outer_initialized or !tunnel.inner_initialized) return false;
            if (tunnel.outer_conn.state.load(.acquire) == .failed or
                tunnel.inner_conn.state.load(.acquire) == .failed) return false;
            if (tunnel.outer_reader.err) |e| {
                if (e != error.ReadFailed) return false;
            }
            if (tunnel.inner_reader.err) |e| {
                if (e != error.ReadFailed) return false;
            }
            tunnel.outer_reader.err = null;
            tunnel.inner_reader.err = null;
        },
    }
    self.stream_reader.err = null;
    return true;
}

/// Configures a per-read idle timeout on the underlying socket reader.
/// Reset to `.none` before returning the connection to a `Pool`.
pub fn setReadIdleTimeout(self: *Connection, timeout: zio.Timeout) void {
    self.stream_reader.timeout = timeout;
}

pub fn markUsed(self: *Connection, now: zio.Timestamp) void {
    self.last_used_at = now;
}

/// Returns true if the connection has exceeded its idle or total lifetime budget.
pub fn isExpired(
    self: *const Connection,
    now: zio.Timestamp,
    max_idle: ?zio.Duration,
    max_lifetime: ?zio.Duration,
) bool {
    if (max_idle) |idle_limit| {
        if (now.toNanoseconds() -| self.last_used_at.toNanoseconds() >= idle_limit.toNanoseconds()) return true;
    }
    if (max_lifetime) |life_limit| {
        if (now.toNanoseconds() -| self.created_at.toNanoseconds() >= life_limit.toNanoseconds()) return true;
    }
    return false;
}

fn dialHostPort(
    host_str: []const u8,
    port_num: u16,
    stagger_delay: zio.Duration,
    address_filter: ?AddressFilter,
    timings: *ConnectTimings,
) !zio.net.Stream {
    if (zio.net.IpAddress.parseIp(host_str, port_num)) |ip_addr| {
        if (address_filter) |f| {
            if (!f.allow(f.ctx, ip_addr)) return error.AddressBlocked;
        }
        const t_tcp = zio.Timestamp.now(.awake);
        const stream = try ip_addr.connect(.{});
        timings.tcp_ns = zio.Timestamp.now(.awake).toNanoseconds() -| t_tcp.toNanoseconds();
        return stream;
    } else |_| {}

    var ordered: [32]zio.net.IpAddress = undefined;
    const addr_count = try resolveFilteredAddresses(host_str, port_num, address_filter, &ordered, &timings.dns_ns);

    const t_tcp = zio.Timestamp.now(.awake);
    const stream = if (addr_count == 1)
        try ordered[0].connect(.{})
    else
        try happyEyeballsConnect(ordered[0..addr_count], stagger_delay);
    timings.tcp_ns = zio.Timestamp.now(.awake).toNanoseconds() -| t_tcp.toNanoseconds();
    return stream;
}

fn resolveFilteredAddresses(
    host_str: []const u8,
    port_num: u16,
    address_filter: ?AddressFilter,
    ordered: *[32]zio.net.IpAddress,
    dns_ns_out: *u64,
) !usize {
    const t_dns = zio.Timestamp.now(.awake);
    const hn = try zio.net.HostName.init(host_str);
    var lookup_buf: [32]zio.net.HostName.LookupResult = undefined;
    const count = try hn.lookup(&lookup_buf, .{ .port = port_num });
    dns_ns_out.* = zio.Timestamp.now(.awake).toNanoseconds() -| t_dns.toNanoseconds();

    const raw_count = interleaveDualStack(lookup_buf[0..count], ordered);
    if (raw_count == 0) return error.UnknownHostName;

    const f = address_filter orelse return raw_count;
    var addr_count: usize = 0;
    for (ordered[0..raw_count]) |addr| {
        if (f.allow(f.ctx, addr)) {
            ordered[addr_count] = addr;
            addr_count += 1;
        }
    }
    if (addr_count == 0) return error.AddressBlocked;
    return addr_count;
}

/// RFC 8305 §4 interleaving: alternates IPv6 and IPv4 addresses for dual-stack racing.
pub fn interleaveDualStack(
    results: []const zio.net.HostName.LookupResult,
    out: []zio.net.IpAddress,
) usize {
    var v6: [32]zio.net.IpAddress = undefined;
    var v4: [32]zio.net.IpAddress = undefined;
    var n6: usize = 0;
    var n4: usize = 0;

    for (results) |entry| {
        switch (entry) {
            .address => |addr| switch (addr.getFamily()) {
                .ipv6 => if (n6 < v6.len) {
                    v6[n6] = addr;
                    n6 += 1;
                },
                .ipv4 => if (n4 < v4.len) {
                    v4[n4] = addr;
                    n4 += 1;
                },
            },
            .canonical_name => {},
        }
    }

    var written: usize = 0;
    var idx6: usize = 0;
    var idx4: usize = 0;
    while (written < out.len and (idx6 < n6 or idx4 < n4)) {
        if (idx6 < n6) {
            out[written] = v6[idx6];
            written += 1;
            idx6 += 1;
        }
        if (written < out.len and idx4 < n4) {
            out[written] = v4[idx4];
            written += 1;
            idx4 += 1;
        }
    }
    return written;
}

/// RFC 8305 Happy Eyeballs concurrent connection racer.
/// Launches attempts staggered by `stagger_delay`; immediately advances if all launched
/// attempts have already failed. Cancels losers and closes any late-winning socket cleanly.
pub fn happyEyeballsConnect(
    addrs: []const zio.net.IpAddress,
    stagger_delay: zio.Duration,
) !zio.net.Stream {
    if (addrs.len == 0) return error.ConnectionRefused;
    if (addrs.len == 1) return addrs[0].connect(.{});

    const RaceState = struct {
        mutex: zio.Mutex = .init,
        cond: zio.Condition = .init,
        winner: ?zio.net.Stream = null,
        last_err: ?anyerror = null,
        finished: usize = 0,

        fn attempt(self: *@This(), addr: zio.net.IpAddress) void {
            if (addr.connect(.{})) |stream| {
                self.mutex.lockUncancelable();
                const claimed = (self.winner == null);
                if (claimed) self.winner = stream;
                self.finished += 1;
                self.cond.broadcast();
                self.mutex.unlock();

                if (!claimed) stream.close();
            } else |err| {
                self.mutex.lockUncancelable();
                if (self.winner == null and err != error.Canceled) {
                    self.last_err = err;
                }
                self.finished += 1;
                self.cond.broadcast();
                self.mutex.unlock();
            }
        }
    };

    var state: RaceState = .{};
    var group: zio.Group = .init;
    defer {
        group.cancel();
        state.mutex.lockUncancelable();
        if (state.winner) |s| {
            state.winner = null;
            state.mutex.unlock();
            s.close();
        } else {
            state.mutex.unlock();
        }
    }

    var launched: usize = 0;
    var launch_next = true;
    var next_stagger_deadline: zio.Timestamp = .fromNanoseconds(0);
    while (true) {
        if (launch_next and launched < addrs.len) {
            try group.spawn(RaceState.attempt, .{ &state, addrs[launched] });
            launched += 1;
            launch_next = false;
            next_stagger_deadline = .fromNanoseconds(
                zio.Timestamp.now(.awake).toNanoseconds() +| stagger_delay.toNanoseconds(),
            );
        }

        try state.mutex.lock();
        defer state.mutex.unlock();

        if (state.winner) |stream| {
            state.winner = null;
            return stream;
        }
        if (state.finished >= addrs.len) {
            return state.last_err orelse error.ConnectionRefused;
        }

        if (launched < addrs.len) {
            // Only wait when at least one launched attempt is still in flight; if all
            // launched attempts already failed, launch the next address immediately.
            if (state.finished < launched) {
                const now_ns = zio.Timestamp.now(.awake).toNanoseconds();
                const remaining_ns = next_stagger_deadline.toNanoseconds() -| now_ns;
                if (remaining_ns == 0) {
                    launch_next = true;
                    continue;
                }
                state.cond.waitTimeout(&state.mutex, .{ .duration = .fromNanoseconds(remaining_ns) }) catch |err| switch (err) {
                    error.Timeout => {
                        if (state.winner == null) launch_next = true;
                    },
                    error.Canceled => return error.Canceled,
                };
                if (state.winner) |stream| {
                    state.winner = null;
                    return stream;
                }
                if (state.finished >= launched) launch_next = true;
            } else {
                launch_next = true;
            }
        } else {
            try state.cond.wait(&state.mutex);
        }
    }
}

fn checkedSum(parts: []const usize) Allocator.Error!usize {
    var total: usize = 0;
    for (parts) |p| {
        total = std.math.add(usize, total, p) catch return error.OutOfMemory;
    }
    return total;
}

fn copyLowercase(dst: []u8, src: []const u8) void {
    assert(dst.len == src.len);
    for (src, 0..) |c, i| {
        dst[i] = std.ascii.toLower(c);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const MockServer = @import("testing/MockServer.zig");
const tls_fixtures = @import("testing/tls_fixtures.zig");

test "Connection plain HTTP/1.1 keep-alive roundtrip, expiry budgets, and timeout translation" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const Handler = struct {
        fn handle(_: ?*anyopaque, stream: zio.net.Stream) void {
            var rbuf: [1024]u8 = undefined;
            var wbuf: [1024]u8 = undefined;
            var r = stream.reader(&rbuf);
            var w = stream.writer(&wbuf);

            for (0..2) |idx| {
                MockServer.drainHeaders(&r.interface) catch return;
                if (idx == 0) {
                    w.interface.writeAll(
                        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst",
                    ) catch return;
                } else {
                    w.interface.writeAll(
                        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\nsecond\r\n0\r\n\r\n",
                    ) catch return;
                }
                w.interface.flush() catch return;
            }
        }
    };

    var srv: MockServer = undefined;
    try srv.start(null, Handler.handle);
    defer srv.stop();

    var ca_store: CaStore = .init;
    defer ca_store.deinit(gpa);

    const conn = try Connection.connect(gpa, srv.origin(), .{
        .io = rt.io(),
        .tls = .system(&ca_store),
    });
    defer conn.destroy(gpa);
    try std.testing.expectEqual(@as(?HandshakeInfo, null), conn.tlsInfo());

    const t0 = conn.created_at;
    const t_plus_10s = zio.Timestamp.fromNanoseconds(t0.toNanoseconds() + 10 * zio.time.ns_per_s);
    const t_plus_70s = zio.Timestamp.fromNanoseconds(t0.toNanoseconds() + 70 * zio.time.ns_per_s);
    try std.testing.expect(!conn.isExpired(t_plus_10s, .fromSeconds(60), .fromSeconds(300)));
    try std.testing.expect(conn.isExpired(t_plus_70s, .fromSeconds(60), .fromSeconds(300)));
    conn.markUsed(t_plus_70s);
    const t_plus_80s = zio.Timestamp.fromNanoseconds(t0.toNanoseconds() + 80 * zio.time.ns_per_s);
    try std.testing.expect(!conn.isExpired(t_plus_80s, .fromSeconds(60), .fromSeconds(300)));
    try std.testing.expect(conn.isExpired(t_plus_80s, .fromSeconds(60), .fromSeconds(75)));

    // Request 1 (Fixed)
    try h1.writeRequestHead(conn.writer(), .{ .method = .GET, .origin = conn.origin(), .target = "/one" });
    try conn.flush();
    var head1 = try h1.readResponseHead(gpa, conn.reader(), .GET, .{});
    defer head1.deinit(gpa);
    try std.testing.expectEqual(http.Status.ok, head1.status);
    try std.testing.expect(head1.keep_alive);
    var body_buf1: [64]u8 = undefined;
    var body1: h1.BodyReader = undefined;
    body1.init(conn.reader(), head1.framing, &body_buf1);
    const payload1 = try body1.interface.allocRemaining(gpa, .limited(1024));
    defer gpa.free(payload1);
    try std.testing.expectEqualStrings("first", payload1);
    try std.testing.expect(body1.isComplete());

    // Request 2 on same connection (Chunked + Connection: close)
    try h1.writeRequestHead(conn.writer(), .{ .method = .GET, .origin = conn.origin(), .target = "/two" });
    try conn.flush();
    var head2 = try h1.readResponseHead(gpa, conn.reader(), .GET, .{});
    defer head2.deinit(gpa);
    try std.testing.expectEqual(http.Status.ok, head2.status);
    try std.testing.expect(!head2.keep_alive);
    var body_buf2: [64]u8 = undefined;
    var body2: h1.BodyReader = undefined;
    body2.init(conn.reader(), head2.framing, &body_buf2);
    const payload2 = try body2.interface.allocRemaining(gpa, .limited(1024));
    defer gpa.free(payload2);
    try std.testing.expectEqualStrings("second", payload2);
    try std.testing.expect(body2.isComplete());

    // Timeout translation via unwrapReadError
    const conn2 = try Connection.connect(gpa, srv.origin(), .{
        .io = rt.io(),
        .tls = .system(&ca_store),
    });
    defer conn2.destroy(gpa);

    const ReadHeadOp = struct {
        fn run(alloc: Allocator, c: *Connection) !h1.ResponseHead {
            return h1.readResponseHead(alloc, c.reader(), .GET, .{}) catch |err| switch (err) {
                error.ReadFailed => return c.unwrapReadError() orelse error.ReadFailed,
                else => return err,
            };
        }
    };
    try std.testing.expectError(error.Timeout, zio.withTimeout(.fromMilliseconds(30), ReadHeadOp.run, .{ gpa, conn2 }));
}

test "Connection real offline TLS 1.3 roundtrip: custom CA, ALPN, mTLS, verify_ca, self_signed, and mismatch rejection" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    var srv_cert = try CertKeyPair.fromPem(gpa, tls_fixtures.server_crt, tls_fixtures.server_key);
    defer srv_cert.deinit(gpa);
    var cli_cert = try CertKeyPair.fromPem(gpa, tls_fixtures.client_crt, tls_fixtures.client_key);
    defer cli_cert.deinit(gpa);

    var ca_store: CaStore = .init;
    defer ca_store.deinit(gpa);
    try ca_store.addCertsFromPem(gpa, rt.io(), tls_fixtures.ca_crt);

    const HttpsEcho = struct {
        fn handle(_: ?*anyopaque, ts: *MockServer.TlsStream) void {
            MockServer.drainHeaders(ts.reader()) catch return;
            const alpn = ts.info().alpnProtocol() orelse "none";
            const authed: []const u8 = if (ts.info().peer_authenticated) "mtls" else "anon";
            var body_buf: [64]u8 = undefined;
            const body = std.fmt.bufPrint(&body_buf, "{s}|{s}", .{ alpn, authed }) catch return;
            ts.writer().print(
                "HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
                .{ body.len, body },
            ) catch return;
            ts.flush() catch return;
            ts.closeTls();
        }
    };

    // 1. CA-verified TLS 1.3 + ALPN + mTLS
    {
        var srv: MockServer = undefined;
        try srv.startTls(gpa, .{
            .identity = .{ .static = &srv_cert },
            .client_auth = .{ .require = ca_store.trustStore() },
            .alpn_protocols = &.{"http/1.1"},
            .io = rt.io(),
        }, null, HttpsEcho.handle);
        defer srv.stop();

        // Missing client cert: TLS 1.3 server rejects with certificate_required alert.
        var alert: Alert = undefined;
        var rejected = false;
        if (Connection.connect(gpa, srv.httpsOrigin("localhost"), .{
            .io = rt.io(),
            .tls = .{
                .verification = .{ .custom_ca = &ca_store },
                .alpn_protocols = &.{"http/1.1"},
                .alert_out = &alert,
            },
        })) |unauth_conn| {
            defer unauth_conn.destroy(gpa);
            try h1.writeRequestHead(unauth_conn.writer(), .{
                .method = .GET,
                .origin = unauth_conn.origin(),
                .target = "/",
            });
            _ = unauth_conn.flush() catch {};
            const head_res = h1.readResponseHead(gpa, unauth_conn.reader(), .GET, .{}) catch |err| switch (err) {
                error.ReadFailed => unauth_conn.unwrapReadError() orelse error.ReadFailed,
                else => err,
            };
            rejected = std.meta.isError(head_res);
        } else |_| {
            rejected = true;
        }
        try std.testing.expect(rejected);

        const conn = try Connection.connect(gpa, srv.httpsOrigin("localhost"), .{
            .io = rt.io(),
            .tls = .{
                .verification = .{ .custom_ca = &ca_store },
                .auth = &cli_cert,
                .alpn_protocols = &.{"http/1.1"},
            },
        });
        defer conn.destroy(gpa);

        const info = conn.tlsInfo().?;
        try std.testing.expectEqual(tls.Version.tls_1_3, info.version);
        try std.testing.expectEqualStrings("http/1.1", info.alpnProtocol().?);

        try h1.writeRequestHead(conn.writer(), .{ .method = .GET, .origin = conn.origin(), .target = "/" });
        try conn.flush();
        var head = try h1.readResponseHead(gpa, conn.reader(), .GET, .{});
        defer head.deinit(gpa);
        var br_buf: [64]u8 = undefined;
        var br: h1.BodyReader = undefined;
        br.init(conn.reader(), head.framing, &br_buf);
        const body = try br.interface.allocRemaining(gpa, .limited(256));
        defer gpa.free(body);
        try std.testing.expectEqualStrings("http/1.1|mtls", body);

        // verify_ca over IP literal (omits SNI per RFC 6066, skips hostname check, verifies CA chain).
        const ip_conn = try Connection.connect(gpa, srv.httpsOrigin("127.0.0.1"), .{
            .io = rt.io(),
            .tls = .{
                .verification = .{ .verify_ca = &ca_store },
                .auth = &cli_cert,
                .alpn_protocols = &.{"http/1.1"},
            },
        });
        defer ip_conn.destroy(gpa);
        try std.testing.expectEqual(tls.Version.tls_1_3, ip_conn.tlsInfo().?.version);
    }

    // 2. Self-signed server cert: rejected by custom_ca, accepted by .self_signed
    {
        var ss_cert = try CertKeyPair.fromPem(gpa, tls_fixtures.self_signed_crt, tls_fixtures.self_signed_key);
        defer ss_cert.deinit(gpa);

        var srv: MockServer = undefined;
        try srv.startTls(gpa, .{
            .identity = .{ .static = &ss_cert },
            .io = rt.io(),
        }, null, HttpsEcho.handle);
        defer srv.stop();

        try std.testing.expectError(
            error.CertificateIssuerNotFound,
            Connection.connect(gpa, srv.httpsOrigin("localhost"), .{
                .io = rt.io(),
                .tls = .customCa(&ca_store),
            }),
        );

        const conn = try Connection.connect(gpa, srv.httpsOrigin("localhost"), .{
            .io = rt.io(),
            .tls = .self_signed,
        });
        defer conn.destroy(gpa);
        try std.testing.expectEqual(tls.Version.tls_1_3, conn.tlsInfo().?.version);
    }
}

test "Connection real offline double-TLS TunnelTls over HTTPS proxy" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    var srv_cert = try CertKeyPair.fromPem(gpa, tls_fixtures.server_crt, tls_fixtures.server_key);
    defer srv_cert.deinit(gpa);
    var ca_store: CaStore = .init;
    defer ca_store.deinit(gpa);
    try ca_store.addCertsFromPem(gpa, rt.io(), tls_fixtures.ca_crt);

    const ProxyCtx = struct {
        io: std.Io,
        cert: *const CertKeyPair,
        saw_connect: std.atomic.Value(bool) = .init(false),

        fn handle(ctx: ?*anyopaque, outer_ts: *MockServer.TlsStream) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            var req_line_buf: [256]u8 = undefined;
            const req_line = MockServer.readRequestHead(outer_ts.reader(), &req_line_buf) catch return;
            if (!std.mem.startsWith(u8, req_line, "CONNECT app.example.test:443 ") and
                !std.mem.startsWith(u8, req_line, "CONNECT wrong.example.test:443 ")) return;
            self.saw_connect.store(true, .release);

            outer_ts.writer().writeAll("HTTP/1.1 200 Connection Established\r\n\r\n") catch return;
            outer_ts.flush() catch return;

            // Upgrade the decrypted outer TLS tunnel with an inner TLS 1.3 server session.
            var inner_in_buf: [tls.input_buffer_len]u8 = undefined;
            var inner_out_buf: [tls.output_buffer_len]u8 = undefined;
            var inner_r = outer_ts.tls_conn.reader(&inner_in_buf);
            var inner_w = outer_ts.tls_conn.writer(&inner_out_buf);

            var inner_conn = tls.server(&inner_r.interface, &inner_w.interface, .{
                .identity = .{ .static = self.cert },
                .io = self.io,
            }) catch return;
            defer inner_conn.deinit();

            var app_r_buf: [1024]u8 = undefined;
            var app_w_buf: [1024]u8 = undefined;
            var app_r = inner_conn.reader(&app_r_buf);
            var app_w = inner_conn.writer(&app_w_buf);

            MockServer.drainHeaders(&app_r.interface) catch return;
            app_w.interface.writeAll(
                "HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\ndouble-tls-ok",
            ) catch return;
            app_w.interface.flush() catch return;
            inner_conn.close() catch {};
            outer_ts.closeTls();
        }
    };

    var pctx: ProxyCtx = .{ .io = rt.io(), .cert = &srv_cert };
    var proxy_srv: MockServer = undefined;
    try proxy_srv.startTls(gpa, .{
        .identity = .{ .static = &srv_cert },
        .io = rt.io(),
    }, &pctx, ProxyCtx.handle);
    defer proxy_srv.stop();

    const conn = try Connection.connect(gpa, .initNet(.https, "app.example.test", 443), .{
        .io = rt.io(),
        .tls = .customCa(&ca_store),
        .proxy = .{
            .host = "localhost",
            .port = proxy_srv.port(),
            .protocol = .{ .https = .{ .tls = .customCa(&ca_store) } },
        },
    });
    defer conn.destroy(gpa);

    try std.testing.expect(pctx.saw_connect.load(.acquire));
    try std.testing.expectEqualStrings("app.example.test", conn.origin().asNet().?.host);

    try h1.writeRequestHead(conn.writer(), .{ .method = .GET, .origin = conn.origin(), .target = "/secret" });
    try conn.flush();
    var head = try h1.readResponseHead(gpa, conn.reader(), .GET, .{});
    defer head.deinit(gpa);
    var br_buf: [64]u8 = undefined;
    var br: h1.BodyReader = undefined;
    br.init(conn.reader(), head.framing, &br_buf);
    const body = try br.interface.allocRemaining(gpa, .limited(256));
    defer gpa.free(body);
    try std.testing.expectEqualStrings("double-tls-ok", body);

    // Inner hostname mismatch must be rejected with CertificateHostMismatch (not silently accepted).
    try std.testing.expectError(
        error.CertificateHostMismatch,
        Connection.connect(gpa, .initNet(.https, "wrong.example.test", 443), .{
            .io = rt.io(),
            .tls = .customCa(&ca_store),
            .proxy = .{
                .host = "localhost",
                .port = proxy_srv.port(),
                .protocol = .{ .https = .{ .tls = .customCa(&ca_store) } },
            },
        }),
    );
}

test "Happy Eyeballs interleaves IPv6/IPv4 and advances immediately on fast failure" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const v6_a = try zio.net.IpAddress.parseIp6("::1", 80);
    const v6_b = try zio.net.IpAddress.parseIp6("::2", 80);
    const v4_a = try zio.net.IpAddress.parseIp4("127.0.0.1", 80);
    const v4_b = try zio.net.IpAddress.parseIp4("127.0.0.2", 80);

    const lookup = [_]zio.net.HostName.LookupResult{
        .{ .address = v6_a },
        .{ .address = v6_b },
        .{ .address = v4_a },
        .{ .address = v4_b },
    };
    var out: [4]zio.net.IpAddress = undefined;
    try std.testing.expectEqual(@as(usize, 4), interleaveDualStack(&lookup, &out));
    try std.testing.expectEqual(zio.net.IpAddress.Family.ipv6, out[0].getFamily());
    try std.testing.expectEqual(zio.net.IpAddress.Family.ipv4, out[1].getFamily());
    try std.testing.expectEqual(zio.net.IpAddress.Family.ipv6, out[2].getFamily());
    try std.testing.expectEqual(zio.net.IpAddress.Family.ipv4, out[3].getFamily());

    // Bind & immediately close a listener to obtain a guaranteed-closed local port.
    const tmp_addr = try zio.net.IpAddress.parseIp4("127.0.0.1", 0);
    const closed_srv = try tmp_addr.listen(.{});
    const closed_port = closed_srv.socket.address.ip.getPort();
    closed_srv.close();

    const QuickServer = struct {
        fn handle(_: ?*anyopaque, _: zio.net.Stream) void {
            zio.sleep(.fromMilliseconds(50)) catch {};
        }
    };
    var srv: MockServer = undefined;
    try srv.start(null, QuickServer.handle);
    defer srv.stop();

    const dead_addr = try zio.net.IpAddress.parseIp4("127.0.0.1", closed_port);
    const live_addr = try zio.net.IpAddress.parseIp4("127.0.0.1", srv.port());

    // Even with a huge stagger_delay (2s), fast ECONNREFUSED on dead_addr must advance
    // immediately to live_addr without waiting 2s.
    const t0 = zio.Timestamp.now(.awake);
    const stream = try happyEyeballsConnect(&.{ dead_addr, live_addr }, .fromSeconds(2));
    defer stream.close();
    const elapsed_ms = (zio.Timestamp.now(.awake).toNanoseconds() -| t0.toNanoseconds()) / zio.time.ns_per_ms;
    try std.testing.expect(elapsed_ms < 500);
}

test "isPrivateOrLoopback classifies IPv4, IPv6, NAT64, and mapped SSRF ranges" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const blocked = [_][]const u8{
        "127.0.0.1",
        "10.0.0.1",
        "172.16.5.4",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "192.0.2.1",
        "198.18.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "fec0::1",
        "2001:db8::1",
        "100::1",
        "::ffff:127.0.0.1",
        "64:ff9b::169.254.169.254",
    };
    for (blocked) |ip| {
        try std.testing.expect(isPrivateOrLoopback(try zio.net.IpAddress.parseIp(ip, 80)));
    }

    const public = [_][]const u8{ "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111", "64:ff9b::1.1.1.1" };
    for (public) |ip| {
        try std.testing.expect(!isPrivateOrLoopback(try zio.net.IpAddress.parseIp(ip, 443)));
    }

    try std.testing.expectError(
        error.AddressBlocked,
        connect(gpa, .initNet(.http, "127.0.0.1", 80), .{
            .io = rt.io(),
            .tls = .no_verification,
            .address_filter = blockPrivateAddresses(),
        }),
    );
}

test "SOCKS5 and SOCKS5h tunnel handshake: RFC 1929 auth, remote DNS, and errors" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const Socks5Mock = struct {
        require_auth: bool = false,
        expected_user: []const u8 = "alice",
        expected_pass: []const u8 = "secret",
        reject_connect: bool = false,
        saw_domain_atyp: std.atomic.Value(bool) = .init(false),
        saw_proxy_auth_header: std.atomic.Value(bool) = .init(false),

        fn handle(ctx: ?*anyopaque, stream: zio.net.Stream) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            var rbuf: [1024]u8 = undefined;
            var wbuf: [1024]u8 = undefined;
            var sr = stream.reader(&rbuf);
            var sw = stream.writer(&wbuf);

            var hdr: [2]u8 = undefined;
            sr.interface.readSliceAll(&hdr) catch return;
            if (hdr[0] != 0x05) return;
            var methods: [255]u8 = undefined;
            sr.interface.readSliceAll(methods[0..hdr[1]]) catch return;

            if (self.require_auth) {
                var supports_userpass = false;
                for (methods[0..hdr[1]]) |m| {
                    if (m == 0x02) supports_userpass = true;
                }
                if (!supports_userpass) {
                    sw.interface.writeAll(&.{ 0x05, 0xFF }) catch return;
                    sw.interface.flush() catch return;
                    return;
                }
                sw.interface.writeAll(&.{ 0x05, 0x02 }) catch return;
                sw.interface.flush() catch return;

                var u_hdr: [2]u8 = undefined;
                sr.interface.readSliceAll(&u_hdr) catch return;
                var user_buf: [255]u8 = undefined;
                sr.interface.readSliceAll(user_buf[0..u_hdr[1]]) catch return;
                var p_len: [1]u8 = undefined;
                sr.interface.readSliceAll(&p_len) catch return;
                var pass_buf: [255]u8 = undefined;
                sr.interface.readSliceAll(pass_buf[0..p_len[0]]) catch return;

                const ok = u_hdr[0] == 0x01 and
                    std.mem.eql(u8, user_buf[0..u_hdr[1]], self.expected_user) and
                    std.mem.eql(u8, pass_buf[0..p_len[0]], self.expected_pass);
                sw.interface.writeAll(&.{ 0x01, if (ok) 0x00 else 0x01 }) catch return;
                sw.interface.flush() catch return;
                if (!ok) return;
            } else {
                sw.interface.writeAll(&.{ 0x05, 0x00 }) catch return;
                sw.interface.flush() catch return;
            }

            var req_hdr: [4]u8 = undefined;
            sr.interface.readSliceAll(&req_hdr) catch return;
            if (req_hdr[0] != 0x05 or req_hdr[1] != 0x01) return;

            var host_copy: [256]u8 = undefined;
            var host_len: usize = 0;
            switch (req_hdr[3]) {
                0x01 => {
                    var ip4: [4]u8 = undefined;
                    sr.interface.readSliceAll(&ip4) catch return;
                },
                0x03 => {
                    self.saw_domain_atyp.store(true, .release);
                    var dlen: [1]u8 = undefined;
                    sr.interface.readSliceAll(&dlen) catch return;
                    host_len = dlen[0];
                    sr.interface.readSliceAll(host_copy[0..host_len]) catch return;
                },
                0x04 => {
                    var ip6: [16]u8 = undefined;
                    sr.interface.readSliceAll(&ip6) catch return;
                },
                else => return,
            }
            var port_bytes: [2]u8 = undefined;
            sr.interface.readSliceAll(&port_bytes) catch return;

            if (self.reject_connect) {
                sw.interface.writeAll(&.{ 0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }) catch return;
                sw.interface.flush() catch return;
                return;
            }

            sw.interface.writeAll(&.{ 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0 }) catch return;
            sw.interface.flush() catch return;

            var req_line: [256]u8 = undefined;
            var req_line_len: usize = 0;
            var first = true;
            while (true) {
                const line = sr.interface.takeDelimiterInclusive('\n') catch return;
                if (std.mem.eql(u8, line, "\r\n")) break;
                if (first) {
                    first = false;
                    const trimmed = std.mem.trimEnd(u8, line, "\r\n");
                    req_line_len = @min(trimmed.len, req_line.len);
                    @memcpy(req_line[0..req_line_len], trimmed[0..req_line_len]);
                } else if (std.ascii.startsWithIgnoreCase(line, "proxy-authorization:")) {
                    self.saw_proxy_auth_header.store(true, .release);
                }
            }

            const body_domain = if (host_len > 0) host_copy[0..host_len] else "ip";
            var resp_body: [512]u8 = undefined;
            const body = std.fmt.bufPrint(&resp_body, "{s}|{s}", .{ req_line[0..req_line_len], body_domain }) catch return;
            sw.interface.print(
                "HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
                .{ body.len, body },
            ) catch return;
            sw.interface.flush() catch return;
        }
    };

    {
        var mock: Socks5Mock = .{ .require_auth = true };
        var srv: MockServer = undefined;
        try srv.start(&mock, Socks5Mock.handle);
        defer srv.stop();

        const conn = try connect(gpa, .initNet(.http, "nonexistent.invalid.test", 8080), .{
            .io = rt.io(),
            .tls = .no_verification,
            .proxy = .{
                .host = "127.0.0.1",
                .port = srv.port(),
                .protocol = .{ .socks5 = .{
                    .resolve_remote = true,
                    .auth = .{ .username = "alice", .password = "secret" },
                } },
            },
        });
        defer conn.destroy(gpa);

        try h1.writeRequestHead(conn.writer(), .{
            .method = .GET,
            .origin = .initNet(.http, "nonexistent.invalid.test", 8080),
            .target = "/hello",
        });
        try conn.flush();

        var head = try h1.readResponseHead(gpa, conn.reader(), .GET, .{});
        defer head.deinit(gpa);
        var br_buf: [256]u8 = undefined;
        var body_reader: h1.BodyReader = undefined;
        body_reader.init(conn.reader(), head.framing, &br_buf);
        var body_buf: [256]u8 = undefined;
        const n = try body_reader.interface.readSliceShort(&body_buf);
        try std.testing.expectEqualStrings("GET /hello HTTP/1.1|nonexistent.invalid.test", body_buf[0..n]);
        try std.testing.expect(mock.saw_domain_atyp.load(.acquire));
        try std.testing.expect(!mock.saw_proxy_auth_header.load(.acquire));

        try std.testing.expectError(
            error.ProxyAuthRequired,
            connect(gpa, .initNet(.http, "nonexistent.invalid.test", 80), .{
                .io = rt.io(),
                .tls = .no_verification,
                .proxy = .{
                    .host = "127.0.0.1",
                    .port = srv.port(),
                    .protocol = .{ .socks5 = .{
                        .resolve_remote = true,
                        .auth = .{ .username = "alice", .password = "wrong" },
                    } },
                },
            }),
        );
    }

    {
        var mock: Socks5Mock = .{ .reject_connect = true };
        var srv: MockServer = undefined;
        try srv.start(&mock, Socks5Mock.handle);
        defer srv.stop();

        try std.testing.expectError(
            error.ProxyConnectFailed,
            connect(gpa, .initNet(.http, "127.0.0.1", 80), .{
                .io = rt.io(),
                .tls = .no_verification,
                .proxy = .{
                    .host = "127.0.0.1",
                    .port = srv.port(),
                    .protocol = .{ .socks5 = .{ .resolve_remote = false } },
                },
            }),
        );
    }
}

test "Connection proxy tunnel timeout unwinds safely without touching uninitialized TLS state" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const HangProxy = struct {
        fn handle(_: ?*anyopaque, stream: zio.net.Stream) void {
            var rbuf: [256]u8 = undefined;
            var r = stream.reader(&rbuf);
            MockServer.drainHeaders(&r.interface) catch return;
            // Hold open until server shutdown cancels this handler.
            zio.sleep(.fromSeconds(5)) catch {};
        }
    };

    var srv: MockServer = undefined;
    try srv.start(null, HangProxy.handle);
    defer srv.stop();

    const ConnectOp = struct {
        fn run(alloc: Allocator, io: std.Io, proxy_port: u16) !*Connection {
            return connect(alloc, .initNet(.https, "example.com", 443), .{
                .io = io,
                .tls = .no_verification,
                .proxy = .{
                    .host = "127.0.0.1",
                    .port = proxy_port,
                    .protocol = .{ .http = .{} },
                },
            });
        }
    };

    try std.testing.expectError(
        error.Timeout,
        zio.withTimeout(.fromMilliseconds(30), ConnectOp.run, .{ gpa, rt.io(), srv.port() }),
    );
}

test "Connection IPv6 SSRF ranges, checked buffer sizing, empty Happy Eyeballs, and TLS idle-reset refusal" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    // Extended RFC 6890 / 9637 IPv6 reserved ranges are blocked.
    const blocked_v6 = [_][]const u8{
        "2001:0000:4136:e378:8000:63bf:3fff:fdd2", // Teredo (2001::/32)
        "2001:2::1", // Benchmarking (2001:2::/48)
        "2001:20::1", // ORCHIDv2 (2001:20::/28)
        "3fff::1", // RFC 9637 documentation (3fff::/20)
        "5f00::1", // SRv6 (5f00::/16)
    };
    for (blocked_v6) |ip_str| {
        const addr = try zio.net.IpAddress.parseIp6(ip_str, 443);
        try std.testing.expect(isPrivateOrLoopback(addr));
    }

    // Empty Happy Eyeballs slice returns error cleanly instead of asserting.
    try std.testing.expectError(
        error.ConnectionRefused,
        happyEyeballsConnect(&.{}, .fromMilliseconds(10)),
    );

    // Overflowing buffer sizes fail with OutOfMemory instead of wrapping.
    const Echo = struct {
        fn handle(_: ?*anyopaque, stream: zio.net.Stream) void {
            _ = stream;
        }
    };
    var srv: MockServer = undefined;
    try srv.start(null, Echo.handle);
    defer srv.stop();
    try std.testing.expectError(
        error.OutOfMemory,
        connect(gpa, srv.origin(), .{
            .io = rt.io(),
            .tls = .no_verification,
            .read_buffer_size = std.math.maxInt(usize) - 8,
        }),
    );

    // tryResetIdleReadAfterCancel recovers idle TLS reads after timeout (tls >= 0.1.2)
    // and rejects recovery once plaintext bytes are buffered.
    var srv_cert = try CertKeyPair.fromPem(gpa, tls_fixtures.server_crt, tls_fixtures.server_key);
    defer srv_cert.deinit(gpa);
    const TlsEcho = struct {
        fn handle(_: ?*anyopaque, ts: *MockServer.TlsStream) void {
            var buf: [4]u8 = undefined;
            ts.reader().readSliceAll(&buf) catch return;
            ts.writer().writeAll("pong!") catch return;
            ts.flush() catch return;
        }
    };
    var tls_srv: MockServer = undefined;
    try tls_srv.startTls(gpa, .{
        .identity = .{ .static = &srv_cert },
        .io = rt.io(),
    }, null, TlsEcho.handle);
    defer tls_srv.stop();

    var ca_store: CaStore = .init;
    defer ca_store.deinit(gpa);
    try ca_store.addCertsFromPem(gpa, rt.io(), tls_fixtures.ca_crt);

    const conn = try connect(gpa, tls_srv.httpsOrigin("localhost"), .{
        .io = rt.io(),
        .tls = .customCa(&ca_store),
    });
    defer conn.destroy(gpa);
    try std.testing.expect(conn.isTls());

    conn.setReadIdleTimeout(.fromMilliseconds(25));
    try std.testing.expectError(error.ReadFailed, conn.reader().peekByte());
    try std.testing.expectEqual(@as(?anyerror, error.Timeout), conn.unwrapReadError());
    try std.testing.expect(conn.tryResetIdleReadAfterCancel());
    try std.testing.expectEqual(@as(?anyerror, null), conn.unwrapReadError());

    // Recovered TLS connection still writes and reads cleanly.
    conn.setReadIdleTimeout(.none);
    try conn.writer().writeAll("ping");
    try conn.flush();
    var reply: [4]u8 = undefined;
    try conn.reader().readSliceAll(&reply);
    try std.testing.expectEqualStrings("pong", &reply);

    // Remaining buffered byte ('!') makes tryResetIdleReadAfterCancel return false.
    try std.testing.expect(!conn.tryResetIdleReadAfterCancel());
    try std.testing.expectEqual(@as(u8, '!'), try conn.reader().takeByte());
    try std.testing.expect(conn.tryResetIdleReadAfterCancel());
}
