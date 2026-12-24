//! Full-duplex RFC 6455 + RFC 7692 (`permessage-deflate`) WebSocket client built on
//! Kite's `Connection` and `h1` primitives.
//!
//! Architecture boundaries:
//! - Reuses `Connection` (DNS Happy Eyeballs, lock-free full-duplex TLS 1.2/1.3 via
//!   `dacheng-zig/tls`, `CaStore`, HTTP/HTTPS/SOCKS5 proxies, Unix domain sockets,
//!   SSRF `AddressFilter`, pinned I/O buffers) and `h1` (`101 Switching Protocols`),
//!   plus optional `CookieJar`.
//! - Bypasses `Pool` and `Transport.Exchange`: once upgraded, `*Connection` transfers
//!   linearly to `ws.Conn` while preserving any leftover frame bytes buffered with the
//!   `101` response.
//! - Separates pure Sans-IO framing primitives (`ws.Frame`) from coroutine-safe
//!   full-duplex `ws.Conn` (concurrent writers serialized via `zio.Mutex`).
//! - Large compression state (`std.compress.flate.Compress` + 64 KiB windows) is
//!   heap-allocated during handshake only when `permessage-deflate` is negotiated.

const std = @import("std");
const Allocator = std.mem.Allocator;
const IoReader = std.Io.Reader;
const IoWriter = std.Io.Writer;
const flate = std.compress.flate;

const zio = @import("zio");
const http = @import("http.zig");
const h1 = @import("h1.zig");
const Connection = @import("Connection.zig");
const Pool = @import("Pool.zig");
const CookieJar = @import("CookieJar.zig");
const Client = @import("Client.zig");

const ws_guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// RFC 7692 §7.2.2 restore trailer (`00 00 FF FF`) followed by a 2-byte final empty
/// fixed-Huffman block (`BFINAL=1, BTYPE=01, EOB=0`) so `std.compress.flate.Decompress`
/// terminates cleanly on both BFINAL=0 (sync-flush) and BFINAL=1 peer streams.
const deflate_inflate_tail = [6]u8{ 0x00, 0x00, 0xFF, 0xFF, 0x03, 0x00 };
const read_chunk_step: usize = 64 * 1024;

pub const Opcode = enum(u4) {
    continuation = 0x0,
    text = 0x1,
    binary = 0x2,
    close = 0x8,
    ping = 0x9,
    pong = 0xA,
    _,

    pub fn isControl(self: Opcode) bool {
        return (@backingInt(self) & 0x8) != 0;
    }

    pub fn isKnown(self: Opcode) bool {
        return switch (self) {
            .continuation, .text, .binary, .close, .ping, .pong => true,
            else => false,
        };
    }
};

pub const CloseCode = enum(u16) {
    normal = 1000,
    going_away = 1001,
    protocol_error = 1002,
    unsupported_data = 1003,
    invalid_payload = 1007,
    policy_violation = 1008,
    message_too_big = 1009,
    mandatory_extension = 1010,
    internal_error = 1011,
    service_restart = 1012,
    try_again_later = 1013,
    bad_gateway = 1014,
    _,

    pub fn code(self: CloseCode) u16 {
        return @backingInt(self);
    }

    /// RFC 6455 §7.4 & IANA WebSocket Close Code Registry: returns true iff `raw_code`
    /// is legal to transmit on the wire (forbids 1004, 1005, 1006, 1015, <1000, >=5000).
    pub fn isValidOnWire(raw_code: u16) bool {
        return switch (raw_code) {
            1000...1003, 1007...1014, 3000...4999 => true,
            else => false,
        };
    }

    pub fn isValid(self: CloseCode) bool {
        return isValidOnWire(self.code());
    }
};

pub const ClosePayload = struct {
    /// Populated when the peer's Close frame carried a 2-byte status code.
    code: ?CloseCode = null,
    /// Optional UTF-8 close reason string (empty when omitted).
    reason: []const u8 = "",
};

/// Read-only view of one complete WebSocket message returned by `Conn.readMessage()`.
///
/// Payload slices borrow `Conn`'s internal reassembly buffer and stay valid until the
/// next `readMessage()` call or `deinit()`. Call `dupe()` to retain across reads.
pub const Message = union(enum) {
    text: []const u8,
    binary: []const u8,
    pong: []const u8,
    close: ClosePayload,

    pub fn dupe(self: Message, gpa: Allocator) Allocator.Error!OwnedMessage {
        return switch (self) {
            .text => |s| .{ .gpa = gpa, .kind = .{ .text = try gpa.dupe(u8, s) } },
            .binary => |b| .{ .gpa = gpa, .kind = .{ .binary = try gpa.dupe(u8, b) } },
            .pong => |p| .{ .gpa = gpa, .kind = .{ .pong = try gpa.dupe(u8, p) } },
            .close => |c| .{ .gpa = gpa, .kind = .{ .close = .{
                .code = c.code,
                .reason = try gpa.dupe(u8, c.reason),
            } } },
        };
    }
};

/// Heap-owned copy of a `Message` returned by `Message.dupe()`.
pub const OwnedMessage = struct {
    gpa: Allocator,
    kind: Message,

    pub fn deinit(self: *OwnedMessage) void {
        switch (self.kind) {
            .text => |s| self.gpa.free(s),
            .binary => |b| self.gpa.free(b),
            .pong => |p| self.gpa.free(p),
            .close => |c| self.gpa.free(c.reason),
        }
        self.* = undefined;
    }
};

/// Pure Sans-IO RFC 6455 wire framing and handshake key derivation primitives.
/// Zero socket and zero zio dependencies.
pub const Frame = struct {
    pub const Header = struct {
        fin: bool,
        rsv: u3,
        opcode: Opcode,
        masked: bool,
        payload_len: u64,
        mask_key: [4]u8,
    };

    pub const ReadError = error{
        EndOfStream,
        ReadFailed,
        ProtocolError,
    };

    /// Computes RFC 6455 §1.3 `Sec-WebSocket-Accept = Base64(SHA1(key || GUID))`.
    pub fn computeAcceptKey(client_key: []const u8) [28]u8 {
        var hasher = std.crypto.hash.Sha1.init(.{});
        hasher.update(client_key);
        hasher.update(ws_guid);
        var digest: [20]u8 = undefined;
        hasher.final(&digest);

        var encoded: [28]u8 = undefined;
        _ = std.base64.standard.Encoder.encode(&encoded, &digest);
        return encoded;
    }

    /// XOR-masks or unmasks `data` in place starting at byte index `offset` using 16-byte SIMD lanes.
    pub fn applyMask(data: []u8, key: [4]u8, offset: usize) void {
        const rk = [4]u8{
            key[offset & 3],
            key[(offset + 1) & 3],
            key[(offset + 2) & 3],
            key[(offset + 3) & 3],
        };
        const vec_mask: @Vector(16, u8) = [16]u8{
            rk[0], rk[1], rk[2], rk[3], rk[0], rk[1], rk[2], rk[3],
            rk[0], rk[1], rk[2], rk[3], rk[0], rk[1], rk[2], rk[3],
        };
        var i: usize = 0;
        while (i + 16 <= data.len) : (i += 16) {
            const chunk: @Vector(16, u8) = data[i..][0..16].*;
            data[i..][0..16].* = chunk ^ vec_mask;
        }
        for (data[i..], 0..) |*b, j| {
            b.* ^= rk[j & 3];
        }
    }

    /// Reads and decodes one RFC 6455 frame header from `r`, enforcing minimal
    /// payload length encoding (RFC 6455 §5.2).
    pub fn readHeader(r: *IoReader) ReadError!Header {
        var ignored = false;
        return readHeaderTracked(r, &ignored);
    }

    /// Like `readHeader`, also reporting via `consumed_any` whether at least 1 byte was
    /// consumed from `r` before a failure (distinguishes an idle-boundary timeout from
    /// a mid-header truncation that desynchronizes framing).
    fn readHeaderTracked(r: *IoReader, consumed_any: *bool) ReadError!Header {
        consumed_any.* = false;
        var b01: [2]u8 = undefined;
        // Read byte 0 first so an idle timeout before any header byte leaves the stream synced.
        b01[0] = r.takeByte() catch |err| switch (err) {
            error.EndOfStream => return error.EndOfStream,
            error.ReadFailed => return error.ReadFailed,
        };
        consumed_any.* = true;
        b01[1] = r.takeByte() catch |err| switch (err) {
            error.EndOfStream => return error.EndOfStream,
            error.ReadFailed => return error.ReadFailed,
        };

        const fin = (b01[0] & 0x80) != 0;
        const rsv: u3 = @truncate((b01[0] >> 4) & 0x07);
        const opcode: Opcode = @fromBackingInt(@as(u4, @truncate(b01[0] & 0x0F)));
        const masked = (b01[1] & 0x80) != 0;
        const len7: u7 = @truncate(b01[1] & 0x7F);

        const payload_len: u64 = switch (len7) {
            0...125 => len7,
            126 => blk: {
                var ext: [2]u8 = undefined;
                r.readSliceAll(&ext) catch |err| switch (err) {
                    error.EndOfStream => return error.EndOfStream,
                    error.ReadFailed => return error.ReadFailed,
                };
                const raw = std.mem.readInt(u16, &ext, .big);
                // RFC 6455 §5.2: minimal byte length MUST be used.
                if (raw < 126) return error.ProtocolError;
                break :blk raw;
            },
            127 => blk: {
                var ext: [8]u8 = undefined;
                r.readSliceAll(&ext) catch |err| switch (err) {
                    error.EndOfStream => return error.EndOfStream,
                    error.ReadFailed => return error.ReadFailed,
                };
                const raw = std.mem.readInt(u64, &ext, .big);
                // RFC 6455 §5.2: MSB MUST be 0 and length MUST exceed 65535.
                if ((raw & (@as(u64, 1) << 63)) != 0 or raw <= std.math.maxInt(u16)) {
                    return error.ProtocolError;
                }
                break :blk raw;
            },
        };

        var mask_key: [4]u8 = .{ 0, 0, 0, 0 };
        if (masked) {
            r.readSliceAll(&mask_key) catch |err| switch (err) {
                error.EndOfStream => return error.EndOfStream,
                error.ReadFailed => return error.ReadFailed,
            };
        }

        return .{
            .fin = fin,
            .rsv = rsv,
            .opcode = opcode,
            .masked = masked,
            .payload_len = payload_len,
            .mask_key = mask_key,
        };
    }

    /// Writes one RFC 6455 frame to `w` with `RSV=0`.
    pub fn writeFrame(
        w: *IoWriter,
        opcode: Opcode,
        fin: bool,
        payload: []const u8,
        mask_key: ?[4]u8,
    ) IoWriter.Error!void {
        return writeFrameRsv(w, opcode, fin, 0, payload, mask_key);
    }

    /// Writes one RFC 6455 frame with explicit 3-bit `rsv` flags (e.g. `0b100` for
    /// RFC 7692 `permessage-deflate` RSV1). Masks payload in fixed stack chunks with
    /// zero heap allocations.
    pub fn writeFrameRsv(
        w: *IoWriter,
        opcode: Opcode,
        fin: bool,
        rsv: u3,
        payload: []const u8,
        mask_key: ?[4]u8,
    ) IoWriter.Error!void {
        var hdr: [14]u8 = undefined;
        var hdr_len: usize = 2;

        hdr[0] = (if (fin) @as(u8, 0x80) else 0) | (@as(u8, rsv) << 4) | @as(u8, @backingInt(opcode));
        const mask_bit: u8 = if (mask_key != null) 0x80 else 0;

        if (payload.len <= 125) {
            hdr[1] = mask_bit | @as(u8, @intCast(payload.len));
        } else if (payload.len <= std.math.maxInt(u16)) {
            hdr[1] = mask_bit | 126;
            std.mem.writeInt(u16, hdr[2..4], @intCast(payload.len), .big);
            hdr_len = 4;
        } else {
            hdr[1] = mask_bit | 127;
            std.mem.writeInt(u64, hdr[2..10], @intCast(payload.len), .big);
            hdr_len = 10;
        }

        if (mask_key) |mk| {
            @memcpy(hdr[hdr_len..][0..4], &mk);
            hdr_len += 4;
        }

        try w.writeAll(hdr[0..hdr_len]);

        if (payload.len == 0) return;

        if (mask_key) |mk| {
            var chunk: [2048]u8 = undefined;
            var offset: usize = 0;
            while (offset < payload.len) {
                const take = @min(chunk.len, payload.len - offset);
                @memcpy(chunk[0..take], payload[offset..][0..take]);
                applyMask(chunk[0..take], mk, offset);
                try w.writeAll(chunk[0..take]);
                offset += take;
            }
        } else {
            try w.writeAll(payload);
        }
    }
};

/// Heap-allocated RFC 7692 `permessage-deflate` workspace allocated during handshake
/// when compression is negotiated. Reader (`inflate_window`) and writer (`compressor` /
/// `compress_input_buf` / `compress_sink`, guarded by `write_mutex`) operate on disjoint
/// fields for lock-free full-duplex operation.
const DeflateWorkspace = struct {
    compressor: flate.Compress,
    compress_input_buf: [flate.max_window_len]u8,
    compress_sink: IoWriter.Allocating,
    inflate_window: [flate.max_window_len]u8,

    fn create(gpa: Allocator) Allocator.Error!*DeflateWorkspace {
        const ws = try gpa.create(DeflateWorkspace);
        ws.compress_sink = .init(gpa);
        return ws;
    }

    fn destroy(self: *DeflateWorkspace, gpa: Allocator) void {
        self.compress_sink.deinit();
        gpa.destroy(self);
    }

    // Keep `noinline` so `flate.Compress` (~200+ KiB) never bloats uncompressed `sendDataMessage`
    // call frames on `zio`'s default 256 KiB coroutine stack.
    noinline fn initCompressor(self: *DeflateWorkspace) !void {
        self.compressor = try flate.Compress.init(
            &self.compress_sink.writer,
            &self.compress_input_buf,
            .raw,
            .default,
        );
    }

    /// Compresses `plaintext` into `compress_sink` per RFC 7692 §7.2.1
    /// (`client_no_context_takeover`): flushes byte-aligned non-final deflate blocks,
    /// then appends the 1-byte non-final empty stored block header (`0x00`) whose
    /// trailing `00 00 FF FF` sync-flush marker is elided per spec.
    fn compressMessage(self: *DeflateWorkspace, plaintext: []const u8) ![]const u8 {
        self.compress_sink.clearRetainingCapacity();
        // `flate.Compress.init` asserts `output.buffer.len > 8`.
        try self.compress_sink.ensureUnusedCapacity(@max(plaintext.len / 2 + 64, 64));

        try self.initCompressor();
        try self.compressor.writer.writeAll(plaintext);
        // `flush()` calls `byteAlignBlocks()`, guaranteeing bit offset == 0 on return.
        try self.compressor.writer.flush();

        // Always emit a deterministic empty non-final stored block header (`0x00`)
        // with its `00 00 FF FF` trailer elided (avoids false stripping when payload
        // bytes happen to end in `00 00 FF FF`).
        try self.compress_sink.writer.writeByte(0x00);
        return self.compress_sink.written();
    }

    /// Decompresses RFC 7692 payload (already appended with `deflate_inflate_tail`) into `out`,
    /// strictly bounding expanded bytes to `max_bytes` to defeat Zip Bomb DoS attacks.
    fn decompressMessage(
        self: *DeflateWorkspace,
        gpa: Allocator,
        compressed_with_tail: []const u8,
        max_bytes: usize,
        out: *std.ArrayList(u8),
    ) !void {
        out.clearRetainingCapacity();

        var input_r: IoReader = .fixed(compressed_with_tail);
        var dec = flate.Decompress.init(&input_r, .raw, &self.inflate_window);
        // Zig 0.17 `Reader.appendRemaining` returns `StreamTooLong` when output reaches
        // (not exceeds) `limit`, so pass `max_bytes + 1` to allow exact `max_bytes` payloads.
        const limit: std.Io.Limit = if (max_bytes < std.math.maxInt(usize))
            .limited(max_bytes + 1)
        else
            .unlimited;

        dec.reader.appendRemaining(gpa, out, limit) catch |err| switch (err) {
            error.StreamTooLong => return error.MessageTooLarge,
            error.ReadFailed => return dec.err orelse error.InvalidCompressedData,
            error.OutOfMemory => return error.OutOfMemory,
        };
    }
};

pub const ConnectOptions = struct {
    /// Target URL (`ws://`, `wss://`, `ws+unix://`, or `http://` / `https://`).
    url: []const u8,
    /// Optional additional HTTP headers sent in the upgrade handshake.
    headers: []const http.Header = &.{},
    /// Optional `Sec-WebSocket-Protocol` subprotocol preference list.
    subprotocols: []const []const u8 = &.{},
    /// Optional `Origin` header value.
    origin: ?[]const u8 = null,
    /// Negotiate RFC 7692 `permessage-deflate` (`client_no_context_takeover; server_no_context_takeover`).
    enable_compression: bool = false,
    /// Minimum plaintext payload size (bytes) before outbound compression is applied.
    compression_min_bytes: usize = 64,
    /// Optional TLS configuration (`null` uses system root CAs or the parent `Client`'s config).
    tls: ?Connection.TlsConfig = null,
    /// Optional fallback proxy configuration (`http://`, `https://`, `socks5://`, `socks5h://`).
    proxy: ?Connection.ProxyConfig = null,
    /// Optional proxy specifically for `ws://` targets (overrides `proxy`).
    http_proxy: ?Connection.ProxyConfig = null,
    /// Optional proxy specifically for `wss://` targets (overrides `proxy`).
    https_proxy: ?Connection.ProxyConfig = null,
    /// Optional `no_proxy` bypass rules applied in addition to per-proxy `ProxyConfig.no_proxy`.
    no_proxy: []const []const u8 = &.{},
    /// Optional Unix domain socket path override.
    unix_socket_path: ?[]const u8 = null,
    /// Optional post-DNS IP address filter (SSRF protection).
    address_filter: ?Connection.AddressFilter = null,
    /// Optional cookie jar (sends matching cookies and stores `Set-Cookie` from handshake).
    cookie_jar: ?*CookieJar = null,
    /// Optional User-Agent header (`null` omits when not provided by `connectWithClient`).
    user_agent: ?[]const u8 = null,
    /// Optional timeout for dialing TCP/UDS/TLS (`null` inherits `Client.Config.connect_timeout`
    /// in `openWithClient`/`connectWithClient`, or defaults to 10s in standalone `open`/`connect`).
    connect_timeout: ?zio.Timeout = null,
    /// Optional timeout for HTTP/1.1 Upgrade request/response (`null` inherits
    /// `Client.Config.response_header_timeout`, or defaults to 10s).
    handshake_timeout: ?zio.Timeout = null,
    /// Optional per-read idle timeout on the upgraded socket (and rejected handshake body).
    /// `null` inherits `Client.Config.read_idle_timeout`, or defaults to `.none`.
    /// Timeouts at a 0-byte WebSocket frame boundary are retryable on both `ws://` and `wss://`
    /// without disrupting concurrent writes.
    read_idle_timeout: ?zio.Timeout = null,
    /// Optional redirect limit (`null` inherits `Client.Config.max_redirects`, or defaults to 5;
    /// `0` disables automatic redirects and surfaces 3xx responses via `open()`).
    max_redirects: ?u8 = null,
    /// Optional redirect policy hook (`null` inherits `Client.Config.check_redirect`).
    check_redirect: ?Client.CheckRedirect = null,
    /// HTTP/1.1 handshake response parser limits (`null` inherits `Client.Config.parse_options`).
    parse_options: ?h1.ParseOptions = null,
    max_frame_bytes: usize = 16 * 1024 * 1024,
    max_message_bytes: usize = 16 * 1024 * 1024,
    /// Automatically reply to incoming `Ping` frames with a matching `Pong` frame.
    auto_pong: bool = true,
    /// Surface incoming `Pong` frames from `readMessage()` (defaults to silent consume).
    return_pong: bool = false,
};

/// Live HTTP response returned by `ws.open()` / `ws.openWithClient()` when the server replies
/// with a non-101 status (e.g. `401`, `403`, `429`, `503`, or a stopped `3xx`).
/// Preserves full facts (status, reason, headers, final URL, and readable body).
/// Always `defer resp.deinit()`.
pub const RejectedResponse = struct {
    gpa: Allocator,
    conn: *Connection,
    head: h1.ResponseHead,
    final_url: []u8,
    body_buf: [4096]u8 = undefined,
    body_reader: h1.BodyReader = undefined,
    reader_init: bool = false,

    pub fn status(self: *const RejectedResponse) http.Status {
        return self.head.status;
    }

    pub fn reason(self: *const RejectedResponse) []const u8 {
        return self.head.reason;
    }

    pub fn headers(self: *const RejectedResponse) *const http.Headers {
        return &self.head.headers;
    }

    pub fn finalUrl(self: *const RejectedResponse) []const u8 {
        return self.final_url;
    }

    /// Returns a framed HTTP/1.1 body reader for the rejection response body.
    /// Call only once `RejectedResponse` is pinned at its final address (e.g. `|*rej|` capture).
    pub fn reader(self: *RejectedResponse) *IoReader {
        if (!self.reader_init) {
            self.body_reader.init(self.conn.reader(), self.head.framing, &self.body_buf);
            self.reader_init = true;
        }
        return &self.body_reader.interface;
    }

    /// Reads the remaining rejection body into an owned slice, bounded by `max_bytes`.
    pub fn readAll(self: *RejectedResponse, gpa: Allocator, max_bytes: ?usize) ![]u8 {
        const limit: std.Io.Limit = if (max_bytes) |n| .limited(n) else .unlimited;
        return self.reader().allocRemaining(gpa, limit) catch |err| switch (err) {
            error.StreamTooLong => return error.BodyTooLarge,
            error.ReadFailed => {
                if (self.body_reader.err) |br_err| {
                    if (br_err != error.ReadFailed) return br_err;
                }
                return self.conn.unwrapReadError() orelse error.ReadFailed;
            },
            error.OutOfMemory => return error.OutOfMemory,
        };
    }

    pub fn deinit(self: *RejectedResponse) void {
        self.head.deinit(self.gpa);
        self.gpa.free(self.final_url);
        self.conn.destroy(self.gpa);
        self.* = undefined;
    }
};

/// Full-control result returned by `ws.open()` / `ws.openWithClient()`.
pub const OpenResult = union(enum) {
    conn: Conn,
    rejected: RejectedResponse,
};

/// Active full-duplex WebSocket connection owning a pinned `*Connection`.
///
/// Safe for 1 reader coroutine calling `readMessage()` concurrently with N writer
/// coroutines calling `sendText()`/`sendBinary()`/`sendFragmented()`/`ping()`/`pong()`/`close()`
/// over both `ws://` and `wss://` (backed by lock-free full-duplex `dacheng-zig/tls`).
/// Always `defer ws_conn.deinit()`.
pub const Conn = struct {
    const DataKind = enum { text, binary };

    gpa: Allocator,
    conn: *Connection,
    handshake_head: h1.ResponseHead,
    negotiated_subprotocol: ?[]u8 = null,

    write_mutex: zio.Mutex = .init,
    msg_buf: std.ArrayList(u8) = .empty,
    decomp_buf: std.ArrayList(u8) = .empty,
    ctrl_buf: [125]u8 = undefined,

    /// Fragment reassembly state persisted across interleaved `.pong` returns.
    frag_kind: ?DataKind = null,
    frag_compressed: bool = false,

    /// Immutable after handshake: non-null iff `permessage-deflate` was negotiated.
    deflate_ws: ?*DeflateWorkspace = null,
    compression_min_bytes: usize = 64,

    max_frame_bytes: usize,
    max_message_bytes: usize,
    auto_pong: bool,
    return_pong: bool,

    read_failed: bool = false,
    write_failed: bool = false,
    close_sent: std.atomic.Value(bool) = .init(false),
    close_received: std.atomic.Value(bool) = .init(false),

    /// Full-control direct connect returning `.conn` on `101 Switching Protocols` or
    /// `.rejected` with the live HTTP rejection response (full headers + readable body).
    pub fn open(gpa: Allocator, io: std.Io, opts: ConnectOptions) !OpenResult {
        var local_ca: Connection.CaStore = .init;
        defer local_ca.deinit(gpa);

        const tls_cfg = opts.tls orelse Connection.TlsConfig.system(&local_ca);
        return openInternal(gpa, io, opts, tls_cfg);
    }

    /// Connects directly to a WebSocket endpoint without needing a `kite.Client`.
    /// Discards non-101 rejection responses and returns `error.UpgradeRejected`; use `open()`
    /// when you need full access to rejection headers and body.
    pub fn connect(gpa: Allocator, io: std.Io, opts: ConnectOptions) !Conn {
        return switch (try Conn.open(gpa, io, opts)) {
            .conn => |c| c,
            .rejected => |rej| {
                var r = rej;
                r.deinit();
                return error.UpgradeRejected;
            },
        };
    }

    /// Full-control WebSocket open inheriting `client`'s TLS/CA store, proxy, UDS, address
    /// filter, cookie jar, user-agent, timeouts, redirect policy, and parse options unless
    /// explicitly overridden in `opts`.
    pub fn openWithClient(client: *Client, opts: ConnectOptions) !OpenResult {
        var effective = opts;
        const explicit_proxy_override = opts.proxy != null or opts.http_proxy != null or opts.https_proxy != null;
        var pool_lease: ?Pool.ConfigLease = if (client.activePool()) |p| try p.acquireConfigLease() else null;
        defer if (pool_lease) |*l| l.deinit();
        const pool_cfg = if (pool_lease) |l| l.config else client.config.pool;

        if (!explicit_proxy_override) {
            effective.proxy = pool_cfg.proxy;
            effective.http_proxy = pool_cfg.http_proxy;
            effective.https_proxy = pool_cfg.https_proxy;
            if (effective.no_proxy.len == 0) effective.no_proxy = pool_cfg.no_proxy;
        }
        if (effective.unix_socket_path == null) effective.unix_socket_path = pool_cfg.unix_socket_path;
        if (effective.address_filter == null) effective.address_filter = pool_cfg.address_filter;
        if (effective.cookie_jar == null) effective.cookie_jar = client.config.cookie_jar;
        if (effective.user_agent == null) effective.user_agent = client.config.user_agent;
        if (effective.connect_timeout == null) effective.connect_timeout = client.config.connect_timeout;
        if (effective.handshake_timeout == null) effective.handshake_timeout = client.config.response_header_timeout;
        if (effective.read_idle_timeout == null) effective.read_idle_timeout = client.config.read_idle_timeout;
        if (effective.max_redirects == null) effective.max_redirects = client.config.max_redirects;
        if (effective.check_redirect == null) effective.check_redirect = client.config.check_redirect;
        if (effective.parse_options == null) effective.parse_options = client.config.parse_options;

        if (client.activePool()) |pool| {
            const tls_cfg = effective.tls orelse pool_cfg.tls orelse Connection.TlsConfig.system(pool.caStore());
            return openInternal(client.gpa, pool.io, effective, tls_cfg);
        }

        var local_ca: Connection.CaStore = .init;
        defer local_ca.deinit(client.gpa);
        const tls_cfg = effective.tls orelse client.config.pool.tls orelse Connection.TlsConfig.system(&local_ca);
        return openInternal(client.gpa, client.io, effective, tls_cfg);
    }

    /// Connects to a WebSocket endpoint inheriting `client`'s settings, returning
    /// `error.UpgradeRejected` on non-101 responses (use `openWithClient()` for full facts).
    pub fn connectWithClient(client: *Client, opts: ConnectOptions) !Conn {
        return switch (try Conn.openWithClient(client, opts)) {
            .conn => |c| c,
            .rejected => |rej| {
                var r = rej;
                r.deinit();
                return error.UpgradeRejected;
            },
        };
    }

    pub fn deinit(self: *Conn) void {
        if (self.deflate_ws) |ws| ws.destroy(self.gpa);
        if (self.negotiated_subprotocol) |sp| self.gpa.free(sp);
        self.msg_buf.deinit(self.gpa);
        self.decomp_buf.deinit(self.gpa);
        self.handshake_head.deinit(self.gpa);
        self.conn.destroy(self.gpa);
        self.* = undefined;
    }

    pub fn negotiatedSubprotocol(self: *const Conn) ?[]const u8 {
        return self.negotiated_subprotocol;
    }

    pub fn isCompressionEnabled(self: *const Conn) bool {
        return self.deflate_ws != null;
    }

    /// True once both sides have completed the RFC 6455 Close handshake (sent AND received).
    pub fn isClosed(self: *const Conn) bool {
        return self.close_sent.load(.acquire) and self.close_received.load(.acquire);
    }

    pub fn handshakeHeaders(self: *const Conn) *const http.Headers {
        return &self.handshake_head.headers;
    }

    /// Returns negotiated TLS metadata for `wss://` connections, or `null` for plaintext `ws://`.
    pub fn tlsInfo(self: *const Conn) ?Connection.HandshakeInfo {
        return self.conn.tlsInfo();
    }

    /// Sets or updates the per-read idle timeout on the underlying socket.
    pub fn setReadIdleTimeout(self: *Conn, timeout: zio.Timeout) void {
        self.conn.setReadIdleTimeout(timeout);
    }

    /// Reads the next complete WebSocket message (reassembling fragmented frames,
    /// decompressing RFC 7692 messages, and handling interleaved control frames).
    ///
    /// Returns `Message{ .close = ... }` upon receiving a peer Close frame
    /// (automatically echoing a Close reply if none was sent yet), and `null` on
    /// subsequent calls or clean EOF after a close handshake.
    pub fn readMessage(self: *Conn) !?Message {
        if (self.close_received.load(.acquire)) return null;
        if (self.read_failed) return error.ConnectionClosed;

        if (self.frag_kind == null) {
            self.msg_buf.clearRetainingCapacity();
        }

        while (true) {
            var consumed_header_bytes = false;
            const hdr = Frame.readHeaderTracked(self.conn.reader(), &consumed_header_bytes) catch |err| switch (err) {
                error.EndOfStream => {
                    if (self.close_sent.load(.acquire) and !consumed_header_bytes) {
                        self.close_received.store(true, .release);
                        return null;
                    }
                    self.read_failed = true;
                    return error.UnexpectedEof;
                },
                error.ReadFailed => {
                    const real_err = self.conn.unwrapReadError() orelse error.ReadFailed;
                    // When no WebSocket frame header byte has been consumed, a transient
                    // timeout/cancel leaves both plaintext and TLS framing intact, so
                    // clear the error and allow callers to retry `readMessage()`.
                    const retryable = !consumed_header_bytes and
                        (real_err == error.Timeout or real_err == error.Canceled) and
                        self.conn.tryRecoverTransientReadError();
                    if (!retryable) {
                        self.read_failed = true;
                    }
                    return real_err;
                },
                error.ProtocolError => {
                    self.read_failed = true;
                    self.sendBestEffortClose(.protocol_error);
                    return error.ProtocolError;
                },
            };

            // RFC 6455 §5.1: server-to-client frames MUST NOT be masked.
            if (hdr.masked) {
                self.read_failed = true;
                self.sendBestEffortClose(.protocol_error);
                return error.MaskedServerFrame;
            }
            if (!hdr.opcode.isKnown()) {
                self.read_failed = true;
                self.sendBestEffortClose(.protocol_error);
                return error.ProtocolError;
            }
            // RSV2 and RSV3 are never negotiated; RSV1 is legal ONLY on the initial
            // data frame when `permessage-deflate` was negotiated (RFC 7692 §6).
            if ((hdr.rsv & 0b011) != 0) {
                self.read_failed = true;
                self.sendBestEffortClose(.protocol_error);
                return error.ProtocolError;
            }
            const has_rsv1 = (hdr.rsv & 0b100) != 0;

            if (hdr.opcode.isControl()) {
                // RFC 6455 §5.5 + RFC 7692 §6: control frames MUST NOT be fragmented,
                // compressed (RSV1=0), or exceed 125 bytes.
                if (!hdr.fin or has_rsv1 or hdr.payload_len > 125) {
                    self.read_failed = true;
                    self.sendBestEffortClose(.protocol_error);
                    return error.ProtocolError;
                }
                const clen: usize = @intCast(hdr.payload_len);
                if (clen > 0) {
                    self.readPayloadExact(self.ctrl_buf[0..clen]) catch |err| {
                        self.read_failed = true;
                        return err;
                    };
                }
                const payload = self.ctrl_buf[0..clen];

                switch (hdr.opcode) {
                    .ping => {
                        // Do not send Pong after we already sent a Close frame (RFC 6455 §5.5.1).
                        if (self.auto_pong and !self.close_sent.load(.acquire)) {
                            self.writeMaskedFrame(.pong, true, 0, payload) catch |err| {
                                if (err != error.ConnectionClosed) return err;
                            };
                        }
                        continue;
                    },
                    .pong => {
                        if (self.return_pong) {
                            return .{ .pong = payload };
                        }
                        continue;
                    },
                    .close => {
                        self.frag_kind = null;
                        if (clen == 1) {
                            self.read_failed = true;
                            self.sendBestEffortClose(.protocol_error);
                            return error.ProtocolError;
                        }
                        var code: ?CloseCode = null;
                        var reason: []const u8 = "";
                        if (clen >= 2) {
                            const raw_code = std.mem.readInt(u16, payload[0..2], .big);
                            if (!CloseCode.isValidOnWire(raw_code)) {
                                self.read_failed = true;
                                self.sendBestEffortClose(.protocol_error);
                                return error.ProtocolError;
                            }
                            code = @fromBackingInt(raw_code);
                            reason = payload[2..];
                            if (!std.unicode.utf8ValidateSlice(reason)) {
                                self.read_failed = true;
                                self.sendBestEffortClose(.invalid_payload);
                                return error.InvalidUtf8;
                            }
                        }
                        self.close_received.store(true, .release);
                        // Echo Close handshake back to peer if client did not initiate close.
                        if (!self.close_sent.load(.acquire)) {
                            self.sendBestEffortClose(code);
                        }
                        return .{
                            .close = .{
                                .code = code,
                                .reason = reason,
                            },
                        };
                    },
                    else => unreachable,
                }
            }

            // Data frame (`text`, `binary`, `continuation`)
            if (hdr.payload_len > self.max_frame_bytes) {
                self.read_failed = true;
                self.sendBestEffortClose(.message_too_big);
                return error.FrameTooLarge;
            }
            const flen: usize = @intCast(hdr.payload_len);

            switch (hdr.opcode) {
                .text, .binary => {
                    if (self.frag_kind != null) {
                        self.read_failed = true;
                        self.sendBestEffortClose(.protocol_error);
                        return error.ProtocolError;
                    }
                    if (has_rsv1 and self.deflate_ws == null) {
                        self.read_failed = true;
                        self.sendBestEffortClose(.protocol_error);
                        return error.ProtocolError;
                    }
                    self.frag_kind = if (hdr.opcode == .text) .text else .binary;
                    self.frag_compressed = has_rsv1;
                },
                .continuation => {
                    if (self.frag_kind == null or has_rsv1) {
                        self.read_failed = true;
                        self.sendBestEffortClose(.protocol_error);
                        return error.ProtocolError;
                    }
                },
                else => unreachable,
            }

            if (flen > self.max_message_bytes -| self.msg_buf.items.len) {
                self.read_failed = true;
                self.sendBestEffortClose(.message_too_big);
                return error.MessageTooLarge;
            }

            // Read payload incrementally in bounded steps (defeats memory-amplification DoS
            // where a malicious header declares 16 MiB before disconnecting immediately).
            var remaining: usize = flen;
            while (remaining > 0) {
                const take = @min(remaining, read_chunk_step);
                const start = self.msg_buf.items.len;
                self.msg_buf.resize(self.gpa, start + take) catch |err| {
                    self.read_failed = true;
                    return err;
                };
                self.readPayloadExact(self.msg_buf.items[start .. start + take]) catch |err| {
                    self.msg_buf.items.len = start;
                    self.read_failed = true;
                    return err;
                };
                remaining -= take;
            }

            if (hdr.fin) {
                const kind = self.frag_kind.?;
                const compressed = self.frag_compressed;
                self.frag_kind = null;
                self.frag_compressed = false;

                const final_payload: []const u8 = if (compressed) blk: {
                    self.msg_buf.appendSlice(self.gpa, &deflate_inflate_tail) catch |err| {
                        self.read_failed = true;
                        return err;
                    };
                    const ws = self.deflate_ws.?;
                    ws.decompressMessage(self.gpa, self.msg_buf.items, self.max_message_bytes, &self.decomp_buf) catch |err| {
                        self.read_failed = true;
                        switch (err) {
                            error.MessageTooLarge => self.sendBestEffortClose(.message_too_big),
                            error.OutOfMemory => self.sendBestEffortClose(.internal_error),
                            else => self.sendBestEffortClose(.invalid_payload),
                        }
                        return err;
                    };
                    break :blk self.decomp_buf.items;
                } else self.msg_buf.items;

                if (kind == .text and !std.unicode.utf8ValidateSlice(final_payload)) {
                    self.read_failed = true;
                    self.sendBestEffortClose(.invalid_payload);
                    return error.InvalidUtf8;
                }
                return switch (kind) {
                    .text => .{ .text = final_payload },
                    .binary => .{ .binary = final_payload },
                };
            }
        }
    }

    pub fn sendText(self: *Conn, text: []const u8) !void {
        if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidUtf8;
        try self.sendDataMessage(.text, text);
    }

    pub fn sendBinary(self: *Conn, data: []const u8) !void {
        try self.sendDataMessage(.binary, data);
    }

    /// Sends a multi-fragment message (`text` or `binary` followed by `continuation` frames)
    /// atomically under `write_mutex` without concatenating chunks into a single buffer.
    /// Transmits uncompressed (`RSV1=0`) even when `permessage-deflate` is negotiated.
    /// For `.text` frames, validates UTF-8 across chunk boundaries before writing any bytes.
    pub fn sendFragmented(self: *Conn, kind: enum { text, binary }, chunks: []const []const u8) !void {
        if (kind == .text and !validateUtf8Chunks(chunks)) {
            return error.InvalidUtf8;
        }
        const first_opcode: Opcode = if (kind == .text) .text else .binary;
        try self.write_mutex.lock();
        defer self.write_mutex.unlock();
        if (self.write_failed or self.close_sent.load(.acquire)) return error.ConnectionClosed;

        if (chunks.len == 0) {
            self.writeMaskedFrameLocked(first_opcode, true, 0, &.{}) catch |err| {
                self.write_failed = true;
                return err;
            };
            return;
        }
        for (chunks, 0..) |chunk, i| {
            const op: Opcode = if (i == 0) first_opcode else .continuation;
            const is_last = (i + 1 == chunks.len);
            self.writeMaskedFrameLocked(op, is_last, 0, chunk) catch |err| {
                self.write_failed = true;
                return err;
            };
        }
    }

    pub fn ping(self: *Conn, payload: []const u8) !void {
        if (payload.len > 125) return error.ControlPayloadTooLarge;
        try self.writeMaskedFrame(.ping, true, 0, payload);
    }

    pub fn pong(self: *Conn, payload: []const u8) !void {
        if (payload.len > 125) return error.ControlPayloadTooLarge;
        try self.writeMaskedFrame(.pong, true, 0, payload);
    }

    /// Sends a WebSocket Close frame (RFC 6455 §5.5.1). Calling `close()` more than
    /// once is a safe no-op.
    pub fn close(self: *Conn, code: ?CloseCode, reason: []const u8) !void {
        if (code == null and reason.len > 0) return error.InvalidClosePayload;
        if (code) |c| {
            if (!c.isValid()) return error.InvalidCloseCode;
        }
        if (reason.len > 123) return error.ControlPayloadTooLarge;
        if (!std.unicode.utf8ValidateSlice(reason)) return error.InvalidUtf8;

        var buf: [125]u8 = undefined;
        var len: usize = 0;
        if (code) |c| {
            std.mem.writeInt(u16, buf[0..2], c.code(), .big);
            @memcpy(buf[2..][0..reason.len], reason);
            len = 2 + reason.len;
        }

        try self.write_mutex.lock();
        defer self.write_mutex.unlock();

        if (self.close_sent.load(.acquire)) return;
        if (self.write_failed) return error.ConnectionClosed;
        self.writeMaskedFrameLocked(.close, true, 0, buf[0..len]) catch |err| {
            self.write_failed = true;
            return err;
        };
        self.close_sent.store(true, .release);
    }

    fn sendDataMessage(self: *Conn, opcode: Opcode, payload: []const u8) !void {
        try self.write_mutex.lock();
        defer self.write_mutex.unlock();
        if (self.write_failed or self.close_sent.load(.acquire)) return error.ConnectionClosed;

        if (self.deflate_ws) |ws| {
            if (payload.len >= self.compression_min_bytes) {
                const compressed = try ws.compressMessage(payload);
                // Only transmit compressed frame if compression actually saved bytes.
                if (compressed.len < payload.len) {
                    self.writeMaskedFrameLocked(opcode, true, 0b100, compressed) catch |err| {
                        self.write_failed = true;
                        return err;
                    };
                    return;
                }
            }
        }
        self.writeMaskedFrameLocked(opcode, true, 0, payload) catch |err| {
            self.write_failed = true;
            return err;
        };
    }

    fn sendBestEffortClose(self: *Conn, code: ?CloseCode) void {
        self.write_mutex.lockUncancelable();
        defer self.write_mutex.unlock();
        if (self.close_sent.load(.acquire) or self.write_failed) return;
        self.close_sent.store(true, .release);
        var buf: [2]u8 = undefined;
        const payload: []const u8 = if (code) |c| blk: {
            std.mem.writeInt(u16, &buf, c.code(), .big);
            break :blk &buf;
        } else &.{};
        self.writeMaskedFrameLocked(.close, true, 0, payload) catch {
            self.write_failed = true;
        };
    }

    fn writeMaskedFrame(self: *Conn, opcode: Opcode, fin: bool, rsv: u3, payload: []const u8) !void {
        try self.write_mutex.lock();
        defer self.write_mutex.unlock();
        if (self.write_failed or (self.close_sent.load(.acquire) and opcode != .close)) {
            return error.ConnectionClosed;
        }
        self.writeMaskedFrameLocked(opcode, fin, rsv, payload) catch |err| {
            self.write_failed = true;
            return err;
        };
    }

    fn writeMaskedFrameLocked(self: *Conn, opcode: Opcode, fin: bool, rsv: u3, payload: []const u8) !void {
        var mask_key: [4]u8 = undefined;
        try zio.randomSecure(&mask_key);
        Frame.writeFrameRsv(self.conn.writer(), opcode, fin, rsv, payload, mask_key) catch {
            return self.conn.unwrapWriteError() orelse error.WriteFailed;
        };
        try self.conn.flush();
    }

    fn readPayloadExact(self: *Conn, dest: []u8) !void {
        self.conn.reader().readSliceAll(dest) catch |err| switch (err) {
            error.EndOfStream => return error.UnexpectedEof,
            error.ReadFailed => return self.conn.unwrapReadError() orelse error.ReadFailed,
        };
    }
};

pub fn open(gpa: Allocator, io: std.Io, opts: ConnectOptions) !OpenResult {
    return Conn.open(gpa, io, opts);
}

pub fn openWithClient(client: *Client, opts: ConnectOptions) !OpenResult {
    return Conn.openWithClient(client, opts);
}

pub fn connect(gpa: Allocator, io: std.Io, opts: ConnectOptions) !Conn {
    return Conn.connect(gpa, io, opts);
}

pub fn connectWithClient(client: *Client, opts: ConnectOptions) !Conn {
    return Conn.connectWithClient(client, opts);
}

fn openInternal(
    gpa: Allocator,
    io: std.Io,
    opts: ConnectOptions,
    tls_cfg: Connection.TlsConfig,
) !OpenResult {
    const connect_timeout = opts.connect_timeout orelse zio.Timeout.fromSeconds(10);
    const handshake_timeout = opts.handshake_timeout orelse zio.Timeout.fromSeconds(10);
    const read_idle_timeout = opts.read_idle_timeout orelse zio.Timeout.none;
    const max_redirects = opts.max_redirects orelse 5;
    const parse_options = opts.parse_options orelse h1.ParseOptions{};

    var current_url = try http.normalizeUrl(gpa, opts.url);
    var url_owned = true;
    errdefer if (url_owned) gpa.free(current_url);

    var extra_headers = try http.Headers.initSlice(gpa, opts.headers);
    defer extra_headers.deinit(gpa);

    var active_unix_socket_path = opts.unix_socket_path;
    var hops: u8 = 0;
    while (true) {
        const uri = try std.Uri.parse(current_url);
        var host_buf: [http.Origin.max_host_len]u8 = undefined;
        const origin = try parseWsOrigin(uri, &host_buf);
        const target = try http.extractRequestTarget(current_url);

        const active_proxy = if (active_unix_socket_path == null)
            Connection.ProxyConfig.resolve(origin, .{
                .proxy = opts.proxy,
                .http_proxy = opts.http_proxy,
                .https_proxy = opts.https_proxy,
                .no_proxy = opts.no_proxy,
            })
        else
            null;

        const conn = try zio.withTimeout(connect_timeout, Connection.connect, .{
            gpa,
            origin,
            Connection.ConnectOptions{
                .io = io,
                .tls = tls_cfg,
                .proxy = active_proxy,
                .unix_socket_path = active_unix_socket_path,
                .address_filter = opts.address_filter,
                .force_connect_tunnel = true,
            },
        });
        var conn_owned = true;
        errdefer if (conn_owned) conn.destroy(gpa);

        var key_raw: [16]u8 = undefined;
        try zio.randomSecure(&key_raw);
        var key_b64: [24]u8 = undefined;
        _ = std.base64.standard.Encoder.encode(&key_b64, &key_raw);

        var req_headers: std.ArrayList(http.Header) = .empty;
        defer req_headers.deinit(gpa);

        var subproto_joined: ?[]u8 = null;
        defer if (subproto_joined) |s| gpa.free(s);
        var jar_cookie: ?[]u8 = null;
        defer if (jar_cookie) |c| gpa.free(c);

        var has_cookie = false;
        var has_ua = false;
        for (extra_headers.items()) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "Upgrade") or
                std.ascii.eqlIgnoreCase(h.name, "Connection") or
                std.ascii.eqlIgnoreCase(h.name, "Sec-WebSocket-Key") or
                std.ascii.eqlIgnoreCase(h.name, "Sec-WebSocket-Version") or
                std.ascii.eqlIgnoreCase(h.name, "Sec-WebSocket-Extensions") or
                std.ascii.eqlIgnoreCase(h.name, "Sec-WebSocket-Protocol") or
                (opts.origin != null and std.ascii.eqlIgnoreCase(h.name, "Origin")))
            {
                continue;
            }
            if (std.ascii.eqlIgnoreCase(h.name, "Cookie")) has_cookie = true;
            if (std.ascii.eqlIgnoreCase(h.name, "User-Agent")) has_ua = true;
            try req_headers.append(gpa, h);
        }

        try req_headers.append(gpa, .{ .name = "Upgrade", .value = "websocket" });
        try req_headers.append(gpa, .{ .name = "Connection", .value = "Upgrade" });
        try req_headers.append(gpa, .{ .name = "Sec-WebSocket-Key", .value = &key_b64 });
        try req_headers.append(gpa, .{ .name = "Sec-WebSocket-Version", .value = "13" });

        if (opts.enable_compression) {
            try req_headers.append(gpa, .{
                .name = "Sec-WebSocket-Extensions",
                .value = "permessage-deflate; client_no_context_takeover; server_no_context_takeover",
            });
        }
        if (opts.origin) |orig_hdr| {
            try req_headers.append(gpa, .{ .name = "Origin", .value = orig_hdr });
        }
        if (opts.user_agent) |ua| {
            if (!has_ua) try req_headers.append(gpa, .{ .name = "User-Agent", .value = ua });
        }
        if (opts.subprotocols.len > 0) {
            subproto_joined = try joinSubprotocols(gpa, opts.subprotocols);
            try req_headers.append(gpa, .{ .name = "Sec-WebSocket-Protocol", .value = subproto_joined.? });
        }
        if (opts.cookie_jar) |jar| {
            if (!has_cookie) {
                jar_cookie = try jar.cookieHeaderAlloc(gpa, origin, target);
                if (jar_cookie) |cv| {
                    try req_headers.append(gpa, .{ .name = "Cookie", .value = cv });
                }
            }
        }

        // `h1.readResponseHead` stops at `\r\n\r\n` without discarding buffered bytes on
        // `conn.reader()`, preserving any WebSocket frames piggybacked behind the 101 head.
        var head = try zio.withTimeout(handshake_timeout, performHandshake, .{
            gpa,
            conn,
            origin,
            target,
            req_headers.items,
            parse_options,
        });
        var head_owned = true;
        errdefer if (head_owned) head.deinit(gpa);

        if (opts.cookie_jar) |jar| {
            try jar.storeFromHeaders(origin, target, &head.headers);
        }

        if (http.statusIsRedirect(head.status) and max_redirects > 0) {
            if (head.headers.get("Location")) |location| {
                if (hops >= max_redirects) return error.TooManyRedirects;
                hops += 1;

                const next_url = try http.resolveRedirectUrl(gpa, uri, location);
                errdefer gpa.free(next_url);

                const next_uri = try std.Uri.parse(next_url);
                var next_host_buf: [http.Origin.max_host_len]u8 = undefined;
                const next_origin = try parseWsOrigin(next_uri, &next_host_buf);

                try http.validateRedirectOrigin(origin, next_origin);

                var follow = true;
                if (opts.check_redirect) |hook| {
                    const decision = try hook.check(hook.ctx, .{
                        .status = head.status,
                        .from_url = current_url,
                        .to_url = next_url,
                        .to_origin = next_origin,
                        .hops = hops,
                    });
                    if (decision == .stop) {
                        gpa.free(next_url);
                        follow = false;
                    }
                }

                if (follow) {
                    if (!origin.eql(next_origin)) {
                        http.stripCrossOriginSensitiveHeaders(&extra_headers);
                        active_unix_socket_path = null;
                    }

                    head.deinit(gpa);
                    head_owned = false;
                    conn.destroy(gpa);
                    conn_owned = false;

                    gpa.free(current_url);
                    current_url = next_url;
                    continue;
                }
            }
        }

        if (head.status != .switching_protocols) {
            if (read_idle_timeout != .none) {
                conn.setReadIdleTimeout(read_idle_timeout);
            }
            conn_owned = false;
            head_owned = false;
            url_owned = false;
            return .{ .rejected = .{
                .gpa = gpa,
                .conn = conn,
                .head = head,
                .final_url = current_url,
            } };
        }

        // RFC 6455 §4.1 strict handshake response validation.
        if (!headersHaveToken(&head.headers, "Upgrade", "websocket")) {
            return error.InvalidUpgradeResponse;
        }
        if (!headersHaveToken(&head.headers, "Connection", "upgrade")) {
            return error.InvalidUpgradeResponse;
        }

        {
            var accept_it = head.headers.valueIterator("Sec-WebSocket-Accept");
            const accept_hdr = accept_it.next() orelse return error.InvalidAcceptKey;
            if (accept_it.next() != null) return error.InvalidAcceptKey;
            const expected_accept = Frame.computeAcceptKey(&key_b64);
            if (!std.mem.eql(u8, http.trimOws(accept_hdr), &expected_accept)) {
                return error.InvalidAcceptKey;
            }
        }

        var negotiated: ?[]u8 = null;
        errdefer if (negotiated) |sp| gpa.free(sp);
        {
            var proto_it = head.headers.valueIterator("Sec-WebSocket-Protocol");
            if (proto_it.next()) |resp_proto_raw| {
                if (proto_it.next() != null) return error.InvalidSubprotocol;
                const resp_proto = http.trimOws(resp_proto_raw);
                var matched = false;
                for (opts.subprotocols) |candidate| {
                    if (std.mem.eql(u8, candidate, resp_proto)) {
                        matched = true;
                        break;
                    }
                }
                if (!matched) return error.InvalidSubprotocol;
                negotiated = try gpa.dupe(u8, resp_proto);
            }
        }

        const compression_negotiated = if (opts.enable_compression)
            try negotiatedPermessageDeflate(&head.headers)
        else blk: {
            if (head.headers.has("Sec-WebSocket-Extensions")) {
                return error.InvalidExtensionResponse;
            }
            break :blk false;
        };

        const deflate_ws: ?*DeflateWorkspace = if (compression_negotiated)
            try DeflateWorkspace.create(gpa)
        else
            null;
        errdefer if (deflate_ws) |ws| ws.destroy(gpa);

        if (read_idle_timeout != .none) {
            conn.setReadIdleTimeout(read_idle_timeout);
        }

        conn_owned = false;
        head_owned = false;
        gpa.free(current_url);
        url_owned = false;
        return .{ .conn = .{
            .gpa = gpa,
            .conn = conn,
            .handshake_head = head,
            .negotiated_subprotocol = negotiated,
            .deflate_ws = deflate_ws,
            .compression_min_bytes = opts.compression_min_bytes,
            .max_frame_bytes = opts.max_frame_bytes,
            .max_message_bytes = opts.max_message_bytes,
            .auto_pong = opts.auto_pong,
            .return_pong = opts.return_pong,
        } };
    }
}

fn headersHaveToken(headers: *const http.Headers, name: []const u8, token: []const u8) bool {
    var it = headers.valueIterator(name);
    while (it.next()) |val| {
        if (http.headerValueHasToken(val, token)) return true;
    }
    return false;
}

/// Validates RFC 7692 `Sec-WebSocket-Extensions` response against our client offer
/// (`permessage-deflate; client_no_context_takeover; server_no_context_takeover`).
fn negotiatedPermessageDeflate(headers: *const http.Headers) error{InvalidExtensionResponse}!bool {
    var saw_deflate = false;
    var it = headers.valueIterator("Sec-WebSocket-Extensions");
    while (it.next()) |raw| {
        var exts = std.mem.splitScalar(u8, raw, ',');
        while (exts.next()) |ext_raw| {
            const ext = http.trimOws(ext_raw);
            if (ext.len == 0) continue;

            var params = std.mem.splitScalar(u8, ext, ';');
            const name = http.trimOws(params.next().?);
            if (!std.ascii.eqlIgnoreCase(name, "permessage-deflate")) {
                return error.InvalidExtensionResponse;
            }
            if (saw_deflate) return error.InvalidExtensionResponse;

            var server_no_ctx = false;
            var client_no_ctx = false;
            var server_max_wb = false;

            while (params.next()) |param_raw| {
                const param = http.trimOws(param_raw);
                if (param.len == 0) return error.InvalidExtensionResponse;

                if (std.mem.findScalar(u8, param, '=')) |eq| {
                    const p_name = http.trimOws(param[0..eq]);
                    var p_val = http.trimOws(param[eq + 1 ..]);
                    if (p_val.len >= 2 and p_val[0] == '"' and p_val[p_val.len - 1] == '"') {
                        p_val = p_val[1 .. p_val.len - 1];
                    }
                    if (std.ascii.eqlIgnoreCase(p_name, "server_max_window_bits")) {
                        if (server_max_wb) return error.InvalidExtensionResponse;
                        // RFC 7692 §7.1.2.1: decimal integer 8..15 without leading zeros.
                        if (p_val.len == 0 or p_val[0] == '0') return error.InvalidExtensionResponse;
                        const bits = http.parseDigits(u8, p_val) orelse return error.InvalidExtensionResponse;
                        if (bits < 8 or bits > 15) return error.InvalidExtensionResponse;
                        server_max_wb = true;
                    } else {
                        return error.InvalidExtensionResponse;
                    }
                } else {
                    if (std.ascii.eqlIgnoreCase(param, "server_no_context_takeover")) {
                        if (server_no_ctx) return error.InvalidExtensionResponse;
                        server_no_ctx = true;
                    } else if (std.ascii.eqlIgnoreCase(param, "client_no_context_takeover")) {
                        if (client_no_ctx) return error.InvalidExtensionResponse;
                        client_no_ctx = true;
                    } else {
                        return error.InvalidExtensionResponse;
                    }
                }
            }

            if (!server_no_ctx) return error.InvalidExtensionResponse;
            saw_deflate = true;
        }
    }
    return saw_deflate;
}

/// Zero-allocation streaming UTF-8 validator across arbitrary fragment boundaries.
fn validateUtf8Chunks(chunks: []const []const u8) bool {
    var carry: [4]u8 = undefined;
    var carry_len: usize = 0;

    for (chunks) |chunk| {
        if (chunk.len == 0) continue;
        var rest = chunk;

        if (carry_len > 0) {
            const expected = std.unicode.utf8ByteSequenceLength(carry[0]) catch return false;
            const need = expected - carry_len;
            if (rest.len < need) {
                @memcpy(carry[carry_len..][0..rest.len], rest);
                carry_len += rest.len;
                continue;
            }
            @memcpy(carry[carry_len..][0..need], rest[0..need]);
            if (!std.unicode.utf8ValidateSlice(carry[0..expected])) return false;
            carry_len = 0;
            rest = rest[need..];
            if (rest.len == 0) continue;
        }

        var split_at = rest.len;
        const max_back = @min(@as(usize, 3), rest.len);
        var back: usize = 1;
        while (back <= max_back) : (back += 1) {
            const b = rest[rest.len - back];
            if ((b & 0xC0) != 0x80) {
                const seq_len = std.unicode.utf8ByteSequenceLength(b) catch return false;
                if (seq_len > back) {
                    split_at = rest.len - back;
                }
                break;
            }
        }

        if (!std.unicode.utf8ValidateSlice(rest[0..split_at])) return false;
        const tail = rest[split_at..];
        if (tail.len > 0) {
            const seq_len = std.unicode.utf8ByteSequenceLength(tail[0]) catch return false;
            if (seq_len <= tail.len) return false;
            @memcpy(carry[0..tail.len], tail);
            carry_len = tail.len;
        }
    }

    return carry_len == 0;
}

fn performHandshake(
    gpa: Allocator,
    conn: *Connection,
    origin: http.Origin,
    target: []const u8,
    headers: []const http.Header,
    parse_options: h1.ParseOptions,
) !h1.ResponseHead {
    h1.writeRequestHead(conn.writer(), .{
        .method = .GET,
        .origin = origin,
        .target = target,
        .headers = headers,
    }) catch |err| switch (err) {
        error.WriteFailed => return conn.unwrapWriteError() orelse error.WriteFailed,
        else => return err,
    };
    try conn.flush();

    return h1.readResponseHead(gpa, conn.reader(), .GET, parse_options) catch |err| switch (err) {
        error.ReadFailed => return conn.unwrapReadError() orelse error.ReadFailed,
        else => return err,
    };
}

fn parseWsOrigin(uri: std.Uri, host_buf: *[http.Origin.max_host_len]u8) !http.Origin {
    const scheme: http.Scheme = if (std.ascii.eqlIgnoreCase(uri.scheme, "ws") or std.ascii.eqlIgnoreCase(uri.scheme, "http"))
        .http
    else if (std.ascii.eqlIgnoreCase(uri.scheme, "wss") or std.ascii.eqlIgnoreCase(uri.scheme, "https"))
        .https
    else if (std.ascii.eqlIgnoreCase(uri.scheme, "ws+unix") or std.ascii.eqlIgnoreCase(uri.scheme, "http+unix"))
        .http_unix
    else
        return error.UnsupportedScheme;

    var normalized_uri = uri;
    normalized_uri.scheme = switch (scheme) {
        .http => "http",
        .https => "https",
        .http_unix => "http+unix",
    };
    return http.Origin.fromUri(normalized_uri, host_buf);
}

fn joinSubprotocols(gpa: Allocator, list: []const []const u8) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    for (list, 0..) |sp, i| {
        if (i > 0) try out.appendSlice(gpa, ", ");
        try out.appendSlice(gpa, sp);
    }
    return out.toOwnedSlice(gpa);
}

// ===========================================================================
// Tests
// ===========================================================================

const MockServer = @import("testing/MockServer.zig");
const tls_fixtures = @import("testing/tls_fixtures.zig");

test "ws.Frame RFC 6455 §1.3 Accept key, mask roundtrip, minimal length checks, and IANA close codes" {
    const accept = Frame.computeAcceptKey("dGhlIHNhbXBsZSBub25jZQ==");
    try std.testing.expectEqualStrings("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", &accept);

    const gpa = std.testing.allocator;
    const big = try gpa.alloc(u8, 300);
    defer gpa.free(big);
    for (big, 0..) |*b, i| b.* = @truncate(i * 31 + 7);

    var wire: IoWriter.Allocating = .init(gpa);
    defer wire.deinit();

    const key = [4]u8{ 0x37, 0xFA, 0x21, 0x3D };
    try Frame.writeFrame(&wire.writer, .binary, true, big, key);

    var r: IoReader = .fixed(wire.written());
    const hdr = try Frame.readHeader(&r);
    try std.testing.expect(hdr.fin);
    try std.testing.expectEqual(Opcode.binary, hdr.opcode);
    try std.testing.expect(hdr.masked);
    try std.testing.expectEqual(@as(u64, 300), hdr.payload_len);
    try std.testing.expectEqualSlices(u8, &key, &hdr.mask_key);

    const decoded = try gpa.alloc(u8, 300);
    defer gpa.free(decoded);
    try r.readSliceAll(decoded);
    Frame.applyMask(decoded, hdr.mask_key, 0);
    try std.testing.expectEqualSlices(u8, big, decoded);

    // Non-minimal extended length encodings MUST be rejected per RFC 6455 §5.2.
    {
        var non_min_16: IoReader = .fixed(&.{ 0x82, 126, 0x00, 100 });
        try std.testing.expectError(error.ProtocolError, Frame.readHeader(&non_min_16));

        var non_min_64: IoReader = .fixed(&.{ 0x82, 127, 0, 0, 0, 0, 0, 0, 0x01, 0x00 });
        try std.testing.expectError(error.ProtocolError, Frame.readHeader(&non_min_64));
    }

    // Wire close-code validation (RFC 6455 §7.4 + IANA 1012/1013/1014)
    try std.testing.expect(CloseCode.normal.isValid());
    try std.testing.expect(CloseCode.service_restart.isValid());
    try std.testing.expect(CloseCode.isValidOnWire(3000));
    try std.testing.expect(!CloseCode.isValidOnWire(1005));
    try std.testing.expect(!CloseCode.isValidOnWire(1006));
    try std.testing.expect(!CloseCode.isValidOnWire(1015));
    try std.testing.expect(!CloseCode.isValidOnWire(999));

    // Leading zeros in server_max_window_bits rejected per RFC 7692 §7.1.2.1.
    {
        var hdrs: http.Headers = .empty;
        defer hdrs.deinit(gpa);
        try hdrs.append(gpa, "Sec-WebSocket-Extensions", "permessage-deflate; server_no_context_takeover; server_max_window_bits=08");
        try std.testing.expectError(error.InvalidExtensionResponse, negotiatedPermessageDeflate(&hdrs));
    }
}

fn readUpgradeRequestForTest(sr: *IoReader, req_out: []u8, key_out: *[24]u8) ![]const u8 {
    const first = try sr.takeDelimiterInclusive('\n');
    const req_len = @min(first.len, req_out.len);
    @memcpy(req_out[0..req_len], first[0..req_len]);

    var got_key = false;
    while (true) {
        const line = try sr.takeDelimiterInclusive('\n');
        if (std.mem.eql(u8, line, "\r\n")) break;
        if (std.ascii.startsWithIgnoreCase(line, "sec-websocket-key:")) {
            const v = std.mem.trim(u8, line["sec-websocket-key:".len..], " \t\r\n");
            if (v.len == 24) {
                @memcpy(key_out, v);
                got_key = true;
            }
        }
    }
    if (!got_key) return error.MissingKey;
    return req_out[0..req_len];
}

test "ws.Conn end-to-end: leftover piggybacked frame, split UTF-8 + interleaved Ping/Pong, concurrent writes, fragmented send, Message.dupe, and Close" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const WsServer = struct {
        saw_pong: std.atomic.Value(bool) = .init(false),
        echoed_count: std.atomic.Value(u32) = .init(0),

        fn handle(ctx: ?*anyopaque, stream: zio.net.Stream) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            var rbuf: [4096]u8 = undefined;
            var wbuf: [4096]u8 = undefined;
            var sr = stream.reader(&rbuf);
            var sw = stream.writer(&wbuf);

            var req_line: [128]u8 = undefined;
            var client_key: [24]u8 = undefined;
            _ = readUpgradeRequestForTest(&sr.interface, &req_line, &client_key) catch return;
            const accept = Frame.computeAcceptKey(&client_key);

            // 1. Piggyback first WebSocket frame in the same write as `101` response.
            sw.interface.print(
                "HTTP/1.1 101 Switching Protocols\r\n" ++
                    "Upgrade: websocket\r\n" ++
                    "Connection: keep-alive, Upgrade\r\n" ++
                    "Sec-WebSocket-Accept: {s}\r\n" ++
                    "Sec-WebSocket-Protocol: chat.v1\r\n\r\n",
                .{accept},
            ) catch return;
            Frame.writeFrame(&sw.interface, .text, true, "instant", null) catch return;

            // 2. Fragmented 3-byte UTF-8 char "中" split across 2 frames with BOTH
            //    an interleaved Ping("hb") AND an interleaved Pong("mid-pong")!
            Frame.writeFrame(&sw.interface, .text, false, &.{ 0xE4, 0xB8 }, null) catch return;
            Frame.writeFrame(&sw.interface, .ping, true, "hb", null) catch return;
            Frame.writeFrame(&sw.interface, .pong, true, "mid-pong", null) catch return;
            Frame.writeFrame(&sw.interface, .continuation, true, &.{0xAD}, null) catch return;
            sw.interface.flush() catch return;

            // 3. Read masked frames from client, echo text, handle Close (sending an in-flight Ping first).
            var payload_buf: [256]u8 = undefined;
            var frag_buf: [256]u8 = undefined;
            var frag_len: usize = 0;
            while (true) {
                const hdr = Frame.readHeader(&sr.interface) catch return;
                if (!hdr.masked or hdr.payload_len > payload_buf.len) return;
                const plen: usize = @intCast(hdr.payload_len);
                if (plen > 0) sr.interface.readSliceAll(payload_buf[0..plen]) catch return;
                Frame.applyMask(payload_buf[0..plen], hdr.mask_key, 0);
                const data = payload_buf[0..plen];

                switch (hdr.opcode) {
                    .pong => {
                        if (std.mem.eql(u8, data, "hb")) {
                            self.saw_pong.store(true, .release);
                        }
                    },
                    .text, .continuation => {
                        if (frag_len + data.len > frag_buf.len) return;
                        @memcpy(frag_buf[frag_len..][0..data.len], data);
                        frag_len += data.len;
                        if (hdr.fin) {
                            _ = self.echoed_count.fetchAdd(1, .acq_rel);
                            Frame.writeFrame(&sw.interface, .text, true, frag_buf[0..frag_len], null) catch return;
                            sw.interface.flush() catch return;
                            frag_len = 0;
                        }
                    },
                    .close => {
                        // Send an in-flight Ping right before echoing Close to verify
                        // client skips auto_pong after close_sent without erroring!
                        Frame.writeFrame(&sw.interface, .ping, true, "late-ping", null) catch return;
                        Frame.writeFrame(&sw.interface, .close, true, data, null) catch return;
                        sw.interface.flush() catch return;
                        return;
                    },
                    else => {},
                }
            }
        }
    };

    var ws_srv: WsServer = .{};
    var srv: MockServer = undefined;
    try srv.start(&ws_srv, WsServer.handle);
    defer srv.stop();

    var client = Client.init(gpa, rt.io(), .{});
    defer client.deinit();

    const url = try gpa.print("ws://127.0.0.1:{d}/realtime", .{srv.port()});
    defer gpa.free(url);

    var conn = try connectWithClient(&client, .{
        .url = url,
        .subprotocols = &.{ "chat.v1", "chat.v2" },
        .return_pong = true,
    });
    defer conn.deinit();

    try std.testing.expectEqualStrings("chat.v1", conn.negotiatedSubprotocol().?);

    // Message 1: piggybacked directly after 101 headers; test Message.dupe()
    const m1 = (try conn.readMessage()).?;
    try std.testing.expectEqualStrings("instant", m1.text);
    var m1_owned = try m1.dupe(gpa);
    defer m1_owned.deinit();

    // Interleaved Pong arrives mid-fragment, followed by completed fragmented UTF-8 "中"!
    const mid_pong = (try conn.readMessage()).?;
    try std.testing.expectEqualStrings("mid-pong", mid_pong.pong);

    const m2 = (try conn.readMessage()).?;
    try std.testing.expectEqualStrings("中", m2.text);
    try std.testing.expectEqualStrings("instant", m1_owned.kind.text);

    // Concurrent writers serialized via write_mutex
    const WriterTask = struct {
        fn send(c: *Conn, text: []const u8) !void {
            try c.sendText(text);
        }
    };
    var group: zio.Group = .init;
    try group.spawn(WriterTask.send, .{ &conn, "msg-a" });
    try group.spawn(WriterTask.send, .{ &conn, "msg-b" });
    try group.spawn(WriterTask.send, .{ &conn, "msg-c" });
    try group.wait();

    var received: u32 = 0;
    while (received < 3) : (received += 1) {
        const m = (try conn.readMessage()).?;
        try std.testing.expect(std.mem.startsWith(u8, m.text, "msg-"));
    }

    // Fragmented outbound send test (including split multi-byte UTF-8 and invalid UTF-8 rejection)
    try std.testing.expectError(error.InvalidUtf8, conn.sendFragmented(.text, &.{ "ok", &.{ 0xE4, 0xB8 } }));
    try conn.sendFragmented(.text, &.{ "part1-", &.{ 0xE4, 0xB8 }, &.{0xAD}, "-part3" });
    const frag_echo = (try conn.readMessage()).?;
    try std.testing.expectEqualStrings("part1-中-part3", frag_echo.text);

    // Graceful Close handshake with IANA 1012 code (survives in-flight Ping after close_sent!)
    try conn.close(.service_restart, "restarting");
    const close_msg = (try conn.readMessage()).?;
    try std.testing.expectEqual(@as(?CloseCode, .service_restart), close_msg.close.code);
    try std.testing.expectEqualStrings("restarting", close_msg.close.reason);
    try std.testing.expectEqual(@as(?Message, null), try conn.readMessage());

    try std.testing.expect(ws_srv.saw_pong.load(.acquire));
    try std.testing.expectEqual(@as(u32, 4), ws_srv.echoed_count.load(.acquire));
}

test "ws.Conn RFC 7692 permessage-deflate over wss:// TLS 1.3 full-duplex concurrent read/write and Zip Bomb defense" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const DeflateTlsServer = struct {
        saw_client_rsv1: std.atomic.Value(bool) = .init(false),
        server_gpa: Allocator,

        fn handle(ctx: ?*anyopaque, tls_stream: *MockServer.TlsStream) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            const r = tls_stream.reader();
            const w = tls_stream.writer();

            var req_buf: [128]u8 = undefined;
            var key: [24]u8 = undefined;
            const req = readUpgradeRequestForTest(r, &req_buf, &key) catch return;

            const accept = Frame.computeAcceptKey(&key);
            w.print(
                "HTTP/1.1 101 Switching Protocols\r\n" ++
                    "Upgrade: websocket\r\n" ++
                    "Connection: Upgrade\r\n" ++
                    "Sec-WebSocket-Accept: {s}\r\n" ++
                    "Sec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover; server_no_context_takeover\r\n\r\n",
                .{accept},
            ) catch return;

            const ws_work = DeflateWorkspace.create(self.server_gpa) catch return;
            defer ws_work.destroy(self.server_gpa);

            if (std.mem.find(u8, req, "GET /bomb") != null) {
                const bomb_plain = self.server_gpa.alloc(u8, 4096) catch return;
                defer self.server_gpa.free(bomb_plain);
                @memset(bomb_plain, 'A');

                const comp = ws_work.compressMessage(bomb_plain) catch return;
                Frame.writeFrameRsv(w, .text, true, 0b100, comp, null) catch return;
                tls_stream.flush() catch return;
                return;
            }

            tls_stream.flush() catch return;

            // Full-duplex echo loop over TLS 1.3
            while (true) {
                const hdr = Frame.readHeader(r) catch return;
                if (!hdr.masked) return;
                if (hdr.opcode == .close) return;
                if ((hdr.rsv & 0b100) != 0) {
                    self.saw_client_rsv1.store(true, .release);
                }
                const plen: usize = @intCast(hdr.payload_len);
                const raw = self.server_gpa.alloc(u8, plen + deflate_inflate_tail.len) catch return;
                defer self.server_gpa.free(raw);
                r.readSliceAll(raw[0..plen]) catch return;
                Frame.applyMask(raw[0..plen], hdr.mask_key, 0);
                @memcpy(raw[plen .. plen + deflate_inflate_tail.len], &deflate_inflate_tail);

                var inflated: std.ArrayList(u8) = .empty;
                defer inflated.deinit(self.server_gpa);
                ws_work.decompressMessage(self.server_gpa, raw, 64 * 1024, &inflated) catch return;

                const recompressed = ws_work.compressMessage(inflated.items) catch return;
                Frame.writeFrameRsv(w, .text, true, 0b100, recompressed, null) catch return;
                tls_stream.flush() catch return;
            }
        }
    };

    var srv_auth = try @import("tls_config.zig").CertKeyPair.fromPem(gpa, tls_fixtures.server_crt, tls_fixtures.server_key);
    defer srv_auth.deinit(gpa);

    var ca: Connection.CaStore = .init;
    defer ca.deinit(gpa);
    try ca.addCertsFromPem(gpa, rt.io(), tls_fixtures.ca_crt);

    var ds: DeflateTlsServer = .{ .server_gpa = gpa };
    var srv: MockServer = undefined;
    try srv.startTls(gpa, .{
        .identity = .{ .static = &srv_auth },
        .io = rt.io(),
    }, &ds, DeflateTlsServer.handle);
    defer srv.stop();

    // 1. Bidirectional RFC 7692 permessage-deflate over wss:// TLS 1.3 + concurrent full-duplex I/O
    {
        const url = try gpa.print("wss://localhost:{d}/deflate", .{srv.port()});
        defer gpa.free(url);

        var c = try connect(gpa, rt.io(), .{
            .url = url,
            .enable_compression = true,
            .tls = .customCa(&ca),
        });
        defer c.deinit();

        try std.testing.expect(c.isCompressionEnabled());
        try std.testing.expect(c.tlsInfo() != null);

        var repeated_buf: [60 * 16]u8 = undefined;
        const unit = "Kite WebSocket permessage-deflate compression works cleanly!";
        for (0..16) |i| {
            @memcpy(repeated_buf[i * unit.len ..][0..unit.len], unit);
        }
        const repeated = repeated_buf[0 .. 16 * unit.len];
        try c.sendText(repeated);

        const echo = (try c.readMessage()).?;
        try std.testing.expectEqualStrings(repeated, echo.text);
        try std.testing.expect(ds.saw_client_rsv1.load(.acquire));

        // Concurrent full-duplex wss:// read + write with permessage-deflate (lock-free TLS!)
        const ReaderTask = struct {
            fn run(conn: *Conn, expected: []const u8) !void {
                for (0..12) |_| {
                    const m = (try conn.readMessage()).?;
                    try std.testing.expectEqualStrings(expected, m.text);
                }
            }
        };
        const WriterTask = struct {
            fn run(conn: *Conn, msg: []const u8) !void {
                for (0..12) |_| {
                    try conn.sendText(msg);
                }
            }
        };
        var group: zio.Group = .init;
        try group.spawn(ReaderTask.run, .{ &c, repeated });
        try group.spawn(WriterTask.run, .{ &c, repeated });
        try group.wait();
    }

    // 2. Zip Bomb defense over wss://
    {
        const url = try gpa.print("wss://localhost:{d}/bomb", .{srv.port()});
        defer gpa.free(url);

        var c = try connect(gpa, rt.io(), .{
            .url = url,
            .enable_compression = true,
            .max_message_bytes = 512,
            .tls = .customCa(&ca),
        });
        defer c.deinit();

        try std.testing.expectError(error.MessageTooLarge, c.readMessage());
        // Stream is poisoned after protocol/size failure -> subsequent read returns ConnectionClosed.
        try std.testing.expectError(error.ConnectionClosed, c.readMessage());
    }
}

test "ws.Conn diagnostics, handshake validation (unoffered extensions / duplicate subproto), masked frames, idle timeout, and redirect" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const FaultyServer = struct {
        fn handle(_: ?*anyopaque, stream: zio.net.Stream) void {
            var rbuf: [1024]u8 = undefined;
            var wbuf: [1024]u8 = undefined;
            var sr = stream.reader(&rbuf);
            var sw = stream.writer(&wbuf);

            var req_buf: [128]u8 = undefined;
            var key: [24]u8 = undefined;
            const req = readUpgradeRequestForTest(&sr.interface, &req_buf, &key) catch return;

            if (std.mem.find(u8, req, "GET /unauth") != null) {
                sw.interface.writeAll(
                    "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nContent-Length: 2\r\n\r\nno",
                ) catch return;
                sw.interface.flush() catch return;
            } else if (std.mem.find(u8, req, "GET /bad-accept") != null) {
                sw.interface.writeAll(
                    "HTTP/1.1 101 Switching Protocols\r\n" ++
                        "Upgrade: websocket\r\n" ++
                        "Connection: Upgrade\r\n" ++
                        "Sec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n\r\n",
                ) catch return;
                sw.interface.flush() catch return;
            } else if (std.mem.find(u8, req, "GET /unoffered-ext") != null) {
                const accept = Frame.computeAcceptKey(&key);
                sw.interface.print(
                    "HTTP/1.1 101 Switching Protocols\r\n" ++
                        "Upgrade: websocket\r\n" ++
                        "Connection: Upgrade\r\n" ++
                        "Sec-WebSocket-Accept: {s}\r\n" ++
                        "Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n",
                    .{accept},
                ) catch return;
                sw.interface.flush() catch return;
            } else if (std.mem.find(u8, req, "GET /dup-proto") != null) {
                const accept = Frame.computeAcceptKey(&key);
                sw.interface.print(
                    "HTTP/1.1 101 Switching Protocols\r\n" ++
                        "Upgrade: websocket\r\n" ++
                        "Connection: Upgrade\r\n" ++
                        "Sec-WebSocket-Accept: {s}\r\n" ++
                        "Sec-WebSocket-Protocol: a\r\n" ++
                        "Sec-WebSocket-Protocol: b\r\n\r\n",
                    .{accept},
                ) catch return;
                sw.interface.flush() catch return;
            } else if (std.mem.find(u8, req, "GET /bad-deflate") != null) {
                const accept = Frame.computeAcceptKey(&key);
                sw.interface.print(
                    "HTTP/1.1 101 Switching Protocols\r\n" ++
                        "Upgrade: websocket\r\n" ++
                        "Connection: Upgrade\r\n" ++
                        "Sec-WebSocket-Accept: {s}\r\n" ++
                        "Sec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover\r\n\r\n",
                    .{accept},
                ) catch return;
                sw.interface.flush() catch return;
            } else if (std.mem.find(u8, req, "GET /masked-server") != null) {
                const accept = Frame.computeAcceptKey(&key);
                sw.interface.print(
                    "HTTP/1.1 101 Switching Protocols\r\n" ++
                        "Upgrade: websocket\r\n" ++
                        "Connection: Upgrade\r\n" ++
                        "Sec-WebSocket-Accept: {s}\r\n\r\n",
                    .{accept},
                ) catch return;
                Frame.writeFrame(&sw.interface, .text, true, "bad", .{ 1, 2, 3, 4 }) catch return;
                sw.interface.flush() catch return;
            } else if (std.mem.find(u8, req, "GET /silent") != null) {
                const accept = Frame.computeAcceptKey(&key);
                sw.interface.print(
                    "HTTP/1.1 101 Switching Protocols\r\n" ++
                        "Upgrade: websocket\r\n" ++
                        "Connection: Upgrade\r\n" ++
                        "Sec-WebSocket-Accept: {s}\r\n\r\n",
                    .{accept},
                ) catch return;
                sw.interface.flush() catch return;
                zio.sleep(.fromMilliseconds(200)) catch return;
            } else if (std.mem.find(u8, req, "GET /redir") != null) {
                sw.interface.writeAll(
                    "HTTP/1.1 302 Found\r\nLocation: /ok\r\nContent-Length: 0\r\n\r\n",
                ) catch return;
                sw.interface.flush() catch return;
            } else {
                const accept = Frame.computeAcceptKey(&key);
                sw.interface.print(
                    "HTTP/1.1 101 Switching Protocols\r\n" ++
                        "Upgrade: websocket\r\n" ++
                        "Connection: Upgrade\r\n" ++
                        "Sec-WebSocket-Accept: {s}\r\n\r\n",
                    .{accept},
                ) catch return;
                Frame.writeFrame(&sw.interface, .text, true, "redirected-ok", null) catch return;
                sw.interface.flush() catch return;
            }
        }
    };

    var srv: MockServer = undefined;
    try srv.start(null, FaultyServer.handle);
    defer srv.stop();

    // 1. Upgrade rejection surfaces full HTTP status, headers, and readable body via `open()`
    {
        const url = try gpa.print("ws://127.0.0.1:{d}/unauth", .{srv.port()});
        defer gpa.free(url);
        try std.testing.expectError(error.UpgradeRejected, connect(gpa, rt.io(), .{ .url = url }));
        var res = try open(gpa, rt.io(), .{ .url = url });
        switch (res) {
            .conn => |*c| {
                c.deinit();
                return error.TestUnexpectedResult;
            },
            .rejected => |*rej| {
                defer rej.deinit();
                try std.testing.expectEqual(http.Status.unauthorized, rej.status());
                try std.testing.expectEqualStrings("Bearer", rej.headers().get("WWW-Authenticate").?);
                const body = try rej.readAll(gpa, 1024);
                defer gpa.free(body);
                try std.testing.expectEqualStrings("no", body);
            },
        }
    }

    // 2. Invalid Accept key, unoffered extensions, duplicate subprotocols, missing server_no_context_takeover
    {
        const u_bad = try gpa.print("ws://127.0.0.1:{d}/bad-accept", .{srv.port()});
        defer gpa.free(u_bad);
        try std.testing.expectError(error.InvalidAcceptKey, connect(gpa, rt.io(), .{ .url = u_bad }));

        const u_ext = try gpa.print("ws://127.0.0.1:{d}/unoffered-ext", .{srv.port()});
        defer gpa.free(u_ext);
        try std.testing.expectError(error.InvalidExtensionResponse, connect(gpa, rt.io(), .{
            .url = u_ext,
            .enable_compression = false,
        }));

        const u_dup = try gpa.print("ws://127.0.0.1:{d}/dup-proto", .{srv.port()});
        defer gpa.free(u_dup);
        try std.testing.expectError(error.InvalidSubprotocol, connect(gpa, rt.io(), .{
            .url = u_dup,
            .subprotocols = &.{ "a", "b" },
        }));

        const u_def = try gpa.print("ws://127.0.0.1:{d}/bad-deflate", .{srv.port()});
        defer gpa.free(u_def);
        try std.testing.expectError(error.InvalidExtensionResponse, connect(gpa, rt.io(), .{
            .url = u_def,
            .enable_compression = true,
        }));
    }

    // 3. Masked server frame rejected per RFC 6455 §5.1
    {
        const url = try gpa.print("ws://127.0.0.1:{d}/masked-server", .{srv.port()});
        defer gpa.free(url);
        var c = try connect(gpa, rt.io(), .{ .url = url });
        defer c.deinit();
        try std.testing.expectError(error.MaskedServerFrame, c.readMessage());
    }

    // 4. read_idle_timeout surfaces error.Timeout on silent peer
    {
        const url = try gpa.print("ws://127.0.0.1:{d}/silent", .{srv.port()});
        defer gpa.free(url);
        var c = try connect(gpa, rt.io(), .{
            .url = url,
            .read_idle_timeout = .fromMilliseconds(25),
        });
        defer c.deinit();
        try std.testing.expectError(error.Timeout, c.readMessage());
    }

    // 5. Handshake 302 redirect followed cleanly; max_redirects = 0 surfaces 302 via `open()`
    {
        const url = try gpa.print("ws://127.0.0.1:{d}/redir", .{srv.port()});
        defer gpa.free(url);
        var res = try open(gpa, rt.io(), .{ .url = url, .max_redirects = 0 });
        switch (res) {
            .conn => |*c| {
                c.deinit();
                return error.TestUnexpectedResult;
            },
            .rejected => |*rej| {
                defer rej.deinit();
                try std.testing.expectEqual(http.Status.found, rej.status());
                try std.testing.expectEqualStrings("/ok", rej.headers().get("Location").?);
            },
        }

        var c = try connect(gpa, rt.io(), .{ .url = url });
        defer c.deinit();
        const msg = (try c.readMessage()).?;
        try std.testing.expectEqualStrings("redirected-ok", msg.text);
    }
}

test "WebSocket connectWithClient inherits client.initDefaultProxies scheme routing and NO_PROXY bypass" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const WsProxyStub = struct {
        connect_hits: std.atomic.Value(u32) = .init(0),

        fn handle(ctx: ?*anyopaque, stream: zio.net.Stream) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            var rbuf: [1024]u8 = undefined;
            var wbuf: [1024]u8 = undefined;
            var sr = stream.reader(&rbuf);
            var sw = stream.writer(&wbuf);

            var line_buf: [128]u8 = undefined;
            const req_line = MockServer.readRequestHead(&sr.interface, &line_buf) catch return;
            if (std.mem.startsWith(u8, req_line, "CONNECT ")) {
                _ = self.connect_hits.fetchAdd(1, .acq_rel);
                sw.interface.writeAll(
                    "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                ) catch return;
                sw.interface.flush() catch return;
            }
        }
    };

    const DirectWsServer = struct {
        fn handle(_: ?*anyopaque, stream: zio.net.Stream) void {
            var rbuf: [1024]u8 = undefined;
            var wbuf: [1024]u8 = undefined;
            var sr = stream.reader(&rbuf);
            var sw = stream.writer(&wbuf);
            var req_buf: [128]u8 = undefined;
            var key: [24]u8 = undefined;
            _ = readUpgradeRequestForTest(&sr.interface, &req_buf, &key) catch return;
            const accept = Frame.computeAcceptKey(&key);
            sw.interface.print(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\n\r\n",
                .{accept},
            ) catch return;
            Frame.writeFrame(&sw.interface, .text, true, "bypassed-proxy", null) catch return;
            sw.interface.flush() catch return;
        }
    };

    var http_proxy_st: WsProxyStub = .{};
    var https_proxy_st: WsProxyStub = .{};

    var http_proxy_srv: MockServer = undefined;
    try http_proxy_srv.start(&http_proxy_st, WsProxyStub.handle);
    defer http_proxy_srv.stop();

    var https_proxy_srv: MockServer = undefined;
    try https_proxy_srv.start(&https_proxy_st, WsProxyStub.handle);
    defer https_proxy_srv.stop();

    var direct_srv: MockServer = undefined;
    try direct_srv.start(null, DirectWsServer.handle);
    defer direct_srv.stop();

    const http_proxy_url = try gpa.print("http://127.0.0.1:{d}", .{http_proxy_srv.port()});
    defer gpa.free(http_proxy_url);
    const https_proxy_url = try gpa.print("http://127.0.0.1:{d}", .{https_proxy_srv.port()});
    defer gpa.free(https_proxy_url);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    try env_map.put("HTTP_PROXY", http_proxy_url);
    try env_map.put("HTTPS_PROXY", https_proxy_url);
    try env_map.put("NO_PROXY", "127.0.0.0/8");

    var client = Client.init(gpa, rt.io(), .{});
    defer client.deinit();
    try client.initDefaultProxies(&env_map);

    // ws:// routes to HTTP_PROXY
    try std.testing.expectError(
        error.ProxyAuthRequired,
        Conn.connectWithClient(&client, .{ .url = "ws://ws-target.example/chat" }),
    );
    // wss:// routes to HTTPS_PROXY
    try std.testing.expectError(
        error.ProxyAuthRequired,
        Conn.connectWithClient(&client, .{ .url = "wss://wss-target.example/chat" }),
    );
    // 127.0.0.1 target bypasses HTTP_PROXY via NO_PROXY CIDR and connects directly!
    const direct_url = try gpa.print("ws://127.0.0.1:{d}/direct", .{direct_srv.port()});
    defer gpa.free(direct_url);
    var c = try Conn.connectWithClient(&client, .{ .url = direct_url });
    defer c.deinit();
    const m = (try c.readMessage()).?;
    try std.testing.expectEqualStrings("bypassed-proxy", m.text);

    try std.testing.expectEqual(@as(u32, 1), http_proxy_st.connect_hits.load(.acquire));
    try std.testing.expectEqual(@as(u32, 1), https_proxy_st.connect_hits.load(.acquire));
}

test "WebSocket inbound frame protocol violations, server close echo, and partial header poisoning" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const ProtoServer = struct {
        echoed_close: std.atomic.Value(bool) = .init(false),

        fn handle(ctx: ?*anyopaque, stream: zio.net.Stream) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            var rbuf: [1024]u8 = undefined;
            var wbuf: [1024]u8 = undefined;
            var sr = stream.reader(&rbuf);
            var sw = stream.writer(&wbuf);

            var req_buf: [256]u8 = undefined;
            var key: [24]u8 = undefined;
            const req = readUpgradeRequestForTest(&sr.interface, &req_buf, &key) catch return;
            const accept = Frame.computeAcceptKey(&key);
            sw.interface.print(
                "HTTP/1.1 101 Switching Protocols\r\n" ++
                    "Upgrade: websocket\r\n" ++
                    "Connection: Upgrade\r\n" ++
                    "Sec-WebSocket-Accept: {s}\r\n\r\n",
                .{accept},
            ) catch return;

            if (std.mem.find(u8, req, "GET /rsv") != null) {
                Frame.writeFrameRsv(&sw.interface, .text, true, 0b100, "x", null) catch return;
            } else if (std.mem.find(u8, req, "GET /frag-ctrl") != null) {
                Frame.writeFrame(&sw.interface, .ping, false, "p", null) catch return;
            } else if (std.mem.find(u8, req, "GET /big-ctrl") != null) {
                const big: [126]u8 = @splat('p');
                Frame.writeFrame(&sw.interface, .ping, true, &big, null) catch return;
            } else if (std.mem.find(u8, req, "GET /orphan-cont") != null) {
                Frame.writeFrame(&sw.interface, .continuation, true, "x", null) catch return;
            } else if (std.mem.find(u8, req, "GET /bad-utf8") != null) {
                Frame.writeFrame(&sw.interface, .text, true, &.{ 0xff, 0xfe }, null) catch return;
            } else if (std.mem.find(u8, req, "GET /bad-close-len") != null) {
                Frame.writeFrame(&sw.interface, .close, true, &.{0x03}, null) catch return;
            } else if (std.mem.find(u8, req, "GET /bad-close-code") != null) {
                // 1005 is reserved and MUST NOT be sent on the wire per RFC 6455 §7.4.1.
                Frame.writeFrame(&sw.interface, .close, true, &.{ 0x03, 0xed }, null) catch return;
            } else if (std.mem.find(u8, req, "GET /server-close") != null) {
                Frame.writeFrame(&sw.interface, .close, true, &.{ 0x03, 0xe8, 'b', 'y', 'e' }, null) catch return;
                sw.interface.flush() catch return;
                const hdr = Frame.readHeader(&sr.interface) catch return;
                if (hdr.opcode == .close) self.echoed_close.store(true, .release);
                return;
            } else if (std.mem.find(u8, req, "GET /partial-hdr") != null) {
                // Send only the first byte of a 2-byte frame header, then stall so client times out.
                sw.interface.writeByte(0x81) catch return;
                sw.interface.flush() catch return;
                zio.sleep(.fromMilliseconds(200)) catch return;
                return;
            }
            sw.interface.flush() catch return;
        }
    };

    var st: ProtoServer = .{};
    var srv: MockServer = undefined;
    try srv.start(&st, ProtoServer.handle);
    defer srv.stop();

    const cases = [_]struct { path: []const u8, expected: anyerror }{
        .{ .path = "/rsv", .expected = error.ProtocolError },
        .{ .path = "/frag-ctrl", .expected = error.ProtocolError },
        .{ .path = "/big-ctrl", .expected = error.ProtocolError },
        .{ .path = "/orphan-cont", .expected = error.ProtocolError },
        .{ .path = "/bad-utf8", .expected = error.InvalidUtf8 },
        .{ .path = "/bad-close-len", .expected = error.ProtocolError },
        .{ .path = "/bad-close-code", .expected = error.ProtocolError },
    };

    for (cases) |tc| {
        const url = try gpa.print("ws://127.0.0.1:{d}{s}", .{ srv.port(), tc.path });
        defer gpa.free(url);
        var c = try connect(gpa, rt.io(), .{ .url = url });
        defer c.deinit();
        try std.testing.expectError(tc.expected, c.readMessage());
    }

    // Server-initiated Close echoes Close back and marks connection closed.
    {
        const url = try gpa.print("ws://127.0.0.1:{d}/server-close", .{srv.port()});
        defer gpa.free(url);
        var c = try connect(gpa, rt.io(), .{ .url = url });
        defer c.deinit();
        const msg = (try c.readMessage()).?;
        try std.testing.expectEqual(@as(?CloseCode, .normal), msg.close.code);
        try std.testing.expectEqualStrings("bye", msg.close.reason);
        try std.testing.expect(c.isClosed());
        try std.testing.expect(try c.readMessage() == null);
    }
    // Give the mock server coroutine a brief moment to finish reading the echoed Close frame.
    var waited: u32 = 0;
    while (!st.echoed_close.load(.acquire) and waited < 50) : (waited += 1) {
        try zio.sleep(.fromMilliseconds(5));
    }
    try std.testing.expect(st.echoed_close.load(.acquire));

    // Timeout mid-frame-header poisons the reader so subsequent reads fail with ConnectionClosed.
    {
        const url = try gpa.print("ws://127.0.0.1:{d}/partial-hdr", .{srv.port()});
        defer gpa.free(url);
        var c = try connect(gpa, rt.io(), .{
            .url = url,
            .read_idle_timeout = .fromMilliseconds(25),
        });
        defer c.deinit();
        try std.testing.expectError(error.Timeout, c.readMessage());
        try std.testing.expectError(error.ConnectionClosed, c.readMessage());
    }
}

test "ws.Conn isClosed requires both halves and wss:// read_idle_timeout is retryable" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    // 1. Half-closed after client `close()` stays `!isClosed()` until peer Close arrives.
    {
        const EchoClose = struct {
            fn handle(_: ?*anyopaque, stream: zio.net.Stream) void {
                var rbuf: [1024]u8 = undefined;
                var wbuf: [1024]u8 = undefined;
                var r = stream.reader(&rbuf);
                var w = stream.writer(&wbuf);
                var key: [24]u8 = undefined;
                while (true) {
                    const line = r.interface.takeDelimiterInclusive('\n') catch return;
                    if (std.mem.eql(u8, line, "\r\n")) break;
                    if (std.ascii.startsWithIgnoreCase(line, "sec-websocket-key:")) {
                        const val = std.mem.trim(u8, line["sec-websocket-key:".len..], " \t\r\n");
                        if (val.len == 24) @memcpy(&key, val);
                    }
                }
                const accept = Frame.computeAcceptKey(&key);
                w.interface.print(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\n\r\n",
                    .{accept},
                ) catch return;
                w.interface.flush() catch return;

                const hdr = Frame.readHeader(&r.interface) catch return;
                var payload: [125]u8 = undefined;
                const len: usize = @intCast(hdr.payload_len);
                if (len > 0) r.interface.readSliceAll(payload[0..len]) catch return;
                Frame.applyMask(payload[0..len], hdr.mask_key, 0);
                Frame.writeFrame(&w.interface, .close, true, payload[0..len], null) catch return;
                w.interface.flush() catch return;
            }
        };

        var srv: MockServer = .empty;
        try srv.start(null, EchoClose.handle);
        defer srv.stop();

        const url = try gpa.print("ws://127.0.0.1:{d}/half", .{srv.port()});
        defer gpa.free(url);
        var c = try connect(gpa, rt.io(), .{ .url = url });
        defer c.deinit();

        try c.close(.normal, "done");
        try std.testing.expect(!c.isClosed()); // Only half-closed before peer echoes Close.
        const msg = (try c.readMessage()).?;
        try std.testing.expectEqual(@as(?CloseCode, .normal), msg.close.code);
        try std.testing.expect(c.isClosed());
    }

    // 2. On `wss://`, read_idle_timeout at frame boundary is retryable without breaking writes.
    {
        const TlsEchoWs = struct {
            fn handle(_: ?*anyopaque, ts: *MockServer.TlsStream) void {
                var key: [24]u8 = undefined;
                while (true) {
                    const line = ts.reader().takeDelimiterInclusive('\n') catch return;
                    if (std.mem.eql(u8, line, "\r\n")) break;
                    if (std.ascii.startsWithIgnoreCase(line, "sec-websocket-key:")) {
                        const val = std.mem.trim(u8, line["sec-websocket-key:".len..], " \t\r\n");
                        if (val.len == 24) @memcpy(&key, val);
                    }
                }
                const accept = Frame.computeAcceptKey(&key);
                ts.writer().print(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\n\r\n",
                    .{accept},
                ) catch return;
                ts.flush() catch return;

                const hdr = Frame.readHeader(ts.reader()) catch return;
                var payload: [64]u8 = undefined;
                const len: usize = @intCast(hdr.payload_len);
                if (len > payload.len) return;
                if (len > 0) ts.reader().readSliceAll(payload[0..len]) catch return;
                Frame.applyMask(payload[0..len], hdr.mask_key, 0);
                Frame.writeFrame(ts.writer(), .text, true, payload[0..len], null) catch return;
                ts.flush() catch return;
            }
        };

        var srv_cert = try Connection.CertKeyPair.fromPem(gpa, tls_fixtures.server_crt, tls_fixtures.server_key);
        defer srv_cert.deinit(gpa);
        var ca_store: Connection.CaStore = .init;
        defer ca_store.deinit(gpa);
        try ca_store.addCertsFromPem(gpa, rt.io(), tls_fixtures.ca_crt);

        var srv: MockServer = .empty;
        try srv.startTls(gpa, .{
            .identity = .{ .static = &srv_cert },
            .io = rt.io(),
        }, null, TlsEchoWs.handle);
        defer srv.stop();

        const url = try gpa.print("wss://localhost:{d}/idle", .{srv.port()});
        defer gpa.free(url);
        var c = try connect(gpa, rt.io(), .{
            .url = url,
            .tls = .customCa(&ca_store),
            .read_idle_timeout = .fromMilliseconds(25),
        });
        defer c.deinit();

        try std.testing.expectError(error.Timeout, c.readMessage());
        try std.testing.expect(!c.isClosed());
        try c.sendText("alive over wss");
        const reply = (try c.readMessage()).?;
        try std.testing.expectEqualStrings("alive over wss", reply.text);
    }
}
