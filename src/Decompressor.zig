//! Heap-pinned transparent HTTP response body decompressor (`gzip`, `deflate`, `zstd`).
//!
//! Design invariants:
//! - Allocated only when a response carries a single recognized `Content-Encoding`.
//! - Embeds a 4 KiB read buffer in the heap allocation so `wrapper` supports buffered
//!   `std.Io.Reader` operations (`peek`, `peekGreedy`, `takeByte`, `takeDelimiter`).
//! - Defers codec window allocation until the first compressed byte is read, preventing
//!   0-byte responses from triggering an 8.125 MiB `zstd` allocation.
//! - Probes the underlying HTTP `BodyReader` on decompressor EOF so `gzip + chunked`
//!   responses consume their trailing `0\r\n\r\n` terminator and stay keep-alive reusable,
//!   without swallowing framing/trailer errors.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const flate = std.compress.flate;
const zstd = std.compress.zstd;

const http = @import("http.zig");

const Decompressor = @This();

pub const read_buffer_size: usize = 4096;

pub const Kind = enum {
    gzip,
    deflate,
    zstd,
};

const Impl = union(enum) {
    pending,
    flate: flate.Decompress,
    zstd: zstd.Decompress,
    done,
    failed,
};

gpa: Allocator,
kind: Kind,
underlying: *Reader,
window: ?[]u8 = null,
impl: Impl = .pending,
err: ?anyerror = null,
read_buf: [read_buffer_size]u8 = undefined,
wrapper: Reader = undefined,

/// Parses `Content-Encoding` across all header lines and comma-separated tokens.
/// Returns a single recognized `Kind` only when the response has exactly one supported
/// encoding (multi-layered encodings like `gzip, br` are left untouched for the caller).
pub fn parseContentEncoding(headers: *const http.Headers) ?Kind {
    var found: ?Kind = null;
    var it = headers.valueIterator("Content-Encoding");
    while (it.next()) |raw_val| {
        var tok_it = std.mem.splitScalar(u8, raw_val, ',');
        while (tok_it.next()) |raw_tok| {
            const tok = http.trimOws(raw_tok);
            if (tok.len == 0) continue;
            if (found != null) return null; // Multi-layered encoding: do not strip or partially decode.
            if (std.ascii.eqlIgnoreCase(tok, "gzip") or std.ascii.eqlIgnoreCase(tok, "x-gzip")) {
                found = .gzip;
            } else if (std.ascii.eqlIgnoreCase(tok, "deflate")) {
                found = .deflate;
            } else if (std.ascii.eqlIgnoreCase(tok, "zstd")) {
                found = .zstd;
            } else {
                return null;
            }
        }
    }
    return found;
}

/// Allocates a heap-pinned `Decompressor` wrapping `input`.
/// Precondition: for non-fixed streaming `Reader`s, `input.buffer.len` must be at least 2
/// for `.deflate` (or 1 for `.gzip`/`.zstd`) so the initial format probe `peek()` succeeds.
pub fn create(gpa: Allocator, input: *Reader, kind: Kind) Allocator.Error!*Decompressor {
    const dec = try gpa.create(Decompressor);
    dec.* = .{
        .gpa = gpa,
        .kind = kind,
        .underlying = input,
    };
    dec.wrapper = .{
        .vtable = &.{ .stream = streamImpl },
        .buffer = &dec.read_buf,
        .seek = 0,
        .end = 0,
    };
    return dec;
}

pub fn reader(self: *Decompressor) *Reader {
    return &self.wrapper;
}

pub fn unwrapError(self: *const Decompressor) ?anyerror {
    if (self.err) |e| return e;
    return switch (self.impl) {
        .flate => |*f| f.err,
        .zstd => |*z| z.err,
        .pending, .done, .failed => null,
    };
}

pub fn destroy(self: *Decompressor) void {
    const gpa = self.gpa;
    self.releaseWindow();
    gpa.destroy(self);
}

fn releaseWindow(self: *Decompressor) void {
    if (self.window) |w| {
        self.gpa.free(w);
        self.window = null;
    }
}

fn fail(self: *Decompressor, err: ?anyerror) Reader.StreamError {
    if (err) |e| self.err = e;
    self.impl = .failed;
    self.releaseWindow();
    return error.ReadFailed;
}

fn ensureWindow(self: *Decompressor) Allocator.Error![]u8 {
    if (self.window) |w| return w;
    const window_len: usize = switch (self.kind) {
        .gzip, .deflate => flate.max_window_len,
        .zstd => zstd.default_window_len + zstd.block_size_max,
    };
    const buf = try self.gpa.alloc(u8, window_len);
    self.window = buf;
    return buf;
}

// HTTP `Content-Encoding: deflate` is supposed to be zlib-wrapped (RFC 1950), but some
// legacy servers emit raw RFC 1951 deflate streams. Probe the first 2 bytes against RFC 1950
// §2.2 (CM == 8, CINFO <= 7, (CMF*256 + FLG) % 31 == 0; ~0.1% false positive on raw streams).
fn isZlibHeader(header: *const [2]u8) bool {
    const cmf = header[0];
    const flg = header[1];
    return (cmf & 0x0F) == 8 and (cmf >> 4) <= 7 and
        ((@as(u16, cmf) * 256 + @as(u16, flg)) % 31 == 0);
}

/// Pulls the trailing `0\r\n\r\n` chunk terminator after the codec finishes so keep-alive
/// sockets stay reusable. Propagates framing/I/O errors and rejects trailing garbage bytes.
fn finishUnderlyingEof(self: *Decompressor) Reader.StreamError!void {
    var probe: [1]u8 = undefined;
    const n = self.underlying.readSliceShort(&probe) catch return self.fail(null);
    if (n > 0) return self.fail(error.UnexpectedTrailingData);
    self.impl = .done;
    self.releaseWindow();
}

fn initCodec(self: *Decompressor) Reader.StreamError!void {
    switch (self.kind) {
        .deflate => {
            const header = self.underlying.peek(2) catch |err| switch (err) {
                error.EndOfStream => {
                    if (self.underlying.bufferedLen() == 0) {
                        self.impl = .done;
                        return error.EndOfStream;
                    }
                    const win = self.ensureWindow() catch |alloc_err| return self.fail(alloc_err);
                    self.impl = .{ .flate = .init(self.underlying, .raw, win) };
                    return;
                },
                error.ReadFailed => return self.fail(null),
            };
            const win = self.ensureWindow() catch |alloc_err| return self.fail(alloc_err);
            const container: flate.Container = if (isZlibHeader(header[0..2])) .zlib else .raw;
            self.impl = .{ .flate = .init(self.underlying, container, win) };
        },
        .gzip, .zstd => {
            _ = self.underlying.peek(1) catch |err| switch (err) {
                error.EndOfStream => {
                    self.impl = .done;
                    return error.EndOfStream;
                },
                error.ReadFailed => return self.fail(null),
            };
            const win = self.ensureWindow() catch |alloc_err| return self.fail(alloc_err);
            self.impl = switch (self.kind) {
                .gzip => .{ .flate = .init(self.underlying, .gzip, win) },
                .zstd => .{ .zstd = .init(self.underlying, win, .{ .verify_checksum = true }) },
                .deflate => unreachable,
            };
        },
    }
}

fn streamImpl(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
    const self: *Decompressor = @alignCast(@fieldParentPtr("wrapper", r));

    if (self.impl == .done) return error.EndOfStream;
    if (self.impl == .failed) return error.ReadFailed;
    if (self.impl == .pending) try self.initCodec();

    const inner: *Reader = switch (self.impl) {
        .flate => |*f| &f.reader,
        .zstd => |*z| &z.reader,
        .pending, .done, .failed => unreachable,
    };

    return inner.stream(w, limit) catch |err| switch (err) {
        error.EndOfStream => {
            try self.finishUnderlyingEof();
            return error.EndOfStream;
        },
        else => |e| return e,
    };
}

test "Decompressor.parseContentEncoding handles single, alias, case, and multi-layer headers" {
    const gpa = std.testing.allocator;
    const cases = [_]struct { vals: []const []const u8, expected: ?Kind }{
        .{ .vals = &.{"gzip"}, .expected = .gzip },
        .{ .vals = &.{"X-GZIP"}, .expected = .gzip },
        .{ .vals = &.{"deflate"}, .expected = .deflate },
        .{ .vals = &.{"zstd"}, .expected = .zstd },
        .{ .vals = &.{"identity"}, .expected = null },
        .{ .vals = &.{", ,"}, .expected = null },
        .{ .vals = &.{ "gzip", "br" }, .expected = null },
        .{ .vals = &.{"gzip, deflate"}, .expected = null },
    };
    for (cases) |c| {
        var h: http.Headers = .empty;
        defer h.deinit(gpa);
        for (c.vals) |v| try h.append(gpa, "Content-Encoding", v);
        try std.testing.expectEqual(c.expected, parseContentEncoding(&h));
    }
}

const h1 = @import("h1.zig");

fn compressForTest(gpa: Allocator, container: flate.Container, data: []const u8) ![]u8 {
    var out: Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    try out.ensureUnusedCapacity(64);
    const flate_buf = try gpa.alloc(u8, flate.max_window_len);
    defer gpa.free(flate_buf);
    const comp = try gpa.create(flate.Compress);
    defer gpa.destroy(comp);
    comp.* = try flate.Compress.init(&out.writer, flate_buf, container, .default);
    try comp.writer.writeAll(data);
    try comp.finish();
    return out.toOwnedSlice();
}

test "Decompressor defers window allocation on 0-byte EOF and releases window after decoding" {
    const gpa = std.testing.allocator;

    for ([_]Kind{ .zstd, .deflate, .gzip }) |kind| {
        var empty_in = Reader.fixed("");
        const dec = try Decompressor.create(gpa, &empty_in, kind);
        defer dec.destroy();
        var buf: [16]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 0), try dec.reader().readSliceShort(&buf));
        try std.testing.expectEqual(@as(?[]u8, null), dec.window);
        // Repeated read after EOF remains clean EOF.
        try std.testing.expectEqual(@as(usize, 0), try dec.reader().readSliceShort(&buf));
    }

    // Real single-block zstd frame for "hello zstd" releases its 8+ MiB window on EOF.
    const zstd_frame = [_]u8{ 0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x0A, 0x51, 0x00, 0x00 } ++ "hello zstd".*;
    var in_r = Reader.fixed(&zstd_frame);
    const dec = try Decompressor.create(gpa, &in_r, .zstd);
    defer dec.destroy();

    const first = try dec.reader().peekGreedy(1);
    try std.testing.expect(first.len > 0);
    const out = try dec.reader().allocRemaining(gpa, .limited(256));
    defer gpa.free(out);
    try std.testing.expectEqualStrings("hello zstd", out);
    try std.testing.expectEqual(@as(?[]u8, null), dec.window);
}

test "Decompressor decodes gzip, zlib/raw deflate, and supports buffered takeDelimiter" {
    const gpa = std.testing.allocator;

    const gz = try compressForTest(gpa, .gzip, "line1\nline2\n");
    defer gpa.free(gz);
    {
        var in_r = Reader.fixed(gz);
        const dec = try Decompressor.create(gpa, &in_r, .gzip);
        defer dec.destroy();
        try std.testing.expectEqualStrings("line1", (try dec.reader().takeDelimiter('\n')).?);
        try std.testing.expectEqualStrings("line2", (try dec.reader().takeDelimiter('\n')).?);
        try std.testing.expectEqual(@as(?[]u8, null), try dec.reader().takeDelimiter('\n'));
    }

    for ([_]flate.Container{ .zlib, .raw }) |container| {
        const compressed = try compressForTest(gpa, container, "deflate-payload");
        defer gpa.free(compressed);
        var in_r = Reader.fixed(compressed);
        const dec = try Decompressor.create(gpa, &in_r, .deflate);
        defer dec.destroy();
        const decoded = try dec.reader().allocRemaining(gpa, .limited(64));
        defer gpa.free(decoded);
        try std.testing.expectEqualStrings("deflate-payload", decoded);
    }
}

test "Decompressor completes chunked trailers, propagates malformed trailer errors, and rejects trailing garbage" {
    const gpa = std.testing.allocator;

    const gz = try compressForTest(gpa, .gzip, "chunked-gzip-ok");
    defer gpa.free(gz);

    // 1. Valid gzip inside HTTP/1.1 chunked framing consumes `0\r\n\r\n` so keep-alive stays reusable.
    {
        const wire_bytes = try gpa.print("{x}\r\n{s}\r\n0\r\n\r\n", .{ gz.len, gz });
        defer gpa.free(wire_bytes);
        var wire = Reader.fixed(wire_bytes);
        var br_buf: [64]u8 = undefined;
        var br: h1.BodyReader = undefined;
        br.init(&wire, .chunked, &br_buf);

        const dec = try Decompressor.create(gpa, &br.interface, .gzip);
        defer dec.destroy();
        const out = try dec.reader().allocRemaining(gpa, .limited(128));
        defer gpa.free(out);
        try std.testing.expectEqualStrings("chunked-gzip-ok", out);
        try std.testing.expect(br.isComplete());
    }

    // 2. Valid gzip followed by a malformed chunk trailer must surface ReadFailed + MalformedChunk.
    {
        const wire_bytes = try gpa.print("{x}\r\n{s}\r\n0\r\nBAD-TRAILER\r\n\r\n", .{ gz.len, gz });
        defer gpa.free(wire_bytes);
        var wire = Reader.fixed(wire_bytes);
        var br_buf: [64]u8 = undefined;
        var br: h1.BodyReader = undefined;
        br.init(&wire, .chunked, &br_buf);

        const dec = try Decompressor.create(gpa, &br.interface, .gzip);
        defer dec.destroy();
        try std.testing.expectError(error.ReadFailed, dec.reader().allocRemaining(gpa, .limited(128)));
        try std.testing.expectEqual(@as(?anyerror, error.MalformedChunk), br.err);
    }

    // 3. Trailing unexpected byte after gzip stream fails explicitly instead of silent truncation.
    {
        const with_trailing = try gpa.print("{s}X", .{gz});
        defer gpa.free(with_trailing);
        var in_r = Reader.fixed(with_trailing);
        const dec = try Decompressor.create(gpa, &in_r, .gzip);
        defer dec.destroy();
        try std.testing.expectError(error.ReadFailed, dec.reader().allocRemaining(gpa, .limited(128)));
        try std.testing.expectEqual(@as(?anyerror, error.UnexpectedTrailingData), dec.unwrapError());
    }

    // 4. Corrupt streams and truncated gzip report concrete errors; window OOM propagates cleanly.
    for ([_]Kind{ .gzip, .deflate, .zstd }) |kind| {
        var bad_in = Reader.fixed("not-valid-compressed-bytes!");
        const dec = try Decompressor.create(gpa, &bad_in, kind);
        defer dec.destroy();
        try std.testing.expectError(error.ReadFailed, dec.reader().allocRemaining(gpa, .limited(64)));
        try std.testing.expect(dec.unwrapError() != null);
    }

    {
        var trunc_in = Reader.fixed(gz[0 .. gz.len - 4]);
        const dec = try Decompressor.create(gpa, &trunc_in, .gzip);
        defer dec.destroy();
        try std.testing.expectError(error.ReadFailed, dec.reader().allocRemaining(gpa, .limited(64)));
    }

    {
        var fa = std.testing.FailingAllocator.init(gpa, .{ .fail_index = 1 });
        var in_r = Reader.fixed(gz);
        const dec = try Decompressor.create(fa.allocator(), &in_r, .gzip);
        defer dec.destroy();
        try std.testing.expectError(error.ReadFailed, dec.reader().allocRemaining(gpa, .limited(64)));
        try std.testing.expectEqual(@as(?anyerror, error.OutOfMemory), dec.unwrapError());
    }
}
