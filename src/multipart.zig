//! RFC 7578 `multipart/form-data` boundary, buffered `Builder`, and zero-alloc `StreamWriter`.
//!
//! Streaming uploads with `Client.open()`:
//! ```zig
//! const boundary = try kite.multipart.Boundary.generate(io);
//! var ct_buf: kite.multipart.ContentTypeBuf = undefined;
//! var req = try client.open(.{
//!     .method = .POST,
//!     .url = url,
//!     .headers = &.{boundary.contentTypeHeader(&ct_buf)},
//!     .body = .stream_chunked,
//! });
//! defer req.deinit();
//! var sw = kite.multipart.StreamWriter.init(req.writer(), boundary);
//! try sw.writeField("title", "hello");
//! try sw.finish();
//! ```

const std = @import("std");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

const kite_build_options = @import("kite_build_options");
const http = @import("http.zig");

const default_boundary_prefix = "----" ++ kite_build_options.name;
const content_type_prefix = "multipart/form-data; boundary=";
pub const max_boundary_len: usize = 70;
pub const ContentTypeBuf = [content_type_prefix.len + max_boundary_len]u8;

comptime {
    if (default_boundary_prefix.len + 32 > max_boundary_len) {
        @compileError("default_boundary_prefix + 32 hex chars exceeds RFC 2046 70-byte boundary limit");
    }
}

/// Validated RFC 2046 / RFC 7578 multipart boundary value.
/// Decouples boundary generation & `Content-Type` header formatting from `StreamWriter`
/// so callers can pass the header to `Client.open()` before obtaining `PendingRequest.writer()`.
pub const Boundary = struct {
    bytes: [max_boundary_len]u8 = undefined,
    len: u8,

    pub fn generate(io: std.Io) std.Io.RandomSecureError!Boundary {
        var rnd: [16]u8 = undefined;
        try io.randomSecure(&rnd);
        const hex = std.fmt.bytesToHex(rnd, .lower);
        const total = default_boundary_prefix.len + hex.len;
        var b: Boundary = .{ .len = @intCast(total) };
        @memcpy(b.bytes[0..default_boundary_prefix.len], default_boundary_prefix);
        @memcpy(b.bytes[default_boundary_prefix.len..total], &hex);
        return b;
    }

    pub fn fromSlice(raw: []const u8) error{InvalidBoundary}!Boundary {
        if (raw.len == 0 or raw.len > max_boundary_len) return error.InvalidBoundary;
        for (raw) |c| {
            if (!(std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '.')) {
                return error.InvalidBoundary;
            }
        }
        var b: Boundary = .{ .len = @intCast(raw.len) };
        @memcpy(b.bytes[0..raw.len], raw);
        return b;
    }

    pub fn slice(self: *const Boundary) []const u8 {
        return self.bytes[0..self.len];
    }

    /// Formats `Content-Type: multipart/form-data; boundary=<boundary>` into `buf` with zero heap allocation.
    pub fn contentTypeHeader(self: *const Boundary, buf: *ContentTypeBuf) http.Header {
        const b = self.slice();
        @memcpy(buf[0..content_type_prefix.len], content_type_prefix);
        @memcpy(buf[content_type_prefix.len..][0..b.len], b);
        return .{
            .name = "Content-Type",
            .value = buf[0 .. content_type_prefix.len + b.len],
        };
    }
};

/// Finished buffered multipart payload ready to attach to a request.
pub const Form = struct {
    content_type: []u8,
    body: []u8,

    pub fn contentTypeHeader(self: *const Form) http.Header {
        return .{ .name = "Content-Type", .value = self.content_type };
    }

    pub fn deinit(self: *Form, gpa: Allocator) void {
        gpa.free(self.content_type);
        gpa.free(self.body);
        self.* = undefined;
    }
};

pub const Error = error{
    InvalidBoundary,
    InvalidFieldName,
    InvalidFilename,
    InvalidHeaderValue,
    AlreadyFinished,
} || Allocator.Error;

pub const Builder = struct {
    gpa: Allocator,
    boundary_val: Boundary,
    out: Writer.Allocating,
    finished: bool = false,

    pub fn init(gpa: Allocator, io: std.Io) std.Io.RandomSecureError!Builder {
        return .{
            .gpa = gpa,
            .boundary_val = try .generate(io),
            .out = .init(gpa),
        };
    }

    /// Creates a `Builder` with a caller-supplied boundary. Callers must ensure payload
    /// data does not contain `\r\n--<boundary>` (prefer `init()` for random boundaries).
    pub fn initWithBoundary(gpa: Allocator, raw_boundary: []const u8) error{InvalidBoundary}!Builder {
        return .{
            .gpa = gpa,
            .boundary_val = try .fromSlice(raw_boundary),
            .out = .init(gpa),
        };
    }

    pub fn boundary(self: *const Builder) []const u8 {
        return self.boundary_val.slice();
    }

    pub fn deinit(self: *Builder) void {
        self.out.deinit();
        self.* = undefined;
    }

    pub fn addField(self: *Builder, name: []const u8, value: []const u8) Error!void {
        if (self.finished) return error.AlreadyFinished;
        try validateFieldName(name);
        const mark = self.out.writer.end;
        errdefer self.out.writer.end = mark;
        writeFieldPart(&self.out.writer, self.boundary(), name, value) catch return error.OutOfMemory;
    }

    pub fn addFile(
        self: *Builder,
        name: []const u8,
        filename: []const u8,
        content_type: []const u8,
        data: []const u8,
    ) Error!void {
        if (self.finished) return error.AlreadyFinished;
        try validateFileMeta(name, filename, content_type);
        const mark = self.out.writer.end;
        errdefer self.out.writer.end = mark;
        writeFilePartHeader(&self.out.writer, self.boundary(), name, filename, content_type) catch return error.OutOfMemory;
        self.out.writer.writeAll(data) catch return error.OutOfMemory;
        self.out.writer.writeAll("\r\n") catch return error.OutOfMemory;
    }

    /// Finalizes the payload with `--{boundary}--\r\n` and transfers ownership into `Form`.
    /// Atomic on OOM: failure leaves the builder open without a duplicate closing boundary.
    pub fn finish(self: *Builder) Error!Form {
        if (self.finished) return error.AlreadyFinished;

        const content_type = try self.gpa.print("{s}{s}", .{ content_type_prefix, self.boundary() });
        errdefer self.gpa.free(content_type);

        const mark = self.out.writer.end;
        errdefer self.out.writer.end = mark;
        self.out.writer.print("--{s}--\r\n", .{self.boundary()}) catch return error.OutOfMemory;

        const body = try self.out.toOwnedSlice();
        self.finished = true;
        return .{ .content_type = content_type, .body = body };
    }
};

/// Zero-heap-allocation streaming `multipart/form-data` writer over any `*std.Io.Writer`.
/// Owns no heap memory (no `deinit()` needed).
///
/// Contracts:
/// - Validation errors (`InvalidFieldName`, `InvalidFilename`, `InvalidHeaderValue`) leave
///   the writer usable; any underlying I/O error permanently latches `.failed` so subsequent
///   calls fail with `error.WriteFailed` instead of emitting a corrupt multipart stream.
/// - `finish()` writes the closing `--<boundary>--\r\n` without calling `out.flush()`;
///   `PendingRequest.receiveHead()` flushes automatically, while standalone buffered writers
///   must flush explicitly.
pub const StreamWriter = struct {
    out: *Writer,
    boundary_val: Boundary,
    finished: bool = false,
    failed: bool = false,

    pub fn init(out: *Writer, boundary_val: Boundary) StreamWriter {
        std.debug.assert(boundary_val.len > 0 and boundary_val.len <= max_boundary_len);
        return .{ .out = out, .boundary_val = boundary_val };
    }

    /// Creates a `StreamWriter` with a caller-supplied boundary. Callers must ensure payload
    /// data does not contain `\r\n--<boundary>` (prefer `Boundary.generate()`).
    pub fn initWithBoundary(out: *Writer, raw_boundary: []const u8) error{InvalidBoundary}!StreamWriter {
        return .{ .out = out, .boundary_val = try .fromSlice(raw_boundary) };
    }

    pub fn boundary(self: *const StreamWriter) []const u8 {
        return self.boundary_val.slice();
    }

    pub fn writeField(self: *StreamWriter, name: []const u8, value: []const u8) !void {
        if (self.finished) return error.AlreadyFinished;
        if (self.failed) return error.WriteFailed;
        try validateFieldName(name);
        writeFieldPart(self.out, self.boundary(), name, value) catch |err| {
            self.failed = true;
            return err;
        };
    }

    pub fn writeFile(
        self: *StreamWriter,
        name: []const u8,
        filename: []const u8,
        content_type: []const u8,
        data: []const u8,
    ) !void {
        if (self.finished) return error.AlreadyFinished;
        if (self.failed) return error.WriteFailed;
        try validateFileMeta(name, filename, content_type);
        errdefer self.failed = true;
        try writeFilePartHeader(self.out, self.boundary(), name, filename, content_type);
        try self.out.writeAll(data);
        try self.out.writeAll("\r\n");
    }

    /// Streams a file part from any `*std.Io.Reader` directly to `self.out`.
    pub fn writeFileFromReader(
        self: *StreamWriter,
        name: []const u8,
        filename: []const u8,
        content_type: []const u8,
        src: *Reader,
    ) !void {
        if (self.finished) return error.AlreadyFinished;
        if (self.failed) return error.WriteFailed;
        try validateFileMeta(name, filename, content_type);
        errdefer self.failed = true;
        try writeFilePartHeader(self.out, self.boundary(), name, filename, content_type);
        _ = try src.streamRemaining(self.out);
        try self.out.writeAll("\r\n");
    }

    /// Writes the closing `--{boundary}--\r\n`. Returns `error.AlreadyFinished` if called twice.
    pub fn finish(self: *StreamWriter) !void {
        if (self.finished) return error.AlreadyFinished;
        if (self.failed) return error.WriteFailed;
        self.out.print("--{s}--\r\n", .{self.boundary()}) catch |err| {
            self.failed = true;
            return err;
        };
        self.finished = true;
    }
};

fn validateFieldName(name: []const u8) error{InvalidFieldName}!void {
    if (name.len == 0 or hasControlChar(name)) return error.InvalidFieldName;
}

fn validateFileMeta(
    name: []const u8,
    filename: []const u8,
    content_type: []const u8,
) error{ InvalidFieldName, InvalidFilename, InvalidHeaderValue }!void {
    try validateFieldName(name);
    if (hasControlChar(filename)) return error.InvalidFilename;
    if (content_type.len == 0) return error.InvalidHeaderValue;
    http.validateHeaderValue(content_type) catch return error.InvalidHeaderValue;
}

fn hasControlChar(s: []const u8) bool {
    for (s) |c| {
        if (c < 0x20 or c == 0x7F) return true;
    }
    return false;
}

fn writeFieldPart(w: *Writer, b: []const u8, name: []const u8, value: []const u8) Writer.Error!void {
    try w.print("--{s}\r\nContent-Disposition: form-data; name=\"", .{b});
    try writeEscapedParam(w, name);
    try w.writeAll("\"\r\n\r\n");
    try w.writeAll(value);
    try w.writeAll("\r\n");
}

fn writeFilePartHeader(
    w: *Writer,
    b: []const u8,
    name: []const u8,
    filename: []const u8,
    content_type: []const u8,
) Writer.Error!void {
    try w.print("--{s}\r\nContent-Disposition: form-data; name=\"", .{b});
    try writeEscapedParam(w, name);
    try w.writeAll("\"; filename=\"");
    try writeEscapedParam(w, filename);
    try w.print("\"\r\nContent-Type: {s}\r\n\r\n", .{content_type});
}

/// Escapes `"` and `\` inside quoted Content-Disposition parameters (deliberately
/// matching Go/curl emitters rather than RFC 7578 §4.2 `%22` for broad server compatibility).
fn writeEscapedParam(w: *Writer, s: []const u8) Writer.Error!void {
    var start: usize = 0;
    for (s, 0..) |c, i| {
        if (c == '"' or c == '\\') {
            if (i > start) try w.writeAll(s[start..i]);
            try w.writeByte('\\');
            try w.writeByte(c);
            start = i + 1;
        }
    }
    if (start < s.len) try w.writeAll(s[start..]);
}

test "Boundary generation, validation, and Content-Type formatting" {
    const io = std.testing.io;
    const b1 = try Boundary.generate(io);
    const b2 = try Boundary.generate(io);
    try std.testing.expect(std.mem.startsWith(u8, b1.slice(), default_boundary_prefix));
    try std.testing.expectEqual(default_boundary_prefix.len + 32, b1.slice().len);
    try std.testing.expect(!std.mem.eql(u8, b1.slice(), b2.slice()));

    var ct_buf: ContentTypeBuf = undefined;
    const hdr = b1.contentTypeHeader(&ct_buf);
    try std.testing.expectEqualStrings("Content-Type", hdr.name);
    try std.testing.expect(std.mem.startsWith(u8, hdr.value, content_type_prefix));

    try std.testing.expectError(error.InvalidBoundary, Boundary.fromSlice(""));
    const too_long: [max_boundary_len + 1]u8 = @splat('a');
    try std.testing.expectError(error.InvalidBoundary, Boundary.fromSlice(&too_long));
    try std.testing.expectError(error.InvalidBoundary, Boundary.fromSlice("bad boundary"));
}

test "Builder and StreamWriter produce identical RFC 7578 wire output and enforce validation" {
    const gpa = std.testing.allocator;
    const expected_wire =
        "--test-boundary-42\r\n" ++
        "Content-Disposition: form-data; name=\"title\"\r\n" ++
        "\r\n" ++
        "hello kite\r\n" ++
        "--test-boundary-42\r\n" ++
        "Content-Disposition: form-data; name=\"doc\"; filename=\"a\\\\b \\\"file\\\".txt\"\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "\r\n" ++
        "binary\x00data\r\n" ++
        "--test-boundary-42--\r\n";

    var builder = try Builder.initWithBoundary(gpa, "test-boundary-42");
    defer builder.deinit();
    try builder.addField("title", "hello kite");
    try builder.addFile("doc", "a\\b \"file\".txt", "text/plain", "binary\x00data");

    var form = try builder.finish();
    defer form.deinit(gpa);
    try std.testing.expectEqualStrings("multipart/form-data; boundary=test-boundary-42", form.contentTypeHeader().value);
    try std.testing.expectEqualStrings(expected_wire, form.body);
    try std.testing.expectError(error.AlreadyFinished, builder.addField("x", "y"));
    try std.testing.expectError(error.AlreadyFinished, builder.finish());

    var out: Writer.Allocating = .init(gpa);
    defer out.deinit();
    var sw = try StreamWriter.initWithBoundary(&out.writer, "test-boundary-42");
    try sw.writeField("title", "hello kite");
    var file_src: Reader = .fixed("binary\x00data");
    try sw.writeFileFromReader("doc", "a\\b \"file\".txt", "text/plain", &file_src);
    try sw.finish();
    try std.testing.expectError(error.AlreadyFinished, sw.finish());
    try std.testing.expectError(error.AlreadyFinished, sw.writeField("x", "y"));
    try std.testing.expectEqualStrings(expected_wire, out.written());

    // StreamWriter.writeFile produces identical output; Builder.init generates a random boundary.
    var out2: Writer.Allocating = .init(gpa);
    defer out2.deinit();
    var sw2 = StreamWriter.init(&out2.writer, try Boundary.fromSlice("test-boundary-42"));
    try sw2.writeField("title", "hello kite");
    try sw2.writeFile("doc", "a\\b \"file\".txt", "text/plain", "binary\x00data");
    try sw2.finish();
    try std.testing.expectEqualStrings(expected_wire, out2.written());

    var rand_builder = try Builder.init(gpa, std.testing.io);
    defer rand_builder.deinit();
    var empty_form = try rand_builder.finish();
    defer empty_form.deinit(gpa);
    try std.testing.expect(std.mem.endsWith(u8, empty_form.body, "--\r\n"));

    var v = try Builder.initWithBoundary(gpa, "b2");
    defer v.deinit();
    try std.testing.expectError(error.InvalidFieldName, v.addField("", "v"));
    try std.testing.expectError(error.InvalidFieldName, v.addField("bad\x07name", "v"));
    try std.testing.expectError(error.InvalidFilename, v.addFile("f", "bad\x1f.txt", "text/plain", "x"));
    try std.testing.expectError(error.InvalidHeaderValue, v.addFile("f", "a.txt", "", "x"));
    try std.testing.expectError(error.InvalidHeaderValue, v.addFile("f", "a.txt", "text/plain\r\nEvil: 1", "x"));
}

test "StreamWriter fail-closed I/O latch and Builder OOM atomicity" {
    const gpa = std.testing.allocator;

    // 1. StreamWriter latches failed state after underlying write failure, while validation errors do not.
    var tiny_buf: [16]u8 = undefined;
    var tiny_w = Writer.fixed(&tiny_buf);
    var sw = StreamWriter.init(&tiny_w, try Boundary.fromSlice("b1"));
    try std.testing.expectError(error.InvalidFieldName, sw.writeField("", "v"));
    try std.testing.expectError(error.WriteFailed, sw.writeField("k", "payload-exceeds-16-bytes"));
    try std.testing.expectError(error.WriteFailed, sw.finish());

    // 2. Builder.finish() OOM leaves builder open without duplicating the closing boundary.
    var b = try Builder.initWithBoundary(gpa, "oom-b");
    defer b.deinit();
    try b.addField("k", "v");

    var fa = std.testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    b.gpa = fa.allocator();
    try std.testing.expectError(error.OutOfMemory, b.finish());
    b.gpa = gpa;

    var form = try b.finish();
    defer form.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, form.body, "--oom-b--\r\n"));
}
