//! Deterministic in-memory `Transport` for testing `Client` and middleware
//! policies (redirects, decompression, retries, caching, circuit breakers,
//! error injection, and timeouts) without opening sockets.
//!
//! Coroutine-safe via an internal `zio.Mutex`. `ScriptedResponse` borrows its
//! `reason`, `headers`, and `body` slices for the lifetime of `MockTransport`.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

const zio = @import("zio");
const http = @import("../http.zig");
const h1 = @import("../h1.zig");
const Transport = @import("../Transport.zig");

const MockTransport = @This();

pub const ScriptedResponse = struct {
    status: http.Status = .ok,
    reason: []const u8 = "OK",
    headers: []const http.Header = &.{},
    body: []const u8 = "",
    /// Optional delay before returning response head (useful for timeout tests).
    delay: ?zio.Duration = null,
    /// Optional error returned immediately from `openExchange()` (records the request first).
    open_err: ?anyerror = null,
    /// Optional error returned from `receiveHead()` (after optional `delay`).
    head_err: ?anyerror = null,
    /// Optional error injected while reading the response body (reported via `unwrapReadError()`).
    read_err: ?anyerror = null,
    /// Number of body bytes delivered before injecting `read_err` (0 fails on first read).
    read_err_after_bytes: usize = 0,
};

pub const RecordedRequest = struct {
    method: http.Method,
    method_owned: bool = false,
    origin: http.Origin,
    target: []const u8,
    headers: http.Headers,
    body: []const u8,

    pub fn deinit(self: *RecordedRequest, gpa: Allocator) void {
        if (self.method_owned) gpa.free(self.method.raw);
        self.origin.deinitOwned(gpa);
        gpa.free(self.target);
        self.headers.deinit(gpa);
        gpa.free(self.body);
        self.* = undefined;
    }
};

gpa: Allocator,
mutex: zio.Mutex = .init,
scripted: std.ArrayList(ScriptedResponse) = .empty,
next_idx: usize = 0,
recorded: std.ArrayList(RecordedRequest) = .empty,

pub fn init(gpa: Allocator) MockTransport {
    return .{ .gpa = gpa };
}

pub fn deinit(self: *MockTransport) void {
    self.mutex.lockUncancelable();
    for (self.recorded.items) |*rec| rec.deinit(self.gpa);
    self.recorded.deinit(self.gpa);
    self.scripted.deinit(self.gpa);
    self.mutex.unlock();
    self.* = undefined;
}

pub fn pushResponse(self: *MockTransport, resp: ScriptedResponse) Allocator.Error!void {
    self.mutex.lockUncancelable();
    defer self.mutex.unlock();
    try self.scripted.append(self.gpa, resp);
}

/// Returns all recorded requests so far. Call after concurrent test tasks settle.
pub fn requests(self: *const MockTransport) []const RecordedRequest {
    return self.recorded.items;
}

/// Returns the number of scripted responses that have not yet been consumed.
pub fn remainingCount(self: *MockTransport) usize {
    self.mutex.lockUncancelable();
    defer self.mutex.unlock();
    return self.scripted.items.len -| self.next_idx;
}

/// Fails the test if any scripted response was left unconsumed.
pub fn expectDrained(self: *MockTransport) !void {
    try std.testing.expectEqual(@as(usize, 0), self.remainingCount());
}

/// Returns a `Transport` vtable handle bound to `self`'s address (must remain pinned).
pub fn transport(self: *MockTransport) Transport {
    return .{
        .ptr = self,
        .vtable = &.{
            .openExchange = openExchangeImpl,
        },
    };
}

fn openExchangeImpl(ptr: *anyopaque, req: Transport.ExchangeRequest) anyerror!Transport.Exchange {
    const self: *MockTransport = @ptrCast(@alignCast(ptr));

    // Pre-duplicate request fields outside the mutex so allocations do not stall waiters.
    var moved_to_recorded = false;
    // Canonicalize standard methods to static literals so `expectEqual(Method.GET, rec.method)` works;
    // dupe custom method strings so stack-allocated custom names never dangle.
    const std_method = http.Method.parse(req.method.raw);
    const method_owned = std_method == null;
    const method_copy: http.Method = std_method orelse .{ .raw = try self.gpa.dupe(u8, req.method.raw) };
    errdefer if (!moved_to_recorded and method_owned) self.gpa.free(method_copy.raw);

    var origin_copy = try req.origin.dupeOwned(self.gpa);
    errdefer if (!moved_to_recorded) origin_copy.deinitOwned(self.gpa);

    const target_copy = try self.gpa.dupe(u8, req.target);
    errdefer if (!moved_to_recorded) self.gpa.free(target_copy);

    var headers_copy = try http.Headers.initSlice(self.gpa, req.headers);
    errdefer if (!moved_to_recorded) headers_copy.deinit(self.gpa);

    const initial_body: []const u8 = switch (req.body) {
        .bytes => |b| try self.gpa.dupe(u8, b),
        else => try self.gpa.dupe(u8, ""),
    };
    errdefer if (!moved_to_recorded) self.gpa.free(initial_body);

    self.mutex.lockUncancelable();
    defer self.mutex.unlock();

    if (self.next_idx >= self.scripted.items.len) return error.MockNoMoreResponses;
    const spec = self.scripted.items[self.next_idx];

    const req_index = self.recorded.items.len;
    try self.recorded.append(self.gpa, .{
        .method = method_copy,
        .method_owned = method_owned,
        .origin = origin_copy,
        .target = target_copy,
        .headers = headers_copy,
        .body = initial_body,
    });
    moved_to_recorded = true;
    // Ownership moved into `self.recorded`; rollback if `MockExchange` creation fails.
    var committed = false;
    errdefer if (!committed) {
        var popped = self.recorded.pop().?;
        popped.deinit(self.gpa);
    };

    if (spec.open_err) |err| {
        self.next_idx += 1;
        committed = true;
        return err;
    }

    const ex = try self.gpa.create(MockExchange);
    ex.* = .{
        .mock = self,
        .req_index = req_index,
        .method = method_copy,
        .spec = spec,
        .response_header_timeout = req.response_header_timeout,
        .body_capture = .init(self.gpa),
    };
    self.next_idx += 1;
    committed = true;
    return ex.handle();
}

const MockExchange = struct {
    mock: *MockTransport,
    req_index: usize,
    method: http.Method,
    spec: ScriptedResponse,
    response_header_timeout: zio.Timeout,
    body_capture: Writer.Allocating,
    head_received: bool = false,
    response_head: h1.ResponseHead = undefined,
    body_slice: []const u8 = "",
    body_pos: usize = 0,
    read_buf: [64]u8 = undefined,
    body_reader: Reader = undefined,
    read_err: ?anyerror = null,

    const vtable: Transport.Exchange.VTable = .{
        .writer = writerImpl,
        .unwrapWriteError = unwrapWriteErrorImpl,
        .receiveHead = receiveHeadImpl,
        .reader = readerImpl,
        .unwrapReadError = unwrapReadErrorImpl,
        .deinit = deinitImpl,
    };

    fn handle(self: *MockExchange) Transport.Exchange {
        return .{ .ptr = self, .vtable = &vtable };
    }

    fn writerImpl(ptr: *anyopaque) *Writer {
        const self: *MockExchange = @ptrCast(@alignCast(ptr));
        return &self.body_capture.writer;
    }

    fn unwrapWriteErrorImpl(_: *const anyopaque) ?anyerror {
        return null;
    }

    fn receiveHeadImpl(ptr: *anyopaque) anyerror!*const h1.ResponseHead {
        const self: *MockExchange = @ptrCast(@alignCast(ptr));
        if (self.head_received) return &self.response_head;

        const gpa = self.mock.gpa;

        // If the caller streamed body bytes via writer(), save them onto the recorded request.
        if (self.body_capture.written().len > 0) {
            const streamed = try self.body_capture.toOwnedSlice();
            self.mock.mutex.lockUncancelable();
            gpa.free(self.mock.recorded.items[self.req_index].body);
            self.mock.recorded.items[self.req_index].body = streamed;
            self.mock.mutex.unlock();
        }

        if (self.spec.delay) |d| {
            const SleepOp = struct {
                fn run(dur: zio.Duration) zio.Cancelable!void {
                    try zio.sleep(dur);
                }
            };
            try zio.withTimeout(self.response_header_timeout, SleepOp.run, .{d});
        }

        if (self.spec.head_err) |err| return err;

        const reason_copy = try gpa.dupe(u8, self.spec.reason);
        errdefer gpa.free(reason_copy);

        var headers = try http.Headers.initSlice(gpa, self.spec.headers);
        errdefer headers.deinit(gpa);

        const body_forbidden = self.method.forbidsResponseBody() or http.statusForbidsResponseBody(self.spec.status);
        const framing: h1.ResponseFraming = if (body_forbidden)
            .none
        else
            .{ .fixed = self.spec.body.len };

        self.response_head = .{
            .version = .@"HTTP/1.1",
            .status = self.spec.status,
            .reason = reason_copy,
            .headers = headers,
            .framing = framing,
            .keep_alive = true,
        };
        self.body_slice = if (body_forbidden) "" else self.spec.body;
        self.body_pos = 0;
        if (self.spec.read_err != null and !body_forbidden) {
            // Non-empty buffer required so callers using `peekGreedy`/`takeByte`/`takeDelimiter`
            // (e.g. `sse.Reader`, `Decompressor`) do not hit `std.Io.Reader` zero-buffer asserts.
            self.body_reader = .{
                .vtable = &.{ .stream = failingStreamImpl },
                .buffer = &self.read_buf,
                .seek = 0,
                .end = 0,
            };
        } else {
            self.body_reader = .fixed(self.body_slice);
        }
        self.head_received = true;
        return &self.response_head;
    }

    fn failingStreamImpl(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const self: *MockExchange = @fieldParentPtr("body_reader", r);
        const fail_at = @min(self.spec.read_err_after_bytes, self.body_slice.len);
        if (self.body_pos >= fail_at) {
            self.read_err = self.spec.read_err;
            return error.ReadFailed;
        }
        const avail = fail_at - self.body_pos;
        const n = @min(avail, limit.minInt(avail));
        if (n == 0) return 0;
        try w.writeAll(self.body_slice[self.body_pos..][0..n]);
        self.body_pos += n;
        return n;
    }

    fn readerImpl(ptr: *anyopaque) *Reader {
        const self: *MockExchange = @ptrCast(@alignCast(ptr));
        std.debug.assert(self.head_received);
        return &self.body_reader;
    }

    fn unwrapReadErrorImpl(ptr: *const anyopaque) ?anyerror {
        const self: *const MockExchange = @ptrCast(@alignCast(ptr));
        return self.read_err;
    }

    fn deinitImpl(ptr: *anyopaque) void {
        const self: *MockExchange = @ptrCast(@alignCast(ptr));
        const gpa = self.mock.gpa;
        self.body_capture.deinit();
        if (self.head_received) {
            self.response_head.deinit(gpa);
        }
        gpa.destroy(self);
    }
};

test "MockTransport supports open_err, head_err, partial read_err (including takeByte/peek), custom method, and concurrency" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    var mock: MockTransport = .init(gpa);
    defer mock.deinit();

    const origin: http.Origin = .initNet(.https, "mock.test", 443);

    try mock.pushResponse(.{ .open_err = error.ConnectionRefused });
    try mock.pushResponse(.{ .head_err = error.ConnectionResetByPeer });
    try mock.pushResponse(.{
        .body = "hello-world",
        .read_err = error.UnexpectedEof,
        .read_err_after_bytes = 5,
    });

    const t = mock.transport();

    // 1. open_err records request and fails immediately
    try std.testing.expectError(error.ConnectionRefused, t.openExchange(.{
        .method = .GET,
        .origin = origin,
        .target = "/open-fail",
    }));

    // 2. head_err fails in receiveHead
    {
        var ex = try t.openExchange(.{ .method = .GET, .origin = origin, .target = "/head-fail" });
        defer ex.deinit();
        try std.testing.expectError(error.ConnectionResetByPeer, ex.receiveHead());
    }

    // 3. read_err delivers prefix bytes via buffered peek/takeByte then reports unwrapReadError()
    {
        var ex = try t.openExchange(.{ .method = .GET, .origin = origin, .target = "/read-fail" });
        defer ex.deinit();
        _ = try ex.receiveHead();

        const r = ex.reader();
        try std.testing.expectEqual(@as(u8, 'h'), try r.takeByte());
        var rest: [4]u8 = undefined;
        try r.readSliceAll(&rest);
        try std.testing.expectEqualStrings("ello", &rest);

        try std.testing.expectError(error.ReadFailed, r.takeByte());
        try std.testing.expectEqual(@as(?anyerror, error.UnexpectedEof), ex.unwrapReadError());
    }

    // 4. Custom stack-allocated method name is owned safely in both RecordedRequest and MockExchange.
    {
        try mock.pushResponse(.{ .body = "purged" });
        var custom_buf = "PURGE".*;
        var ex = try t.openExchange(.{ .method = .custom(&custom_buf), .origin = origin, .target = "/cache" });
        defer ex.deinit();
        custom_buf = "HEAD\x00".*; // Overwrite caller buffer; MockExchange must still see "PURGE" (not "HEAD").
        const h = try ex.receiveHead();
        try std.testing.expectEqual(h1.ResponseFraming{ .fixed = 6 }, h.framing);
        try std.testing.expectEqualStrings("PURGE", mock.requests()[3].method.name());
    }

    try std.testing.expectEqual(@as(usize, 4), mock.requests().len);

    // 5. Concurrent exchanges via zio.Group (assert zero worker errors and drained script queue).
    for (0..4) |_| try mock.pushResponse(.{ .body = "ok" });
    const Worker = struct {
        ok: std.atomic.Value(u32) = .init(0),
        fn run(self: *@This(), tr: Transport, orig: http.Origin) void {
            var ex = tr.openExchange(.{ .method = .GET, .origin = orig, .target = "/c" }) catch return;
            defer ex.deinit();
            const h = ex.receiveHead() catch return;
            if (h.status == .ok) _ = self.ok.fetchAdd(1, .acq_rel);
        }
    };
    var st: Worker = .{};
    var grp: zio.Group = .init;
    for (0..4) |_| try grp.spawn(Worker.run, .{ &st, t, origin });
    try grp.wait();
    try std.testing.expectEqual(@as(u32, 4), st.ok.load(.acquire));
    try std.testing.expectEqual(@as(usize, 8), mock.requests().len);
    try mock.expectDrained();
}
