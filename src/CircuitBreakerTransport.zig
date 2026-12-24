//! Per-origin 3-state circuit breaker decorator implementing `kite.Transport`.
//!
//! Protects downstream services and caller coroutines from cascading failures:
//! - `closed`: normal traffic flows through; consecutive failures reaching
//!   `failure_threshold` trip the breaker to `open`.
//! - `open`: fast-fails immediately with `error.CircuitOpen` without dialing
//!   or consuming pool slots until `open_duration` elapses.
//! - `half_open`: permits at most `half_open_max_probes` concurrent probe
//!   requests; `success_threshold` consecutive successes restore `closed`,
//!   while any probe failure immediately re-opens the circuit.
//!
//! Invariants:
//! - `error.Canceled` (caller cancellation) and local client/config errors are
//!   never counted as upstream failures.
//! - Each state transition increments a per-origin `generation` so late or
//!   canceled probes from an earlier generation never corrupt current probe counts.
//! - Half-open probe slots are always released in `deinit()` even if a probe is
//!   dropped before `receiveHead()`.
//! - Bounded `max_origins` LRU eviction prefers `.closed` buckets over active
//!   `.open` breakers to prevent unbounded memory growth.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

const zio = @import("zio");
const http = @import("http.zig");
const h1 = @import("h1.zig");
const Transport = @import("Transport.zig");

const CircuitBreakerTransport = @This();

pub const State = enum {
    closed,
    open,
    half_open,
};

/// Optional observability callback invoked OUTSIDE the internal mutex whenever
/// an origin's circuit state transitions. Safe to query `cb.stateFor()` inside.
pub const StateChangeHook = struct {
    ctx: ?*anyopaque = null,
    on_change: *const fn (ctx: ?*anyopaque, origin: http.Origin, from: State, to: State) void,
};

pub const Config = struct {
    /// Consecutive failures required in `closed` state to trip the breaker open (0 disables tripping).
    failure_threshold: u32 = 5,
    /// Consecutive probe successes required in `half_open` state to return to `closed`.
    success_threshold: u32 = 1,
    /// Cooldown duration before an `open` circuit transitions to `half_open`.
    open_duration: zio.Duration = .fromSeconds(30),
    /// Maximum concurrent probe requests permitted while in `half_open` state.
    half_open_max_probes: u32 = 1,
    /// Treat `5xx` HTTP responses as upstream failures (in addition to transport errors).
    trip_on_5xx: bool = true,
    /// Treat `429 Too Many Requests` as an upstream failure.
    trip_on_429: bool = false,
    /// Hard cap on tracked Origin buckets (`0` = unlimited; LRU eviction prevents OOM on unbounded domains).
    max_origins: usize = 1024,
    /// Optional state-transition observability callback.
    on_state_change: ?StateChangeHook = null,
};

const ProbeToken = struct {
    is_probe: bool,
    generation: u64,
};

const Bucket = struct {
    origin: http.Origin,
    state: State = .closed,
    generation: u64 = 0,
    consecutive_failures: u32 = 0,
    half_open_successes: u32 = 0,
    in_flight_probes: u32 = 0,
    opened_at: zio.Timestamp = .{ .value = 0 },
    lru_node: std.DoublyLinkedList.Node = .{},
};

gpa: Allocator,
inner: Transport,
config: Config,
mutex: zio.Mutex = .init,
buckets: std.HashMapUnmanaged(http.Origin, *Bucket, http.Origin.HashContext, std.hash_map.default_max_load_percentage) = .empty,
lru: std.DoublyLinkedList = .{},
active_exchanges: std.atomic.Value(usize) = .init(0),

pub fn init(gpa: Allocator, inner: Transport, config: Config) CircuitBreakerTransport {
    return .{
        .gpa = gpa,
        .inner = inner,
        .config = config,
    };
}

/// Releases all tracked origin buckets. Callers must ensure all active exchanges
/// created through `transport()` have been deinited before calling `deinit()`.
pub fn deinit(self: *CircuitBreakerTransport) void {
    std.debug.assert(self.active_exchanges.load(.acquire) == 0);
    self.mutex.lockUncancelable();
    var it = self.buckets.valueIterator();
    while (it.next()) |bp| {
        const b = bp.*;
        var owned = b.origin;
        owned.deinitOwned(self.gpa);
        self.gpa.destroy(b);
    }
    self.buckets.deinit(self.gpa);
    self.lru = .{};
    self.mutex.unlock();
}

/// Returns a `Transport` vtable handle bound to `self`'s address; `self` must
/// remain pinned in memory while the returned handle is in use.
pub fn transport(self: *CircuitBreakerTransport) Transport {
    return .{
        .ptr = self,
        .vtable = &.{
            .openExchange = openExchangeImpl,
        },
    };
}

/// Returns the current circuit state for `origin` (defaults to `.closed` if unseen).
pub fn stateFor(self: *CircuitBreakerTransport, origin: http.Origin) State {
    self.mutex.lockUncancelable();
    defer self.mutex.unlock();
    const b = self.buckets.get(origin) orelse return .closed;
    if (b.state == .open) {
        const now = zio.Timestamp.now(.awake);
        if (now.toNanoseconds() -| b.opened_at.toNanoseconds() >= self.config.open_duration.toNanoseconds()) {
            return .half_open;
        }
    }
    return b.state;
}

/// Manually resets an origin's circuit back to `.closed`.
pub fn reset(self: *CircuitBreakerTransport, origin: http.Origin) void {
    var prev_state: ?State = null;
    var norm_buf: [http.Origin.max_host_len]u8 = undefined;
    var notify_origin = origin;
    {
        self.mutex.lockUncancelable();
        defer self.mutex.unlock();
        if (self.buckets.get(origin)) |b| {
            if (b.state != .closed) {
                prev_state = b.state;
                notify_origin = snapshotOrigin(b.origin, &norm_buf);
            }
            b.state = .closed;
            b.generation +%= 1;
            b.consecutive_failures = 0;
            b.half_open_successes = 0;
            b.in_flight_probes = 0;
        }
    }
    if (prev_state) |from| self.notifyTransition(notify_origin, from, .closed);
}

fn snapshotOrigin(origin: http.Origin, buf: *[http.Origin.max_host_len]u8) http.Origin {
    return switch (origin) {
        .net => |n| blk: {
            const len = @min(n.host.len, buf.len);
            for (n.host[0..len], 0..) |c, i| buf[i] = std.ascii.toLower(c);
            break :blk .{ .net = .{ .scheme = n.scheme, .host = buf[0..len], .port = n.port } };
        },
        .unix => |path| blk: {
            const len = @min(path.len, buf.len);
            @memcpy(buf[0..len], path[0..len]);
            break :blk .{ .unix = buf[0..len] };
        },
    };
}

fn notifyTransition(self: *const CircuitBreakerTransport, origin: http.Origin, from: State, to: State) void {
    if (from == to) return;
    if (self.config.on_state_change) |hook| {
        hook.on_change(hook.ctx, origin, from, to);
    }
}

fn openExchangeImpl(ptr: *anyopaque, req: Transport.ExchangeRequest) anyerror!Transport.Exchange {
    const self: *CircuitBreakerTransport = @ptrCast(@alignCast(ptr));

    const token = try self.beforeRequest(req.origin);

    const inner_ex = self.inner.openExchange(req) catch |err| {
        if (isUpstreamFailureError(err)) {
            self.recordFailure(req.origin, token);
        } else {
            self.releaseProbeOnly(req.origin, token);
        }
        return err;
    };

    const wrap = self.gpa.create(WrappedExchange) catch |err| {
        var ex_copy = inner_ex;
        ex_copy.deinit();
        self.releaseProbeOnly(req.origin, token);
        return err;
    };
    const origin_copy = req.origin.dupeOwned(self.gpa) catch |err| {
        var ex_copy = inner_ex;
        ex_copy.deinit();
        self.gpa.destroy(wrap);
        self.releaseProbeOnly(req.origin, token);
        return err;
    };

    wrap.* = .{
        .cb = self,
        .origin = origin_copy,
        .inner = inner_ex,
        .token = token,
    };
    _ = self.active_exchanges.fetchAdd(1, .acq_rel);
    return wrap.handle();
}

fn beforeRequest(self: *CircuitBreakerTransport, origin: http.Origin) !ProbeToken {
    var transitioned_to_half_open = false;
    var norm_buf: [http.Origin.max_host_len]u8 = undefined;
    var notify_origin = origin;
    const token: ProbeToken = blk: {
        self.mutex.lockUncancelable();
        defer self.mutex.unlock();

        const now = zio.Timestamp.now(.awake);
        const b = try self.getOrCreateBucketLocked(origin);

        switch (b.state) {
            .closed => break :blk .{ .is_probe = false, .generation = b.generation },
            .open => {
                if (now.toNanoseconds() -| b.opened_at.toNanoseconds() < self.config.open_duration.toNanoseconds()) {
                    return error.CircuitOpen;
                }
                // Cooldown elapsed: transition to half_open and claim 1 probe slot.
                b.state = .half_open;
                b.generation +%= 1;
                b.half_open_successes = 0;
                b.in_flight_probes = 1;
                transitioned_to_half_open = true;
                notify_origin = snapshotOrigin(b.origin, &norm_buf);
                break :blk .{ .is_probe = true, .generation = b.generation };
            },
            .half_open => {
                const max_probes = @max(self.config.half_open_max_probes, 1);
                if (b.in_flight_probes >= max_probes) {
                    return error.CircuitOpen;
                }
                b.in_flight_probes += 1;
                break :blk .{ .is_probe = true, .generation = b.generation };
            },
        }
    };
    if (transitioned_to_half_open) {
        self.notifyTransition(notify_origin, .open, .half_open);
    }
    return token;
}

fn recordSuccess(self: *CircuitBreakerTransport, origin: http.Origin, token: ProbeToken) void {
    var closed_from_half_open = false;
    var norm_buf: [http.Origin.max_host_len]u8 = undefined;
    var notify_origin = origin;
    {
        self.mutex.lockUncancelable();
        defer self.mutex.unlock();

        const b = self.buckets.get(origin) orelse return;
        const same_gen = b.generation == token.generation;
        const current_probe = token.is_probe and same_gen;
        if (current_probe and b.in_flight_probes > 0) b.in_flight_probes -= 1;

        switch (b.state) {
            .closed => {
                // Ignore stale responses from earlier generations (before reset or an open->closed cycle).
                if (same_gen) {
                    b.consecutive_failures = 0;
                }
            },
            .half_open => {
                if (current_probe) {
                    b.half_open_successes += 1;
                    const needed = @max(self.config.success_threshold, 1);
                    if (b.half_open_successes >= needed) {
                        b.state = .closed;
                        b.generation +%= 1;
                        b.consecutive_failures = 0;
                        b.half_open_successes = 0;
                        b.in_flight_probes = 0;
                        closed_from_half_open = true;
                        notify_origin = snapshotOrigin(b.origin, &norm_buf);
                    }
                }
            },
            .open => {},
        }
    }
    if (closed_from_half_open) {
        self.notifyTransition(notify_origin, .half_open, .closed);
    }
}

fn recordFailure(self: *CircuitBreakerTransport, origin: http.Origin, token: ProbeToken) void {
    var opened_from: ?State = null;
    var norm_buf: [http.Origin.max_host_len]u8 = undefined;
    var notify_origin = origin;
    {
        self.mutex.lockUncancelable();
        defer self.mutex.unlock();

        const b = self.buckets.get(origin) orelse return;
        const same_gen = b.generation == token.generation;
        const current_probe = token.is_probe and same_gen;
        if (current_probe and b.in_flight_probes > 0) b.in_flight_probes -= 1;

        const now = zio.Timestamp.now(.awake);
        switch (b.state) {
            .closed => {
                if (!same_gen) return;
                b.consecutive_failures +|= 1;
                if (self.config.failure_threshold > 0 and b.consecutive_failures >= self.config.failure_threshold) {
                    b.state = .open;
                    b.generation +%= 1;
                    b.opened_at = now;
                    b.half_open_successes = 0;
                    b.in_flight_probes = 0;
                    opened_from = .closed;
                    notify_origin = snapshotOrigin(b.origin, &norm_buf);
                }
            },
            .half_open => {
                if (current_probe) {
                    b.state = .open;
                    b.generation +%= 1;
                    b.opened_at = now;
                    b.half_open_successes = 0;
                    b.in_flight_probes = 0;
                    opened_from = .half_open;
                    notify_origin = snapshotOrigin(b.origin, &norm_buf);
                }
            },
            .open => {},
        }
    }
    if (opened_from) |from| {
        self.notifyTransition(notify_origin, from, .open);
    }
}

fn releaseProbeOnly(self: *CircuitBreakerTransport, origin: http.Origin, token: ProbeToken) void {
    if (!token.is_probe) return;
    self.mutex.lockUncancelable();
    defer self.mutex.unlock();
    if (self.buckets.get(origin)) |b| {
        if (b.generation == token.generation and b.in_flight_probes > 0) {
            b.in_flight_probes -= 1;
        }
    }
}

fn recordBodyFailure(self: *CircuitBreakerTransport, origin: http.Origin, token: ProbeToken) void {
    var opened_from: ?State = null;
    var norm_buf: [http.Origin.max_host_len]u8 = undefined;
    var notify_origin = origin;
    {
        self.mutex.lockUncancelable();
        defer self.mutex.unlock();

        const b = self.buckets.get(origin) orelse return;
        const same_gen = b.generation == token.generation;
        if (!same_gen) return;

        const now = zio.Timestamp.now(.awake);
        switch (b.state) {
            .closed => {
                b.consecutive_failures +|= 1;
                if (self.config.failure_threshold > 0 and b.consecutive_failures >= self.config.failure_threshold) {
                    b.state = .open;
                    b.generation +%= 1;
                    b.opened_at = now;
                    b.half_open_successes = 0;
                    b.in_flight_probes = 0;
                    opened_from = .closed;
                    notify_origin = snapshotOrigin(b.origin, &norm_buf);
                }
            },
            .half_open => {
                if (token.is_probe) {
                    b.state = .open;
                    b.generation +%= 1;
                    b.opened_at = now;
                    b.half_open_successes = 0;
                    b.in_flight_probes = 0;
                    opened_from = .half_open;
                    notify_origin = snapshotOrigin(b.origin, &norm_buf);
                }
            },
            .open => {},
        }
    }
    if (opened_from) |from| self.notifyTransition(notify_origin, from, .open);
}

fn isUpstreamFailureError(err: anyerror) bool {
    return !Transport.isLocalClientError(err);
}

fn isFailureStatus(self: *const CircuitBreakerTransport, status: http.Status) bool {
    const code = http.statusCode(status);
    if (self.config.trip_on_5xx and code >= 500 and code <= 599) return true;
    if (self.config.trip_on_429 and code == 429) return true;
    return false;
}

fn getOrCreateBucketLocked(self: *CircuitBreakerTransport, origin: http.Origin) Allocator.Error!*Bucket {
    if (self.buckets.get(origin)) |existing| {
        self.lru.remove(&existing.lru_node);
        self.lru.append(&existing.lru_node);
        return existing;
    }

    // Evict oldest `.closed` bucket first so high-cardinality healthy domains
    // cannot push out an active `.open` circuit breaker; fall back to any non-probing bucket.
    if (self.config.max_origins > 0 and self.buckets.count() >= self.config.max_origins) {
        var victim: ?*Bucket = null;
        var cursor = self.lru.first;
        while (cursor) |node| {
            const candidate: *Bucket = @fieldParentPtr("lru_node", node);
            if (candidate.in_flight_probes == 0) {
                if (candidate.state == .closed) {
                    victim = candidate;
                    break;
                }
                if (victim == null) victim = candidate;
            }
            cursor = node.next;
        }
        if (victim) |v| {
            self.lru.remove(&v.lru_node);
            _ = self.buckets.remove(v.origin);
            var owned = v.origin;
            owned.deinitOwned(self.gpa);
            self.gpa.destroy(v);
        }
    }

    const owned_origin = try origin.dupeOwned(self.gpa);
    errdefer {
        var o = owned_origin;
        o.deinitOwned(self.gpa);
    }

    const b = try self.gpa.create(Bucket);
    errdefer self.gpa.destroy(b);
    b.* = .{ .origin = owned_origin };

    try self.buckets.put(self.gpa, b.origin, b);
    self.lru.append(&b.lru_node);
    return b;
}

const WrappedExchange = struct {
    const HeadOutcome = enum { pending, succeeded, failed };

    cb: *CircuitBreakerTransport,
    origin: http.Origin,
    inner: Transport.Exchange,
    token: ProbeToken,
    head_outcome: HeadOutcome = .pending,

    fn handle(self: *WrappedExchange) Transport.Exchange {
        return .{
            .ptr = self,
            .vtable = &.{
                .writer = writerImpl,
                .unwrapWriteError = unwrapWriteErrorImpl,
                .receiveHead = receiveHeadImpl,
                .reader = readerImpl,
                .unwrapReadError = unwrapReadErrorImpl,
                .deinit = deinitImpl,
            },
        };
    }

    fn writerImpl(ptr: *anyopaque) *Writer {
        const self: *WrappedExchange = @ptrCast(@alignCast(ptr));
        return self.inner.writer();
    }

    fn unwrapWriteErrorImpl(ptr: *const anyopaque) ?anyerror {
        const self: *const WrappedExchange = @ptrCast(@alignCast(ptr));
        return self.inner.unwrapWriteError();
    }

    fn receiveHeadImpl(ptr: *anyopaque) anyerror!*const h1.ResponseHead {
        const self: *WrappedExchange = @ptrCast(@alignCast(ptr));
        const head = self.inner.receiveHead() catch |err| {
            if (self.head_outcome == .pending) {
                self.head_outcome = .failed;
                if (isUpstreamFailureError(err)) {
                    self.cb.recordFailure(self.origin, self.token);
                } else {
                    self.cb.releaseProbeOnly(self.origin, self.token);
                }
            }
            return err;
        };

        if (self.head_outcome == .pending) {
            if (self.cb.isFailureStatus(head.status)) {
                self.head_outcome = .failed;
                self.cb.recordFailure(self.origin, self.token);
            } else {
                self.head_outcome = .succeeded;
                self.cb.recordSuccess(self.origin, self.token);
            }
        }
        return head;
    }

    fn readerImpl(ptr: *anyopaque) *Reader {
        const self: *WrappedExchange = @ptrCast(@alignCast(ptr));
        return self.inner.reader();
    }

    fn unwrapReadErrorImpl(ptr: *const anyopaque) ?anyerror {
        const self: *const WrappedExchange = @ptrCast(@alignCast(ptr));
        return self.inner.unwrapReadError();
    }

    fn deinitImpl(ptr: *anyopaque) void {
        const self: *WrappedExchange = @ptrCast(@alignCast(ptr));
        switch (self.head_outcome) {
            .pending => {
                self.head_outcome = .failed;
                // Dropped before receiveHead() (e.g. caller abort/cancel): release probe slot safely.
                self.cb.releaseProbeOnly(self.origin, self.token);
            },
            .succeeded => {
                if (self.inner.unwrapReadError()) |read_err| {
                    // Mid-body transport failure after a 2xx head counts as an upstream failure.
                    if (isUpstreamFailureError(read_err)) {
                        self.cb.recordBodyFailure(self.origin, self.token);
                    }
                }
            },
            .failed => {},
        }
        self.inner.deinit();
        var o = self.origin;
        o.deinitOwned(self.cb.gpa);
        const cb = self.cb;
        cb.gpa.destroy(self);
        _ = cb.active_exchanges.fetchSub(1, .acq_rel);
    }
};

// ===========================================================================
// Tests
// ===========================================================================

const MockTransport = @import("testing/MockTransport.zig");
const RetryTransport = @import("RetryTransport.zig");
const Client = @import("Client.zig");

test "CircuitBreakerTransport transitions Closed -> Open -> HalfOpen -> Closed with Origin isolation" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    var mock: MockTransport = .init(gpa);
    defer mock.deinit();

    try mock.pushResponse(.{ .status = .service_unavailable, .body = "down1" });
    try mock.pushResponse(.{ .status = .service_unavailable, .body = "down2" });
    try mock.pushResponse(.{ .status = .ok, .body = "b-ok" });
    try mock.pushResponse(.{ .status = .ok, .body = "a-recovered" });
    try mock.pushResponse(.{ .status = .ok, .body = "a-normal" });

    var cb = CircuitBreakerTransport.init(gpa, mock.transport(), .{
        .failure_threshold = 2,
        .success_threshold = 1,
        .open_duration = .fromMilliseconds(25),
        .half_open_max_probes = 1,
    });
    defer cb.deinit();

    var client = Client.initWithTransport(gpa, rt.io(), cb.transport(), .{});
    defer client.deinit();

    const origin_a: http.Origin = .initNet(.http, "a.example", 80);
    const origin_b: http.Origin = .initNet(.http, "b.example", 80);

    // 2 failures on Origin A -> Open
    {
        var r1 = try client.get("http://a.example/1");
        defer r1.deinit();
        try std.testing.expectEqual(http.Status.service_unavailable, r1.status);
        try std.testing.expectEqual(State.closed, cb.stateFor(origin_a));

        var r2 = try client.get("http://a.example/2");
        defer r2.deinit();
        try std.testing.expectEqual(http.Status.service_unavailable, r2.status);
        try std.testing.expectEqual(State.open, cb.stateFor(origin_a));
    }

    // Immediate call to Origin A fast-fails WITHOUT calling inner transport
    try std.testing.expectError(error.CircuitOpen, client.get("http://a.example/3"));
    try std.testing.expectEqual(@as(usize, 2), mock.requests().len);

    // Origin B is completely isolated and unaffected
    {
        var rb = try client.get("http://b.example/ok");
        defer rb.deinit();
        try std.testing.expectEqualStrings("b-ok", rb.body);
        try std.testing.expectEqual(State.closed, cb.stateFor(origin_b));
    }

    // After open_duration, state becomes half_open; probe succeeds -> closed
    try zio.sleep(.fromMilliseconds(35));
    try std.testing.expectEqual(State.half_open, cb.stateFor(origin_a));

    {
        var r3 = try client.get("http://a.example/probe");
        defer r3.deinit();
        try std.testing.expectEqualStrings("a-recovered", r3.body);
        try std.testing.expectEqual(State.closed, cb.stateFor(origin_a));

        var r4 = try client.get("http://a.example/after");
        defer r4.deinit();
        try std.testing.expectEqualStrings("a-normal", r4.body);
    }
}

test "CircuitBreakerTransport half_open caps concurrent probes, isolates generations on reset, and re-opens on failure" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    var mock: MockTransport = .init(gpa);
    defer mock.deinit();

    try mock.pushResponse(.{ .status = .bad_gateway }); // trip open
    try mock.pushResponse(.{ .status = .service_unavailable }); // probe 1 fails -> re-open
    try mock.pushResponse(.{ .status = .ok }); // probe 2 (aborted before receiveHead)
    try mock.pushResponse(.{ .status = .ok }); // probe 3 (1/2)
    try mock.pushResponse(.{ .status = .ok }); // probe 4 (2/2 -> closed)

    var cb = CircuitBreakerTransport.init(gpa, mock.transport(), .{
        .failure_threshold = 1,
        .success_threshold = 2,
        .open_duration = .fromMilliseconds(15),
        .half_open_max_probes = 2,
    });
    defer cb.deinit();

    const origin: http.Origin = .initNet(.http, "svc.local", 80);
    const t = cb.transport();

    // 1. Trip open
    {
        var ex = try t.openExchange(.{ .method = .GET, .origin = origin, .target = "/" });
        defer ex.deinit();
        _ = try ex.receiveHead();
        try std.testing.expectEqual(State.open, cb.stateFor(origin));
    }

    // 2. Cooldown -> half_open probe fails -> immediately re-opens!
    try zio.sleep(.fromMilliseconds(25));
    {
        var ex = try t.openExchange(.{ .method = .GET, .origin = origin, .target = "/fail-probe" });
        defer ex.deinit();
        _ = try ex.receiveHead();
        try std.testing.expectEqual(State.open, cb.stateFor(origin));
    }

    // 3. Cooldown -> 2 concurrent probes; p1 succeeds (1/2) while p2 is dropped before receiveHead.
    try zio.sleep(.fromMilliseconds(25));
    {
        var p1 = try t.openExchange(.{ .method = .GET, .origin = origin, .target = "/p1" });
        defer p1.deinit();
        var p2 = try t.openExchange(.{ .method = .GET, .origin = origin, .target = "/p2" });
        defer p2.deinit();
        try std.testing.expectError(
            error.CircuitOpen,
            t.openExchange(.{ .method = .GET, .origin = origin, .target = "/p3-blocked" }),
        );
        _ = try p1.receiveHead();
        try std.testing.expectEqual(State.half_open, cb.stateFor(origin));
    }

    // p2 was dropped without receiveHead -> slot released, 1 success recorded -> one more closes circuit.
    {
        var p4 = try t.openExchange(.{ .method = .GET, .origin = origin, .target = "/p4" });
        defer p4.deinit();
        _ = try p4.receiveHead();
        try std.testing.expectEqual(State.closed, cb.stateFor(origin));
    }

    // 4. Cross-generation safety: reset() while a probe is open, re-trip, ensure old probe deinit does not decrement new generation.
    try mock.pushResponse(.{ .status = .service_unavailable }); // trip open
    try mock.pushResponse(.{ .status = .ok }); // stale probe from gen N
    try mock.pushResponse(.{ .status = .service_unavailable }); // re-trip open
    try mock.pushResponse(.{ .status = .ok, .body = "live1" }); // active probe 1
    try mock.pushResponse(.{ .status = .ok, .body = "live2" }); // active probe 2
    {
        var ex = try t.openExchange(.{ .method = .GET, .origin = origin, .target = "/trip1" });
        _ = try ex.receiveHead();
        ex.deinit();
        try zio.sleep(.fromMilliseconds(25));

        var stale_probe = try t.openExchange(.{ .method = .GET, .origin = origin, .target = "/stale" });
        var stale_dropped = false;
        defer if (!stale_dropped) stale_probe.deinit();
        cb.reset(origin);
        try std.testing.expectEqual(State.closed, cb.stateFor(origin));

        var ex2 = try t.openExchange(.{ .method = .GET, .origin = origin, .target = "/trip2" });
        _ = try ex2.receiveHead();
        ex2.deinit();
        try zio.sleep(.fromMilliseconds(25));

        var live_probe = try t.openExchange(.{ .method = .GET, .origin = origin, .target = "/live" });
        defer live_probe.deinit();
        var live_probe2 = try t.openExchange(.{ .method = .GET, .origin = origin, .target = "/live2" });
        defer live_probe2.deinit();
        // Dropping `stale_probe` must NOT decrement `in_flight_probes` (still at cap 2 -> CircuitOpen).
        stale_probe.deinit();
        stale_dropped = true;
        try std.testing.expectError(
            error.CircuitOpen,
            t.openExchange(.{ .method = .GET, .origin = origin, .target = "/over-cap" }),
        );
        try std.testing.expectEqual(State.half_open, cb.stateFor(origin));
    }
}

test "CircuitBreakerTransport StateChangeHook fires lock-free and RetryTransport does not retry CircuitOpen" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    var mock: MockTransport = .init(gpa);
    defer mock.deinit();
    try mock.pushResponse(.{ .status = .service_unavailable });
    try mock.pushResponse(.{ .status = .ok, .body = "ok" });

    const Recorder = struct {
        cb: ?*CircuitBreakerTransport = null,
        transitions: [8]struct { from: State, to: State } = undefined,
        count: usize = 0,

        fn onChange(ctx: ?*anyopaque, origin: http.Origin, from: State, to: State) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            // Prove callback runs outside mutex (re-entrant `stateFor` must not deadlock!)
            _ = self.cb.?.stateFor(origin);
            if (self.count < self.transitions.len) {
                self.transitions[self.count] = .{ .from = from, .to = to };
                self.count += 1;
            }
        }
    };

    var rec: Recorder = .{};
    var cb = CircuitBreakerTransport.init(gpa, mock.transport(), .{
        .failure_threshold = 1,
        .open_duration = .fromMilliseconds(15),
        .on_state_change = .{ .ctx = &rec, .on_change = Recorder.onChange },
    });
    defer cb.deinit();
    rec.cb = &cb;

    var retry = RetryTransport.init(cb.transport(), .{
        .max_retries = 3,
        .initial_backoff = .fromMilliseconds(1),
    });

    var client = Client.initWithTransport(gpa, rt.io(), retry.transport(), .{});
    defer client.deinit();

    try std.testing.expectError(error.CircuitOpen, client.get("http://flaky.local/api"));
    try std.testing.expectEqual(@as(usize, 1), mock.requests().len);

    try zio.sleep(.fromMilliseconds(25));
    var ok_res = try client.get("http://flaky.local/api");
    defer ok_res.deinit();
    try std.testing.expectEqualStrings("ok", ok_res.body);

    try std.testing.expectEqual(@as(usize, 3), rec.count);
    try std.testing.expectEqual(State.closed, rec.transitions[0].from);
    try std.testing.expectEqual(State.open, rec.transitions[0].to);
    try std.testing.expectEqual(State.open, rec.transitions[1].from);
    try std.testing.expectEqual(State.half_open, rec.transitions[1].to);
    try std.testing.expectEqual(State.half_open, rec.transitions[2].from);
    try std.testing.expectEqual(State.closed, rec.transitions[2].to);
}

test "CircuitBreakerTransport ignores local/canceled errors, trips on 429 & receiveHead error, and prefers closed LRU eviction" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    var mock: MockTransport = .init(gpa);
    defer mock.deinit();

    var cb = CircuitBreakerTransport.init(gpa, mock.transport(), .{
        .failure_threshold = 1,
        .trip_on_429 = true,
        .max_origins = 2,
    });
    defer cb.deinit();

    const t = cb.transport();
    const o1: http.Origin = .initNet(.http, "one.example", 80);
    const o2: http.Origin = .initNet(.http, "two.example", 80);
    const o3: http.Origin = .initNet(.http, "three.example", 80);

    // Local errors & Canceled do NOT trip breaker
    const local_errors = [_]anyerror{
        error.InvalidHeaderName,
        error.AddressBlocked,
        error.OutOfMemory,
        error.PoolClosed,
        error.Canceled,
        error.InvalidProxyUrl,
    };
    for (local_errors) |e| {
        try mock.pushResponse(.{ .open_err = e });
        try std.testing.expectError(e, t.openExchange(.{ .method = .GET, .origin = o1, .target = "/" }));
        try std.testing.expectEqual(State.closed, cb.stateFor(o1));
    }

    // receiveHead Canceled does NOT trip breaker, whereas receiveHead ConnectionResetByPeer DOES
    try mock.pushResponse(.{ .head_err = error.Canceled });
    try mock.pushResponse(.{ .head_err = error.ConnectionResetByPeer });
    {
        var ex = try t.openExchange(.{ .method = .GET, .origin = o1, .target = "/" });
        defer ex.deinit();
        try std.testing.expectError(error.Canceled, ex.receiveHead());
        try std.testing.expectEqual(State.closed, cb.stateFor(o1));
    }
    {
        var ex = try t.openExchange(.{ .method = .GET, .origin = o1, .target = "/" });
        defer ex.deinit();
        try std.testing.expectError(error.ConnectionResetByPeer, ex.receiveHead());
        try std.testing.expectEqual(State.open, cb.stateFor(o1));
    }

    // o2 stays closed; adding o3 with max_origins=2 evicts closed o2 instead of open o1!
    try mock.pushResponse(.{ .status = .ok });
    try mock.pushResponse(.{ .status = .too_many_requests });
    {
        var ex2 = try t.openExchange(.{ .method = .GET, .origin = o2, .target = "/" });
        defer ex2.deinit();
        _ = try ex2.receiveHead();
        try std.testing.expectEqual(State.closed, cb.stateFor(o2));
    }
    {
        var ex3 = try t.openExchange(.{ .method = .GET, .origin = o3, .target = "/" });
        defer ex3.deinit();
        _ = try ex3.receiveHead();
        try std.testing.expectEqual(State.open, cb.stateFor(o3)); // trip_on_429
    }
    // o1 is STILL open despite being older than o2!
    try std.testing.expectEqual(State.open, cb.stateFor(o1));
}

test "CircuitBreakerTransport isolates cross-generation closed failures and trips on mid-body read error" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    var mock: MockTransport = .init(gpa);
    defer mock.deinit();
    try mock.pushResponse(.{ .status = .service_unavailable });
    try mock.pushResponse(.{
        .status = .ok,
        .body = "partial-body",
        .read_err = error.ConnectionResetByPeer,
        .read_err_after_bytes = 4,
    });

    var cb = CircuitBreakerTransport.init(gpa, mock.transport(), .{
        .failure_threshold = 1,
        .half_open_max_probes = 0, // clamped to 1, never deadlocks
    });
    defer cb.deinit();

    const origin: http.Origin = .initNet(.http, "gen.example", 80);
    const t = cb.transport();

    // 1. A slow non-probe exchange started BEFORE reset() must not trip the new closed generation.
    var old_ex = try t.openExchange(.{ .method = .GET, .origin = origin, .target = "/old" });
    cb.reset(origin);
    _ = try old_ex.receiveHead();
    old_ex.deinit();
    try std.testing.expectEqual(State.closed, cb.stateFor(origin));

    // 2. A 200 OK whose body fails mid-stream with ConnectionResetByPeer trips the breaker on deinit.
    {
        var ex = try t.openExchange(.{ .method = .GET, .origin = origin, .target = "/stream" });
        defer ex.deinit();
        _ = try ex.receiveHead();
        var buf: [16]u8 = undefined;
        try std.testing.expectError(error.ReadFailed, ex.reader().readSliceAll(&buf));
    }
    try std.testing.expectEqual(State.open, cb.stateFor(origin));

    // 3. Stale mid-body read error started before reset() must not trip the new closed generation.
    cb.reset(origin);
    try mock.pushResponse(.{
        .status = .ok,
        .body = "partial-stale",
        .read_err = error.ConnectionResetByPeer,
        .read_err_after_bytes = 2,
    });
    {
        var stale_body = try t.openExchange(.{ .method = .GET, .origin = origin, .target = "/stale-body" });
        _ = try stale_body.receiveHead();
        cb.reset(origin);
        var buf: [16]u8 = undefined;
        try std.testing.expectError(error.ReadFailed, stale_body.reader().readSliceAll(&buf));
        stale_body.deinit();
    }
    try std.testing.expectEqual(State.closed, cb.stateFor(origin));

    // 4. A 503 head whose body ALSO fails mid-stream counts only ONCE (does not double-trip threshold=2).
    var cb2 = CircuitBreakerTransport.init(gpa, mock.transport(), .{ .failure_threshold = 2 });
    defer cb2.deinit();
    try mock.pushResponse(.{
        .status = .service_unavailable,
        .body = "err-body",
        .read_err = error.ConnectionResetByPeer,
        .read_err_after_bytes = 2,
    });
    {
        var ex = try cb2.transport().openExchange(.{ .method = .GET, .origin = origin, .target = "/503-rst" });
        defer ex.deinit();
        _ = try ex.receiveHead();
        var buf: [16]u8 = undefined;
        try std.testing.expectError(error.ReadFailed, ex.reader().readSliceAll(&buf));
    }
    try std.testing.expectEqual(State.closed, cb2.stateFor(origin));
}
