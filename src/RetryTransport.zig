//! Configurable retry decorator implementing `kite.Transport`.
//!
//! Wraps any `Transport` (such as `Pool.transport()`, `CircuitBreakerTransport.transport()`,
//! or `MockTransport.transport()`) without modifying `Client`. Enforces strict
//! idempotency and rewindable-body guards by default, honors `Retry-After`
//! (RFC 9110 §10.2.3), applies bounded exponential backoff with equal jitter,
//! and releases pooled connections BEFORE sleeping.

const std = @import("std");

const zio = @import("zio");
const http = @import("http.zig");
const Transport = @import("Transport.zig");

const RetryTransport = @This();

const drain_limit: usize = 4 * 1024;
const retry_drain_timeout: zio.Duration = .fromSeconds(1);

pub const default_retry_statuses = [_]http.Status{
    .request_timeout, // 408
    .too_many_requests, // 429
    .bad_gateway, // 502
    .service_unavailable, // 503
    .gateway_timeout, // 504
};

/// Coroutine-safe token-bucket retry budget that prevents retry storms during
/// downstream outages (inspired by Envoy/Linkerd retry budgets).
///
/// Every primary request reaching upstream deposits `deposit_per_request` tokens,
/// and elapsed time refills `min_retries_per_sec * withdraw_per_retry` tokens/sec
/// for low-QPS traffic. Every retry consumes `withdraw_per_retry` tokens; once
/// below that threshold, retries are shed immediately instead of amplifying load.
///
/// With defaults (`deposit = 2`, `withdraw = 10`), sustained retries are bounded
/// to 20% of primary traffic plus a `min_retries_per_sec` floor.
pub const RetryBudget = struct {
    pub const Options = struct {
        capacity: u64 = 1000,
        deposit_per_request: u64 = 2,
        withdraw_per_retry: u64 = 10,
        min_retries_per_sec: u64 = 10,
    };

    mutex: zio.Mutex = .init,
    opts: Options,
    tokens: u64,
    last_refill: zio.Timestamp,

    pub fn init(opts: Options) RetryBudget {
        return .{
            .opts = opts,
            .tokens = opts.capacity,
            .last_refill = zio.Timestamp.now(.awake),
        };
    }

    /// Deposits tokens for a primary (non-retry) request attempt.
    pub fn recordRequest(self: *RetryBudget) void {
        self.mutex.lockUncancelable();
        defer self.mutex.unlock();
        self.refillLocked();
        self.tokens = @min(self.opts.capacity, self.tokens +| self.opts.deposit_per_request);
    }

    /// Attempts to withdraw tokens for a retry; returns `false` if budget is exhausted.
    pub fn tryConsumeRetry(self: *RetryBudget) bool {
        self.mutex.lockUncancelable();
        defer self.mutex.unlock();
        self.refillLocked();
        if (self.opts.withdraw_per_retry == 0) return true;
        if (self.tokens < self.opts.withdraw_per_retry) return false;
        self.tokens -= self.opts.withdraw_per_retry;
        return true;
    }

    /// Refunds a previously withdrawn retry token (e.g. when backoff sleep is canceled).
    pub fn refundRetry(self: *RetryBudget) void {
        self.mutex.lockUncancelable();
        defer self.mutex.unlock();
        self.tokens = @min(self.opts.capacity, self.tokens +| self.opts.withdraw_per_retry);
    }

    /// Returns the current available token count after time-based refill.
    pub fn availableTokens(self: *RetryBudget) u64 {
        self.mutex.lockUncancelable();
        defer self.mutex.unlock();
        self.refillLocked();
        return self.tokens;
    }

    fn refillLocked(self: *RetryBudget) void {
        const now = zio.Timestamp.now(.awake);
        const tokens_per_sec: u128 = @as(u128, self.opts.min_retries_per_sec) *| @as(u128, self.opts.withdraw_per_retry);
        if (tokens_per_sec == 0 or self.tokens >= self.opts.capacity) {
            self.last_refill = now;
            return;
        }
        const elapsed_ns: u128 = now.toNanoseconds() -| self.last_refill.toNanoseconds();
        const added = (elapsed_ns *| tokens_per_sec) / std.time.ns_per_s;
        if (added > 0) {
            // Advance `last_refill` only by the exact time spent producing whole tokens
            // so sub-token fractional remainder is preserved across frequent calls.
            const consumed_ns: u64 = @intCast(@min((added *| std.time.ns_per_s) / tokens_per_sec, elapsed_ns));
            self.last_refill = .fromNanoseconds(self.last_refill.toNanoseconds() +| consumed_ns);
            const added_u64: u64 = @intCast(@min(added, std.math.maxInt(u64)));
            self.tokens = @min(self.opts.capacity, self.tokens +| added_u64);
            if (self.tokens >= self.opts.capacity) {
                self.last_refill = now;
            }
        }
    }
};

pub const Config = struct {
    /// Maximum retry attempts after the initial attempt (0 disables retries).
    max_retries: u8 = 3,
    /// Initial backoff duration for attempt 0 (doubles each attempt).
    initial_backoff: zio.Duration = .fromMilliseconds(100),
    /// Hard ceiling for both exponential backoff and server-supplied `Retry-After`.
    max_backoff: zio.Duration = .fromSeconds(10),
    /// When true, only idempotent methods (GET/HEAD/OPTIONS/TRACE/QUERY/PUT/DELETE)
    /// are retried. Non-rewindable streaming bodies are never retried regardless.
    only_idempotent: bool = true,
    /// Honor server `Retry-After` headers (delay-seconds or HTTP-date).
    respect_retry_after: bool = true,
    /// HTTP status codes eligible for retry.
    retry_statuses: []const http.Status = &default_retry_statuses,
    /// Optional shared retry budget to shed retries during backend outages.
    budget: ?*RetryBudget = null,
};

inner: Transport,
config: Config,

pub fn init(inner: Transport, config: Config) RetryTransport {
    return .{
        .inner = inner,
        .config = config,
    };
}

/// Returns a `Transport` vtable handle bound to `self`'s address; `self` must
/// remain pinned in memory while the returned handle is in use.
pub fn transport(self: *RetryTransport) Transport {
    return .{
        .ptr = self,
        .vtable = &.{
            .openExchange = openExchangeImpl,
        },
    };
}

fn openExchangeImpl(ptr: *anyopaque, req: Transport.ExchangeRequest) anyerror!Transport.Exchange {
    const self: *RetryTransport = @ptrCast(@alignCast(ptr));

    const eligible = self.config.max_retries > 0 and
        req.body.isRewindable() and
        (!self.config.only_idempotent or req.method.isIdempotent());

    if (!eligible) {
        const ex = self.inner.openExchange(req) catch |err| {
            if (shouldDepositBudget(err)) {
                if (self.config.budget) |b| b.recordRequest();
            }
            return err;
        };
        if (self.config.budget) |b| b.recordRequest();
        return ex;
    }

    var recorded_primary = false;
    var attempt: u8 = 0;
    while (true) {
        var ex = self.inner.openExchange(req) catch |err| {
            if (Transport.isLocalClientError(err) and attempt > 0) {
                // Previous retry attempt withdrew a token before hitting a local error (e.g. CircuitOpen).
                if (self.config.budget) |b| b.refundRetry();
            }
            if (!recorded_primary and shouldDepositBudget(err)) {
                if (self.config.budget) |b| b.recordRequest();
                recorded_primary = true;
            }
            if (attempt < self.config.max_retries and isRetryableError(err) and self.allowRetry()) {
                try self.sleepBackoff(attempt, null);
                attempt += 1;
                continue;
            }
            return err;
        };
        if (!recorded_primary) {
            if (self.config.budget) |b| b.recordRequest();
            recorded_primary = true;
        }

        // Eagerly call `receiveHead()` inside `openExchange()` so retries happen without
        // allocating a wrapper Exchange (relies on `Exchange.receiveHead()` being idempotent).
        const head = ex.receiveHead() catch |err| {
            ex.deinit();
            if (attempt < self.config.max_retries and isRetryableError(err) and self.allowRetry()) {
                try self.sleepBackoff(attempt, null);
                attempt += 1;
                continue;
            }
            return err;
        };

        if (attempt < self.config.max_retries and self.isRetryableStatus(head.status) and self.allowRetry()) {
            const retry_after: ?zio.Duration = if (self.config.respect_retry_after)
                parseRetryAfterFromHeaders(&head.headers)
            else
                null;

            // Drain small error body (bounded by 1s) and release the connection BEFORE sleeping
            // so backoff wait never pins a connection slot or stalls on a slow error body.
            const DrainOp = struct {
                fn run(exchange: *Transport.Exchange) zio.Cancelable!void {
                    exchange.drainSmallBody(drain_limit);
                    if (exchange.unwrapReadError()) |read_err| {
                        if (read_err == error.Canceled) return error.Canceled;
                    }
                    try zio.checkCancel();
                }
            };
            zio.withTimeout(.{ .duration = retry_drain_timeout }, DrainOp.run, .{&ex}) catch |err| switch (err) {
                error.Timeout => {},
                error.Canceled => {
                    ex.deinit();
                    if (self.config.budget) |b| b.refundRetry();
                    return error.Canceled;
                },
            };
            ex.deinit();

            try self.sleepBackoff(attempt, retry_after);
            attempt += 1;
            continue;
        }

        return ex;
    }
}

fn sleepBackoff(self: *const RetryTransport, attempt: u8, retry_after: ?zio.Duration) zio.Cancelable!void {
    const delay = self.computeBackoff(attempt, retry_after);
    zio.sleep(delay) catch |err| {
        if (self.config.budget) |b| b.refundRetry();
        return err;
    };
}

fn shouldDepositBudget(err: anyerror) bool {
    return !Transport.isLocalClientError(err);
}

fn allowRetry(self: *const RetryTransport) bool {
    if (self.config.budget) |b| return b.tryConsumeRetry();
    return true;
}

fn isRetryableStatus(self: *const RetryTransport, status: http.Status) bool {
    for (self.config.retry_statuses) |s| {
        if (s == status) return true;
    }
    return false;
}

fn isRetryableError(err: anyerror) bool {
    return switch (err) {
        error.ConnectionRefused,
        error.ConnectionResetByPeer,
        error.ConnectionAborted,
        error.BrokenPipe,
        error.EndOfStream,
        error.UnexpectedEof,
        error.Timeout,
        error.TemporaryNameServerFailure,
        => true,
        // Explicit user cancellation (`error.Canceled`), TLS certificate failures,
        // `error.CircuitOpen`, and invalid inputs are never retried.
        else => false,
    };
}

fn computeBackoff(self: *const RetryTransport, attempt: u8, retry_after: ?zio.Duration) zio.Duration {
    const cap_ns = self.config.max_backoff.toNanoseconds();
    if (retry_after) |ra| {
        return .fromNanoseconds(@min(ra.toNanoseconds(), cap_ns));
    }

    const shift: u6 = @intCast(@min(attempt, 30));
    const base_ns = @min(self.config.initial_backoff.toNanoseconds() *| (@as(u64, 1) << shift), cap_ns);
    if (base_ns <= 1) return .fromNanoseconds(base_ns);

    // Equal jitter: random value in [base/2, base] reduces thundering herds while
    // preserving a guaranteed minimum backoff floor.
    const half = base_ns / 2;
    var rnd_bytes: [8]u8 = undefined;
    zio.random(&rnd_bytes);
    const rnd = std.mem.readInt(u64, &rnd_bytes, .little);
    const jitter = rnd % (base_ns - half + 1);
    return .fromNanoseconds(half + jitter);
}

fn parseRetryAfterFromHeaders(headers: *const http.Headers) ?zio.Duration {
    const now_epoch: i64 = @intCast(zio.Timestamp.now(.real).toSeconds());
    const secs = http.parseRetryAfterFromHeaders(headers, now_epoch) orelse return null;
    return .fromSeconds(secs);
}

const Client = @import("Client.zig");
const MockTransport = @import("testing/MockTransport.zig");

test "RetryTransport retries 503 and 429 for GET, honors Retry-After cap, and never retries POST" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    // 1. GET encounters 503 -> 429 (with huge Retry-After capped to 5ms) -> 200 OK
    {
        var mock = MockTransport.init(gpa);
        defer mock.deinit();

        try mock.pushResponse(.{ .status = .service_unavailable, .body = "busy" });
        try mock.pushResponse(.{
            .status = .too_many_requests,
            .headers = &.{.{ .name = "Retry-After", .value = "99999" }},
            .body = "slow down",
        });
        try mock.pushResponse(.{ .status = .ok, .body = "recovered" });

        var retry = RetryTransport.init(mock.transport(), .{
            .max_retries = 3,
            .initial_backoff = .fromMilliseconds(2),
            .max_backoff = .fromMilliseconds(5),
        });

        var client = Client.initWithTransport(gpa, rt.io(), retry.transport(), .{});
        defer client.deinit();

        var res = try client.get("https://api.example.com/data");
        defer res.deinit();

        try std.testing.expectEqual(http.Status.ok, res.status);
        try std.testing.expectEqualStrings("recovered", res.body);
        try std.testing.expectEqual(@as(usize, 3), mock.requests().len);
    }

    // 2. Non-idempotent POST receiving 503 does not retry under default config
    {
        var mock = MockTransport.init(gpa);
        defer mock.deinit();

        try mock.pushResponse(.{ .status = .service_unavailable, .body = "down" });
        try mock.pushResponse(.{ .status = .ok, .body = "should-not-run" });

        var retry = RetryTransport.init(mock.transport(), .{
            .max_retries = 3,
            .initial_backoff = .fromMilliseconds(1),
            .max_backoff = .fromMilliseconds(5),
        });

        var client = Client.initWithTransport(gpa, rt.io(), retry.transport(), .{});
        defer client.deinit();

        var res = try client.fetch(.{
            .method = .POST,
            .url = "https://api.example.com/orders",
            .body = .{ .bytes = "amount=50" },
        });
        defer res.deinit();

        try std.testing.expectEqual(http.Status.service_unavailable, res.status);
        try std.testing.expectEqual(@as(usize, 1), mock.requests().len);
    }

    // 3. Exhausting max_retries returns the last response cleanly
    {
        var mock = MockTransport.init(gpa);
        defer mock.deinit();
        for (0..3) |_| {
            try mock.pushResponse(.{ .status = .bad_gateway, .body = "bad gw" });
        }

        var retry = RetryTransport.init(mock.transport(), .{
            .max_retries = 2,
            .initial_backoff = .fromMilliseconds(1),
            .max_backoff = .fromMilliseconds(2),
        });

        var client = Client.initWithTransport(gpa, rt.io(), retry.transport(), .{});
        defer client.deinit();

        var res = try client.get("https://api.example.com/fail");
        defer res.deinit();
        try std.testing.expectEqual(http.Status.bad_gateway, res.status);
        try std.testing.expectEqual(@as(usize, 3), mock.requests().len);
    }
}

test "parseRetryAfterFromHeaders computes server Date skew and rejects malformed values" {
    const gpa = std.testing.allocator;
    var hdrs: http.Headers = .empty;
    defer hdrs.deinit(gpa);
    try hdrs.append(gpa, "Date", "Sun, 06 Nov 1994 08:49:30 GMT");
    try hdrs.append(gpa, "Retry-After", "Sun, 06 Nov 1994 08:49:37 GMT");
    try std.testing.expectEqual(@as(?u64, 7), parseRetryAfterFromHeaders(&hdrs).?.toSeconds());

    try hdrs.set(gpa, "Retry-After", " 120 ");
    try std.testing.expectEqual(@as(?u64, 120), parseRetryAfterFromHeaders(&hdrs).?.toSeconds());

    try hdrs.set(gpa, "Retry-After", "-5");
    try std.testing.expectEqual(@as(?zio.Duration, null), parseRetryAfterFromHeaders(&hdrs));
}

test "RetryTransport retries transient network errors, skips non-retryable and streaming, and credits POST in RetryBudget" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    // 1. Retries open_err (ConnectionRefused) and head_err (Timeout) -> 200 OK
    {
        var mock = MockTransport.init(gpa);
        defer mock.deinit();
        try mock.pushResponse(.{ .open_err = error.ConnectionRefused });
        try mock.pushResponse(.{ .head_err = error.Timeout });
        try mock.pushResponse(.{ .status = .ok, .body = "ok" });

        var retry = RetryTransport.init(mock.transport(), .{
            .max_retries = 3,
            .initial_backoff = .fromMilliseconds(1),
            .max_backoff = .fromMilliseconds(2),
        });
        var client = Client.initWithTransport(gpa, rt.io(), retry.transport(), .{});
        defer client.deinit();

        var res = try client.get("http://api.example.com/net");
        defer res.deinit();
        try std.testing.expectEqualStrings("ok", res.body);
        try std.testing.expectEqual(@as(usize, 3), mock.requests().len);
    }

    // 2. Non-retryable error (UnknownHostName) stops immediately; streaming body is never retried
    {
        var mock = MockTransport.init(gpa);
        defer mock.deinit();
        try mock.pushResponse(.{ .open_err = error.UnknownHostName });
        try mock.pushResponse(.{ .status = .service_unavailable });

        var retry = RetryTransport.init(mock.transport(), .{
            .max_retries = 3,
            .initial_backoff = .fromMilliseconds(1),
        });
        var client = Client.initWithTransport(gpa, rt.io(), retry.transport(), .{});
        defer client.deinit();

        try std.testing.expectError(error.UnknownHostName, client.get("http://bad.example.com/"));
        try std.testing.expectEqual(@as(usize, 1), mock.requests().len);

        var pending = try client.open(.{
            .method = .PUT,
            .url = "http://api.example.com/stream",
            .body = .stream_chunked,
        });
        defer pending.deinit();
        var stream = try pending.receiveHead();
        defer stream.deinit();
        try std.testing.expectEqual(http.Status.service_unavailable, stream.status());
        try std.testing.expectEqual(@as(usize, 2), mock.requests().len);
    }

    // 3. Non-eligible primary POST still deposits RetryBudget tokens, while CircuitOpen does not
    {
        var mock = MockTransport.init(gpa);
        defer mock.deinit();
        try mock.pushResponse(.{ .status = .ok, .body = "created" });
        try mock.pushResponse(.{ .open_err = error.CircuitOpen });

        var budget = RetryBudget.init(.{
            .capacity = 20,
            .deposit_per_request = 10,
            .withdraw_per_retry = 10,
            .min_retries_per_sec = 0,
        });
        // Drain initial capacity via public API.
        try std.testing.expect(budget.tryConsumeRetry());
        try std.testing.expect(budget.tryConsumeRetry());
        try std.testing.expectEqual(@as(u64, 0), budget.availableTokens());

        var retry = RetryTransport.init(mock.transport(), .{
            .max_retries = 2,
            .initial_backoff = .fromMilliseconds(1),
            .budget = &budget,
        });
        var client = Client.initWithTransport(gpa, rt.io(), retry.transport(), .{});
        defer client.deinit();

        var post_res = try client.fetch(.{ .method = .POST, .url = "http://api.example.com/p" });
        defer post_res.deinit();
        try std.testing.expectEqual(@as(u64, 10), budget.availableTokens());

        try std.testing.expectError(error.CircuitOpen, client.get("http://api.example.com/down"));
        try std.testing.expectEqual(@as(u64, 10), budget.availableTokens());
    }
}

test "RetryBudget sheds retries when exhausted, refills over time, and refunds on cancel" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    // 1. Sheds retries once budget drops below withdraw_per_retry
    {
        var mock = MockTransport.init(gpa);
        defer mock.deinit();

        var budget = RetryBudget.init(.{
            .capacity = 10,
            .deposit_per_request = 0,
            .withdraw_per_retry = 10,
            .min_retries_per_sec = 0,
        });

        try mock.pushResponse(.{ .status = .service_unavailable, .body = "busy 1" });
        try mock.pushResponse(.{ .status = .service_unavailable, .body = "busy 2" });
        try mock.pushResponse(.{ .status = .ok, .body = "should not reach" });

        var retry_tr = RetryTransport.init(mock.transport(), .{
            .max_retries = 3,
            .initial_backoff = .fromMilliseconds(1),
            .budget = &budget,
        });
        var client = Client.initWithTransport(gpa, rt.io(), retry_tr.transport(), .{});
        defer client.deinit();

        var res = try client.get("http://api.example.com/data");
        defer res.deinit();

        try std.testing.expectEqual(http.Status.service_unavailable, res.status);
        try std.testing.expectEqualStrings("busy 2", res.body);
        try std.testing.expectEqual(@as(usize, 2), mock.requests().len);
    }

    // 2. Time-based refill preserves fractional progress across frequent checks
    {
        var budget = RetryBudget.init(.{
            .capacity = 50,
            .deposit_per_request = 0,
            .withdraw_per_retry = 10,
            .min_retries_per_sec = 5, // 50 tokens/sec -> 1 token / 20ms
        });
        while (budget.tryConsumeRetry()) {}
        try std.testing.expectEqual(@as(u64, 0), budget.availableTokens());

        for (0..5) |_| {
            try zio.sleep(.fromMilliseconds(10));
            _ = budget.availableTokens();
        }
        try std.testing.expect(budget.availableTokens() >= 1);
    }

    // 3. Cancellation during backoff sleep refunds the withdrawn retry token
    {
        var mock = MockTransport.init(gpa);
        defer mock.deinit();
        try mock.pushResponse(.{ .status = .service_unavailable });

        var budget = RetryBudget.init(.{
            .capacity = 10,
            .deposit_per_request = 0,
            .withdraw_per_retry = 10,
            .min_retries_per_sec = 0,
        });

        var retry_tr = RetryTransport.init(mock.transport(), .{
            .max_retries = 2,
            .initial_backoff = .fromSeconds(5),
            .max_backoff = .fromSeconds(5),
            .budget = &budget,
        });

        const Op = struct {
            fn run(tr: Transport) !void {
                var ex = try tr.openExchange(.{
                    .method = .GET,
                    .origin = .initNet(.http, "cancel.example", 80),
                    .target = "/",
                });
                ex.deinit();
            }
        };
        try std.testing.expectError(
            error.Timeout,
            zio.withTimeout(.{ .duration = .fromMilliseconds(20) }, Op.run, .{retry_tr.transport()}),
        );
        try std.testing.expectEqual(@as(u64, 10), budget.availableTokens());
    }
}
