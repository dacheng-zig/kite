//! Concurrent HTTP/1.1 connection pool and single-exchange executor (`Transport`).
//!
//! Governance model:
//! - Buckets connections by normalized `http.Origin` (`scheme`, lowercase `host`, `port`).
//! - Acquires idle connections LIFO (most recently used first, least likely to be
//!   stale) and evicts excess idle connections LRU (oldest first) in O(1) via two
//!   intrusive doubly-linked lists on `Connection`.
//! - Enforces `max_conns_per_origin` backpressure via cooperative `zio.Condition`
//!   waiting (fully cancelable by `zio.withTimeout` or task cancellation).
//! - Enforces lazy `max_idle_time` and `max_conn_lifetime` expiration (no hidden
//!   background tasks) plus an explicit `pruneExpired()` method.
//! - Uses `zio.Mutex.lockUncancelable()` on all release/discard/deinit paths and
//!   closes sockets outside the lock so cancellation never deadlocks or leaks.
//! - Transparently retries once on a fresh connection when a reused idle socket
//!   is closed by the peer before sending any response byte, strictly limited to
//!   idempotent methods with rewindable request bodies.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const assert = std.debug.assert;

const zio = @import("zio");
const http = @import("http.zig");
const h1 = @import("h1.zig");
const Connection = @import("Connection.zig");
const Transport = @import("Transport.zig");

const Pool = @This();

pub const Config = struct {
    /// Maximum concurrent in-flight connections per Origin (0 = unlimited).
    max_conns_per_origin: usize = 16,
    /// Maximum idle connections retained across all Origins (0 = disable pooling).
    max_idle_conns: usize = 64,
    /// Maximum idle connections retained for any single Origin (0 = disable pooling).
    max_idle_conns_per_origin: usize = 8,
    /// Maximum time an idle connection may sit unused before eviction (`null` = no limit).
    max_idle_time: ?zio.Duration = .fromSeconds(60),
    /// Maximum total age of a connection since creation (`null` = no limit).
    /// Bounds exposure to stale DNS / load-balancer rotations.
    max_conn_lifetime: ?zio.Duration = .fromSeconds(300),
    /// Optional TLS override; when `null`, verifies against the Pool's lazily loaded system CA store.
    tls: ?Connection.TlsConfig = null,
    /// Optional fallback proxy applied to both `http://` and `https://` targets
    /// when no scheme-specific `http_proxy` / `https_proxy` is set (equivalent to `ALL_PROXY`).
    proxy: ?Connection.ProxyConfig = null,
    /// Optional proxy specifically for `http://` (and `ws://`) targets (overrides `proxy`).
    http_proxy: ?Connection.ProxyConfig = null,
    /// Optional proxy specifically for `https://` (and `wss://`) targets (overrides `proxy`).
    https_proxy: ?Connection.ProxyConfig = null,
    /// Optional global `no_proxy` bypass rules applied in addition to any per-proxy `ProxyConfig.no_proxy`.
    no_proxy: []const []const u8 = &.{},
    /// Optional Unix domain socket path that routes all plain HTTP requests
    /// through a local socket while preserving logical URL `Host` headers.
    unix_socket_path: ?[]const u8 = null,
    /// Optional post-DNS IP address filter (e.g. `Connection.blockPrivateAddresses()`).
    address_filter: ?Connection.AddressFilter = null,
    /// RFC 8305 Happy Eyeballs stagger delay between dual-stack dial attempts.
    happy_eyeballs_delay: zio.Duration = .fromMilliseconds(250),
    /// Optional per-exchange observability hook (DNS/TCP/TLS connect time, TTFB, Total, reuse).
    trace: ?Transport.Trace = null,
    /// Maximum request body size buffered for speculative stale keep-alive connection replay.
    /// Payloads larger than this skip heap replay copies on reused connections.
    max_replay_body_bytes: usize = 64 * 1024,
    read_buffer_size: usize = Connection.default_read_buffer_size,
    write_buffer_size: usize = Connection.default_write_buffer_size,
};

/// Handle to an optional periodic background reaper created by `Pool.startReaper()`.
/// Always call `reaper.stop()` before calling `Pool.deinit()`.
pub const Reaper = struct {
    handle: zio.JoinHandle(void),

    pub fn stop(self: *Reaper) void {
        self.handle.cancel();
    }
};

pub const Stats = struct {
    total_idle: usize,
    total_in_flight: usize,
    origin_count: usize,
};

const BucketRole = enum(u8) {
    direct_or_tunnel,
    http_forward_proxy,
};

const BucketKey = struct {
    origin: http.Origin,
    role: BucketRole,

    const HashContext = struct {
        pub fn hash(_: HashContext, k: BucketKey) u64 {
            var h = std.hash.Wyhash.init(k.origin.hash());
            const r: u8 = @backingInt(k.role);
            h.update(&.{r});
            return h.final();
        }

        pub fn eql(_: HashContext, a: BucketKey, b: BucketKey) bool {
            return a.role == b.role and a.origin.eql(b.origin);
        }
    };
};

const OriginBucket = struct {
    key: BucketKey,
    /// Per-origin idle connections: push tail (`append`), pop tail (`popLast`, LIFO),
    /// evict head (`popFirst`, LRU).
    idle: std.DoublyLinkedList = .{},
    idle_count: usize = 0,
    /// Currently checked-out or dialing connections for this Origin.
    in_flight: usize = 0,
    /// Coroutines currently parked on `cond` waiting for a slot in this bucket.
    waiters: usize = 0,
    cond: zio.Condition = .init,
};

gpa: Allocator,
io: std.Io,
config: Config,
ca_store: Connection.CaStore = .init,
mutex: zio.Mutex = .init,
buckets: std.HashMapUnmanaged(BucketKey, *OriginBucket, BucketKey.HashContext, std.hash_map.default_max_load_percentage) = .empty,
/// Global idle connections ordered oldest-first (`first`) to newest-last (`last`).
global_idle: std.DoublyLinkedList = .{},
total_idle: usize = 0,
total_waiters: usize = 0,
/// Live `PoolExchange` instances referencing this pool's proxy/TLS configuration.
active_exchanges: usize = 0,
closed: bool = false,
closed_cond: zio.Condition = .init,
owned_proxy: ?Connection.ProxyConfig.Owned = null,
owned_http_proxy: ?Connection.ProxyConfig.Owned = null,
owned_https_proxy: ?Connection.ProxyConfig.Owned = null,
owned_no_proxy: [][]u8 = &.{},

pub fn init(gpa: Allocator, io: std.Io, config: Config) Pool {
    return .{
        .gpa = gpa,
        .io = io,
        .config = config,
    };
}

/// Returns a mutable handle to this pool's default `CaStore` (used when `config.tls == null`).
pub fn caStore(self: *Pool) *Connection.CaStore {
    return &self.ca_store;
}

/// Populates unset proxy settings from standard environment variables in `env_map`:
/// - `http_proxy` / `HTTP_PROXY` (falling back to `all_proxy` / `ALL_PROXY`) -> `http_proxy`
/// - `https_proxy` / `HTTPS_PROXY` (falling back to `all_proxy` / `ALL_PROXY`) -> `https_proxy`
/// - `no_proxy` / `NO_PROXY` -> `no_proxy`
///
/// Preserves any proxy or `no_proxy` already configured explicitly on this `Pool`.
/// Returns `error.PoolBusy` if any exchanges are currently active; closes idle connections.
pub fn initDefaultProxies(self: *Pool, env_map: *const std.process.Environ.Map) !void {
    // Parse env vars outside the mutex before draining idle connections so malformed
    // env values leave the pool untouched and avoid allocating under `self.mutex`.
    const want = blk: {
        self.mutex.lockUncancelable();
        defer self.mutex.unlock();
        if (self.closed) return error.PoolClosed;
        if (self.active_exchanges > 0) return error.PoolBusy;
        break :blk .{
            .http = self.config.http_proxy == null and self.config.proxy == null,
            .https = self.config.https_proxy == null and self.config.proxy == null,
            .no_proxy = self.config.no_proxy.len == 0,
        };
    };

    var new_http: ?Connection.ProxyConfig.Owned = if (want.http)
        try Connection.ProxyConfig.fromEnvNoBypass(self.gpa, env_map, .http)
    else
        null;
    defer if (new_http) |*p| p.deinit(self.gpa);

    var new_https: ?Connection.ProxyConfig.Owned = if (want.https)
        try Connection.ProxyConfig.fromEnvNoBypass(self.gpa, env_map, .https)
    else
        null;
    defer if (new_https) |*p| p.deinit(self.gpa);

    var new_no_proxy: [][]u8 = if (want.no_proxy)
        try Connection.ProxyConfig.noProxyFromEnv(self.gpa, env_map)
    else
        &.{};
    defer Connection.ProxyConfig.freeNoProxyList(self.gpa, new_no_proxy);

    // LIFO defers: sockets and replaced proxy allocations are freed outside `self.mutex`.
    var to_destroy: std.DoublyLinkedList = .{};
    defer destroyList(self.gpa, &to_destroy);

    self.mutex.lockUncancelable();
    defer self.mutex.unlock();

    try self.ensureNoActiveAndDrainIdleLocked(&to_destroy);

    if (new_http) |p| {
        if (self.config.http_proxy == null and self.config.proxy == null) {
            const old = self.owned_http_proxy;
            self.owned_http_proxy = p;
            self.config.http_proxy = self.owned_http_proxy.?.config();
            new_http = old;
        }
    }
    if (new_https) |p| {
        if (self.config.https_proxy == null and self.config.proxy == null) {
            const old = self.owned_https_proxy;
            self.owned_https_proxy = p;
            self.config.https_proxy = self.owned_https_proxy.?.config();
            new_https = old;
        }
    }
    if (new_no_proxy.len > 0) {
        if (self.config.no_proxy.len == 0) {
            const old = self.owned_no_proxy;
            self.owned_no_proxy = new_no_proxy;
            self.config.no_proxy = self.owned_no_proxy;
            new_no_proxy = old;
        }
    }
}

/// Parses `raw_url` and installs it as the fallback proxy (`config.proxy`).
/// Returns `error.PoolBusy` if any exchanges are currently active; closes idle connections.
pub fn setProxy(self: *Pool, raw_url: []const u8) !void {
    return self.setProxySlot(raw_url, &self.owned_proxy, &self.config.proxy);
}

/// Parses `raw_url` and installs it as the `http://` (and `ws://`) proxy (`config.http_proxy`).
/// Returns `error.PoolBusy` if any exchanges are currently active; closes idle connections.
pub fn setHttpProxy(self: *Pool, raw_url: []const u8) !void {
    return self.setProxySlot(raw_url, &self.owned_http_proxy, &self.config.http_proxy);
}

/// Parses `raw_url` and installs it as the `https://` (and `wss://`) proxy (`config.https_proxy`).
/// Returns `error.PoolBusy` if any exchanges are currently active; closes idle connections.
pub fn setHttpsProxy(self: *Pool, raw_url: []const u8) !void {
    return self.setProxySlot(raw_url, &self.owned_https_proxy, &self.config.https_proxy);
}

fn setProxySlot(
    self: *Pool,
    raw_url: []const u8,
    owned_slot: *?Connection.ProxyConfig.Owned,
    cfg_slot: *?Connection.ProxyConfig,
) !void {
    var parsed = try Connection.ProxyConfig.parse(self.gpa, raw_url);
    errdefer parsed.deinit(self.gpa);

    var to_destroy: std.DoublyLinkedList = .{};
    defer destroyList(self.gpa, &to_destroy);

    self.mutex.lockUncancelable();
    defer self.mutex.unlock();

    try self.ensureNoActiveAndDrainIdleLocked(&to_destroy);
    if (owned_slot.*) |*old| old.deinit(self.gpa);
    owned_slot.* = parsed;
    cfg_slot.* = owned_slot.*.?.config();
}

/// Parses a comma-separated `NO_PROXY` rule list and installs it as `config.no_proxy`.
/// Returns `error.PoolBusy` if any exchanges are currently active; closes idle connections.
pub fn setNoProxy(self: *Pool, raw_list: []const u8) (Allocator.Error || error{ PoolBusy, PoolClosed })!void {
    const parsed = try Connection.ProxyConfig.parseNoProxyList(self.gpa, raw_list);
    errdefer Connection.ProxyConfig.freeNoProxyList(self.gpa, parsed);

    var to_destroy: std.DoublyLinkedList = .{};
    defer destroyList(self.gpa, &to_destroy);

    self.mutex.lockUncancelable();
    defer self.mutex.unlock();

    try self.ensureNoActiveAndDrainIdleLocked(&to_destroy);
    Connection.ProxyConfig.freeNoProxyList(self.gpa, self.owned_no_proxy);
    self.owned_no_proxy = parsed;
    self.config.no_proxy = self.owned_no_proxy;
}

/// Active lease over a `Pool`'s configuration snapshot. While held, mutating proxy
/// settings returns `error.PoolBusy` so borrowed proxy slices cannot be freed underneath
/// long-lived callers (such as `ws.openWithClient`). Always `defer lease.deinit()`.
pub const ConfigLease = struct {
    pool: ?*Pool,
    config: Config,

    pub fn deinit(self: *ConfigLease) void {
        const p = self.pool orelse return;
        self.pool = null;
        p.mutex.lockUncancelable();
        defer p.mutex.unlock();
        assert(p.active_exchanges > 0);
        p.active_exchanges -= 1;
    }
};

/// Acquires a leased snapshot of `self.config`, preventing concurrent proxy mutations
/// or `Pool.deinit()` until `lease.deinit()` is called.
pub fn acquireConfigLease(self: *Pool) error{PoolClosed}!ConfigLease {
    self.mutex.lockUncancelable();
    defer self.mutex.unlock();
    if (self.closed) return error.PoolClosed;
    self.active_exchanges += 1;
    return .{ .pool = self, .config = self.config };
}

/// Returns a mutex-protected snapshot of `self.config`.
/// Borrowed proxy/`no_proxy` slices stay valid only while no concurrent `setProxy*`/
/// `setNoProxy`/`initDefaultProxies`/`deinit` runs; prefer `acquireConfigLease()` across I/O.
pub fn configSnapshot(self: *Pool) Config {
    self.mutex.lockUncancelable();
    defer self.mutex.unlock();
    return self.config;
}

/// Resolves the effective proxy for `target_origin` honoring `unix_socket_path`,
/// scheme-specific `http_proxy` / `https_proxy`, fallback `proxy`, and `no_proxy` rules.
/// Borrowed slices remain valid only while no concurrent proxy mutation or `deinit()` occurs.
pub fn resolveProxy(self: *Pool, target_origin: http.Origin) ?Connection.ProxyConfig {
    self.mutex.lockUncancelable();
    defer self.mutex.unlock();
    return self.resolveProxyLocked(target_origin);
}

fn resolveProxyLocked(self: *const Pool, target_origin: http.Origin) ?Connection.ProxyConfig {
    if (self.config.unix_socket_path != null) return null;
    return Connection.ProxyConfig.resolve(target_origin, .{
        .proxy = self.config.proxy,
        .http_proxy = self.config.http_proxy,
        .https_proxy = self.config.https_proxy,
        .no_proxy = self.config.no_proxy,
    });
}

fn ensureNoActiveAndDrainIdleLocked(self: *Pool, to_destroy: *std.DoublyLinkedList) error{ PoolBusy, PoolClosed }!void {
    if (self.closed) return error.PoolClosed;
    if (self.active_exchanges != 0 or self.total_waiters != 0) return error.PoolBusy;
    var it = self.buckets.valueIterator();
    while (it.next()) |bucket_ptr| {
        if (bucket_ptr.*.in_flight != 0) return error.PoolBusy;
    }
    self.drainAllIdleLocked(to_destroy, true);
}

fn drainAllIdleLocked(self: *Pool, to_destroy: *std.DoublyLinkedList, reclaim_buckets: bool) void {
    while (self.global_idle.popFirst()) |node| {
        const conn = connFromGlobalNode(node);
        const bucket = self.buckets.get(bucketKeyForConn(conn));
        if (bucket) |b| {
            b.idle.remove(&conn.origin_node);
            b.idle_count -= 1;
        }
        self.total_idle -= 1;
        to_destroy.append(&conn.global_idle_node);
        if (reclaim_buckets) {
            if (bucket) |b| self.maybeReclaimBucketLocked(b);
        }
    }
}

fn freeOwnedProxies(self: *Pool) void {
    if (self.owned_proxy) |*p| {
        p.deinit(self.gpa);
        self.owned_proxy = null;
    }
    if (self.owned_http_proxy) |*p| {
        p.deinit(self.gpa);
        self.owned_http_proxy = null;
    }
    if (self.owned_https_proxy) |*p| {
        p.deinit(self.gpa);
        self.owned_https_proxy = null;
    }
    if (self.owned_no_proxy.len > 0) {
        Connection.ProxyConfig.freeNoProxyList(self.gpa, self.owned_no_proxy);
        self.owned_no_proxy = &.{};
    }
}

/// Spawns a cooperative background task that calls `pruneExpired()` every `interval`.
/// `interval` must be non-zero. Exits automatically once `Pool.close()` is called;
/// still call `reaper.stop()` before `Pool.deinit()`.
pub fn startReaper(self: *Pool, interval: zio.Duration) !Reaper {
    if (interval.value == 0) return error.InvalidInterval;
    return .{
        .handle = try zio.spawn(reaperLoop, .{ self, interval }),
    };
}

fn reaperLoop(pool: *Pool, interval: zio.Duration) void {
    while (true) {
        zio.sleep(interval) catch return;
        pool.mutex.lockUncancelable();
        const is_closed = pool.closed;
        pool.mutex.unlock();
        if (is_closed) return;
        _ = pool.pruneExpired();
    }
}

/// Transitions the pool into the closed state without freeing metadata:
/// closes all idle connections immediately and wakes every parked waiter with
/// `error.PoolClosed`. Safe to call while active exchanges are still finishing
/// (call `deinit()` once all active exchanges have been released).
pub fn close(self: *Pool) void {
    var to_destroy: std.DoublyLinkedList = .{};
    defer destroyList(self.gpa, &to_destroy);

    self.mutex.lockUncancelable();
    self.closed = true;
    self.drainAllIdleLocked(&to_destroy, false);

    var wake_it = self.buckets.valueIterator();
    while (wake_it.next()) |bucket_ptr| {
        bucket_ptr.*.cond.broadcast();
    }
    self.mutex.unlock();
}

/// Closes all idle connections, wakes any parked waiters with `error.PoolClosed`,
/// waits for woken waiters to release bucket references, and frees pool metadata.
/// Callers must `deinit()` all active `Exchange`s before calling `Pool.deinit()`.
pub fn deinit(self: *Pool) void {
    var to_destroy: std.DoublyLinkedList = .{};
    defer destroyList(self.gpa, &to_destroy);

    self.mutex.lockUncancelable();
    self.closed = true;

    // Wake every parked waiter and wait until all of them exit `bucket.cond.wait`
    // before freeing any `OriginBucket` (prevents use-after-free on bucket pointers).
    {
        var wake_it = self.buckets.valueIterator();
        while (wake_it.next()) |bucket_ptr| {
            bucket_ptr.*.cond.broadcast();
        }
    }
    while (self.total_waiters > 0) {
        self.closed_cond.waitUncancelable(&self.mutex);
    }

    self.drainAllIdleLocked(&to_destroy, false);
    assert(self.active_exchanges == 0);

    var it = self.buckets.valueIterator();
    while (it.next()) |bucket_ptr| {
        const bucket = bucket_ptr.*;
        assert(bucket.in_flight == 0);
        assert(bucket.waiters == 0);
        bucket.key.origin.deinitOwned(self.gpa);
        self.gpa.destroy(bucket);
    }
    self.buckets.deinit(self.gpa);
    self.mutex.unlock();

    self.ca_store.deinit(self.gpa);
    self.freeOwnedProxies();
}

/// Returns a `Transport` fat-pointer backed by this `Pool`.
/// `self` must remain pinned in memory for as long as the returned `Transport` is used.
pub fn transport(self: *Pool) Transport {
    return .{
        .ptr = self,
        .vtable = &.{
            .openExchange = openExchangeImpl,
        },
    };
}

/// Explicitly scans and closes all idle connections that have exceeded
/// `max_idle_time` or `max_conn_lifetime`. Returns the number of connections closed.
pub fn pruneExpired(self: *Pool) usize {
    var to_destroy: std.DoublyLinkedList = .{};
    defer destroyList(self.gpa, &to_destroy);

    const now = zio.Timestamp.now(.awake);
    var pruned: usize = 0;

    self.mutex.lockUncancelable();
    defer self.mutex.unlock();

    var cursor = self.global_idle.first;
    while (cursor) |node| {
        cursor = node.next;
        const conn = connFromGlobalNode(node);
        if (conn.isExpired(now, self.config.max_idle_time, self.config.max_conn_lifetime)) {
            const bucket = self.buckets.get(bucketKeyForConn(conn));
            self.unlinkIdleLocked(conn);
            to_destroy.append(&conn.global_idle_node);
            if (bucket) |b| self.maybeReclaimBucketLocked(b);
            pruned += 1;
        }
    }
    return pruned;
}

/// Returns a point-in-time snapshot of pool counts (useful for diagnostics and tests).
pub fn stats(self: *Pool) Stats {
    self.mutex.lockUncancelable();
    defer self.mutex.unlock();

    var in_flight: usize = 0;
    var it = self.buckets.valueIterator();
    while (it.next()) |bucket_ptr| {
        in_flight += bucket_ptr.*.in_flight;
    }
    return .{
        .total_idle = self.total_idle,
        .total_in_flight = in_flight,
        .origin_count = self.buckets.count(),
    };
}

fn connectOptionsLocked(self: *Pool, active_proxy: ?Connection.ProxyConfig) Connection.ConnectOptions {
    return .{
        .io = self.io,
        .tls = self.config.tls orelse .system(&self.ca_store),
        .proxy = active_proxy,
        .unix_socket_path = self.config.unix_socket_path,
        .address_filter = self.config.address_filter,
        .happy_eyeballs_delay = self.config.happy_eyeballs_delay,
        .read_buffer_size = self.config.read_buffer_size,
        .write_buffer_size = self.config.write_buffer_size,
    };
}

fn bucketKeyFor(target_origin: http.Origin, active_proxy: ?Connection.ProxyConfig) BucketKey {
    if (target_origin.asNet()) |net| {
        if (net.scheme == .http) {
            if (active_proxy) |p| {
                if (!p.protocol.isSocks5()) {
                    const proxy_scheme: http.NetScheme = if (p.protocol == .https) .https else .http;
                    return .{
                        .origin = .initNet(proxy_scheme, p.host, p.port),
                        .role = .http_forward_proxy,
                    };
                }
            }
        }
    }
    return .{
        .origin = target_origin,
        .role = .direct_or_tunnel,
    };
}

fn bucketKeyForConn(conn: *const Connection) BucketKey {
    return .{
        .origin = conn.origin(),
        .role = if (conn.forward_proxy) .http_forward_proxy else .direct_or_tunnel,
    };
}

fn openExchangeImpl(ptr: *anyopaque, req: Transport.ExchangeRequest) anyerror!Transport.Exchange {
    const self: *Pool = @ptrCast(@alignCast(ptr));
    const ex = try PoolExchange.create(self, req);
    return ex.handle();
}

fn acquireConnection(
    self: *Pool,
    target_origin: http.Origin,
    connect_timeout: zio.Timeout,
    skip_idle: bool,
) !*Connection {
    return zio.withTimeout(connect_timeout, acquireConnectionInner, .{ self, target_origin, skip_idle });
}

fn acquireConnectionInner(self: *Pool, target_origin: http.Origin, skip_idle: bool) !*Connection {
    var expired: std.DoublyLinkedList = .{};
    defer destroyList(self.gpa, &expired);

    try self.mutex.lock();
    var mutex_held = true;
    defer if (mutex_held) self.mutex.unlock();

    if (self.closed) return error.PoolClosed;

    // Precondition: caller holds an active_exchanges lease so `owned_*_proxy` slices stay valid
    // after `self.mutex` unlocks during `Connection.connect` (also keeps `Pool.mutex` outside `CaStore.mutex`).
    assert(self.active_exchanges > 0);
    const active_proxy = self.resolveProxyLocked(target_origin);
    const bucket_key = bucketKeyFor(target_origin, active_proxy);
    const conn_opts = self.connectOptionsLocked(active_proxy);
    const bucket = try self.getOrCreateBucketLocked(bucket_key);

    while (self.config.max_conns_per_origin > 0 and bucket.in_flight >= self.config.max_conns_per_origin) {
        bucket.waiters += 1;
        self.total_waiters += 1;
        const wait_res = bucket.cond.wait(&self.mutex);
        bucket.waiters -= 1;
        self.total_waiters -= 1;
        if (self.closed) {
            if (self.total_waiters == 0) self.closed_cond.broadcast();
            self.maybeReclaimBucketLocked(bucket);
            return error.PoolClosed;
        }
        wait_res catch |err| {
            // Relay a unicast `signal()` to another waiter in case a concurrent release
            // selected us just as our wait was canceled/timed out.
            if (bucket.waiters > 0 and (self.config.max_conns_per_origin == 0 or bucket.in_flight < self.config.max_conns_per_origin)) {
                bucket.cond.signal();
            }
            self.maybeReclaimBucketLocked(bucket);
            return err;
        };
    }

    // Reserve the concurrency slot before releasing the mutex.
    bucket.in_flight += 1;

    if (!skip_idle) {
        const now = zio.Timestamp.now(.awake);
        while (bucket.idle.popLast()) |origin_node| {
            const conn = connFromOriginNode(origin_node);
            self.global_idle.remove(&conn.global_idle_node);
            bucket.idle_count -= 1;
            self.total_idle -= 1;

            if (conn.isExpired(now, self.config.max_idle_time, self.config.max_conn_lifetime)) {
                expired.append(&conn.global_idle_node);
                continue;
            }

            conn.reused = true;
            mutex_held = false;
            self.mutex.unlock();
            return conn;
        }
    }

    // No reusable idle connection available: unlock and dial outside the mutex.
    mutex_held = false;
    self.mutex.unlock();

    // Close any expired connections before dialing so fds are freed promptly.
    destroyList(self.gpa, &expired);

    const conn = Connection.connect(self.gpa, target_origin, conn_opts) catch |err| {
        self.releaseSlotUncancelable(bucket);
        return err;
    };
    return conn;
}

/// Returns a connection to the pool if eligible, or destroys it otherwise.
/// Always uses `lockUncancelable()` and closes sockets after unlocking.
fn releaseConnection(self: *Pool, conn: *Connection, reusable: bool) void {
    var to_destroy: std.DoublyLinkedList = .{};
    defer destroyList(self.gpa, &to_destroy);

    const now = zio.Timestamp.now(.awake);

    self.mutex.lockUncancelable();
    defer self.mutex.unlock();

    // Always clear any per-request read idle timeout before returning or closing.
    conn.setReadIdleTimeout(.none);

    // Invariant: `Connection.connect` always constructs `conn.origin()` and `conn.forward_proxy`
    // to match `bucketKeyFor(target_origin, active_proxy)`, and the bucket cannot be reclaimed
    // while `bucket.in_flight > 0`.
    const bucket = self.buckets.get(bucketKeyForConn(conn)).?;
    assert(bucket.in_flight > 0);
    bucket.in_flight -= 1;
    bucket.cond.signal();

    const can_pool = reusable and
        !self.closed and
        self.config.max_idle_conns > 0 and
        self.config.max_idle_conns_per_origin > 0 and
        !conn.isExpired(now, null, self.config.max_conn_lifetime);

    if (!can_pool) {
        to_destroy.append(&conn.global_idle_node);
        self.maybeReclaimBucketLocked(bucket);
        return;
    }

    conn.markUsed(now);

    while (bucket.idle_count >= self.config.max_idle_conns_per_origin) {
        const oldest_node = bucket.idle.popFirst().?;
        const oldest = connFromOriginNode(oldest_node);
        self.global_idle.remove(&oldest.global_idle_node);
        bucket.idle_count -= 1;
        self.total_idle -= 1;
        to_destroy.append(&oldest.global_idle_node);
    }

    while (self.total_idle >= self.config.max_idle_conns) {
        const oldest_global = self.global_idle.popFirst().?;
        const oldest = connFromGlobalNode(oldest_global);
        const oldest_bucket = self.buckets.get(bucketKeyForConn(oldest)).?;
        oldest_bucket.idle.remove(&oldest.origin_node);
        oldest_bucket.idle_count -= 1;
        self.total_idle -= 1;
        to_destroy.append(&oldest.global_idle_node);
        if (oldest_bucket != bucket) {
            self.maybeReclaimBucketLocked(oldest_bucket);
        }
    }

    bucket.idle.append(&conn.origin_node);
    self.global_idle.append(&conn.global_idle_node);
    bucket.idle_count += 1;
    self.total_idle += 1;
}

fn releaseSlotUncancelable(self: *Pool, bucket: *OriginBucket) void {
    self.mutex.lockUncancelable();
    defer self.mutex.unlock();
    assert(bucket.in_flight > 0);
    bucket.in_flight -= 1;
    bucket.cond.signal();
    self.maybeReclaimBucketLocked(bucket);
}

/// Reclaims an `OriginBucket` as soon as it has zero active connections, zero
/// idle connections, and zero waiting coroutines — bounding bucket map memory
/// for long-lived clients that contact many distinct origins.
fn maybeReclaimBucketLocked(self: *Pool, bucket: *OriginBucket) void {
    if (bucket.in_flight != 0 or bucket.idle_count != 0 or bucket.waiters != 0) return;
    _ = self.buckets.remove(bucket.key);
    bucket.key.origin.deinitOwned(self.gpa);
    self.gpa.destroy(bucket);
}

fn getOrCreateBucketLocked(self: *Pool, key: BucketKey) Allocator.Error!*OriginBucket {
    if (self.buckets.get(key)) |existing| return existing;

    var owned_origin = try key.origin.dupeOwned(self.gpa);
    errdefer owned_origin.deinitOwned(self.gpa);

    const bucket = try self.gpa.create(OriginBucket);
    errdefer self.gpa.destroy(bucket);
    bucket.* = .{
        .key = .{
            .origin = owned_origin,
            .role = key.role,
        },
    };

    try self.buckets.put(self.gpa, bucket.key, bucket);
    return bucket;
}

fn unlinkIdleLocked(self: *Pool, conn: *Connection) void {
    self.global_idle.remove(&conn.global_idle_node);
    if (self.buckets.get(bucketKeyForConn(conn))) |bucket| {
        bucket.idle.remove(&conn.origin_node);
        bucket.idle_count -= 1;
    }
    self.total_idle -= 1;
}

fn connFromOriginNode(node: *std.DoublyLinkedList.Node) *Connection {
    return @alignCast(@fieldParentPtr("origin_node", node));
}

fn connFromGlobalNode(node: *std.DoublyLinkedList.Node) *Connection {
    return @alignCast(@fieldParentPtr("global_idle_node", node));
}

fn destroyList(gpa: Allocator, list: *std.DoublyLinkedList) void {
    while (list.popFirst()) |node| {
        const conn = connFromGlobalNode(node);
        conn.destroy(gpa);
    }
}

/// Heap-pinned single HTTP/1.1 exchange managed by `Pool`.
const PoolExchange = struct {
    const Phase = enum {
        streaming_body,
        awaiting_head,
        head_ready,
        failed,
    };

    pool: *Pool,
    conn: ?*Connection = null,
    method: http.Method,
    origin_owned: ?http.Origin = null,
    close_connection: bool,
    parse_options: h1.ParseOptions,
    connect_timeout: zio.Timeout,
    response_header_timeout: zio.Timeout,
    read_idle_timeout: zio.Timeout,

    phase: Phase = .awaiting_head,
    registered_active: bool = false,
    has_body_writer: bool = false,
    head_keep_alive: bool = false,
    head_status: ?http.Status = null,
    last_err: ?anyerror = null,

    /// Observability fields populated when `pool.config.trace != null`.
    started_at: zio.Timestamp = .zero,
    request_sent_at: zio.Timestamp = .zero,
    dns_ns: u64 = 0,
    tcp_ns: u64 = 0,
    tls_ns: u64 = 0,
    connect_ns: u64 = 0,
    ttfb_ns: u64 = 0,
    reused_conn: bool = false,
    proxied_conn: bool = false,
    trace_origin: ?http.Origin = null,
    trace_target: ?[]u8 = null,

    /// Saved serialized request bytes strictly when a reused connection may
    /// require a single transparent stale-connection retry on an idempotent request.
    replay_head: ?[]u8 = null,
    replay_body: ?[]u8 = null,

    body_writer: h1.BodyWriter = undefined,
    response_head: h1.ResponseHead = undefined,
    /// Shared scratch buffer: used for request-head serialization and chunked `BodyWriter`
    /// (first 2 KiB) before `installHead()`, then owned exclusively by `body_reader`.
    body_read_buf: [4096]u8 = undefined,
    body_reader: h1.BodyReader = undefined,

    const vtable: Transport.Exchange.VTable = .{
        .writer = writerImpl,
        .unwrapWriteError = unwrapWriteErrorImpl,
        .receiveHead = receiveHeadImpl,
        .reader = readerImpl,
        .unwrapReadError = unwrapReadErrorImpl,
        .deinit = deinitImpl,
    };

    fn handle(self: *PoolExchange) Transport.Exchange {
        return .{
            .ptr = self,
            .vtable = &vtable,
        };
    }

    fn create(pool: *Pool, req: Transport.ExchangeRequest) !*PoolExchange {
        const gpa = pool.gpa;
        const t_start = zio.Timestamp.now(.awake);

        const ex = try gpa.create(PoolExchange);
        ex.* = .{
            .pool = pool,
            .method = req.method,
            .close_connection = req.close_connection,
            .parse_options = req.parse_options,
            .connect_timeout = req.connect_timeout,
            .response_header_timeout = req.response_header_timeout,
            .read_idle_timeout = req.read_idle_timeout,
            .started_at = t_start,
        };
        ex.initExchange(req, t_start) catch |err| {
            if (ex.last_err == null) {
                ex.phase = .failed;
                ex.last_err = err;
            }
            ex.destroy();
            return err;
        };
        return ex;
    }

    fn initExchange(ex: *PoolExchange, req: Transport.ExchangeRequest, t_start: zio.Timestamp) !void {
        const pool = ex.pool;
        const gpa = pool.gpa;

        // Register this exchange before reading proxy configuration so concurrent
        // `setProxy*`/`setNoProxy` calls see `active_exchanges > 0` and return `PoolBusy`.
        const active_proxy: ?Connection.ProxyConfig = blk: {
            pool.mutex.lockUncancelable();
            defer pool.mutex.unlock();
            if (pool.closed) return ex.fail(error.PoolClosed);
            pool.active_exchanges += 1;
            ex.registered_active = true;
            break :blk pool.resolveProxyLocked(req.origin);
        };

        if (pool.config.trace != null) {
            ex.trace_origin = try req.origin.dupeOwned(gpa);
            ex.trace_target = try gpa.dupe(u8, req.target);
        }

        const framing = req.body.toRequestFraming();
        const use_plain_proxy = active_proxy != null and
            !active_proxy.?.protocol.isSocks5() and
            req.origin.scheme() == .http;

        var abs_stack: [512]u8 = undefined;
        var abs_bfa: std.heap.BufferFirstAllocator = .init(&abs_stack, gpa);
        const abs_alloc = abs_bfa.allocator();
        var abs_target_owned: ?[]u8 = null;
        defer if (abs_target_owned) |t| abs_alloc.free(t);

        const wire_target: []const u8 = if (use_plain_proxy) blk: {
            abs_target_owned = try formatAbsoluteHttpTarget(abs_alloc, req.origin, req.target);
            break :blk abs_target_owned.?;
        } else req.target;

        var hdr_stack: [16 * @sizeOf(http.Header)]u8 = undefined;
        var hdr_bfa: std.heap.BufferFirstAllocator = .init(&hdr_stack, gpa);
        const hdr_alloc = hdr_bfa.allocator();
        var proxy_headers: std.ArrayList(http.Header) = .empty;
        defer proxy_headers.deinit(hdr_alloc);
        const wire_headers: []const http.Header = if (use_plain_proxy) blk: {
            if (active_proxy.?.protocol.authorization()) |auth| {
                if (http.findHeaderValue(req.headers, "Proxy-Authorization") == null) {
                    try proxy_headers.ensureTotalCapacity(hdr_alloc, req.headers.len + 1);
                    proxy_headers.appendSliceAssumeCapacity(req.headers);
                    proxy_headers.appendAssumeCapacity(.{
                        .name = "Proxy-Authorization",
                        .value = auth,
                    });
                    break :blk proxy_headers.items;
                }
            }
            break :blk req.headers;
        } else req.headers;

        const has_request_body = switch (req.body) {
            .none => false,
            .bytes => |b| b.len > 0,
            .stream_fixed => |len| len > 0,
            .stream_chunked => true,
        };
        const use_expect_continue = has_request_body and req.expect_continue_timeout != null;

        const head_spec: h1.RequestHead = .{
            .method = req.method,
            .origin = req.origin,
            .target = wire_target,
            .headers = wire_headers,
            .framing = framing,
            .close_connection = req.close_connection,
            .expect_continue = use_expect_continue,
        };

        // Serialize request head into `ex.body_read_buf` (fast path) or heap overflow buffer,
        // validating target/origin/headers before acquiring a pool slot.
        var fixed_head: Writer = .fixed(&ex.body_read_buf);
        var overflow_head: Writer.Allocating = .init(gpa);
        defer overflow_head.deinit();
        var used_overflow = false;

        h1.writeRequestHead(&fixed_head, head_spec) catch |err| switch (err) {
            error.WriteFailed => {
                used_overflow = true;
                h1.writeRequestHead(&overflow_head.writer, head_spec) catch |oerr| {
                    return ex.fail(if (oerr == error.WriteFailed) error.OutOfMemory else oerr);
                };
            },
            else => |validation_err| return ex.fail(validation_err),
        };
        const head_bytes = if (used_overflow) overflow_head.written() else fixed_head.buffered();

        const can_retry = req.method.isIdempotent() and req.body.isRewindable();

        var conn = pool.acquireConnection(req.origin, req.connect_timeout, false) catch |err| {
            ex.connect_ns = zio.Timestamp.now(.awake).toNanoseconds() -| t_start.toNanoseconds();
            return ex.fail(err);
        };
        ex.conn = conn;
        ex.connect_ns = zio.Timestamp.now(.awake).toNanoseconds() -| t_start.toNanoseconds();
        ex.recordConnTimings(conn);

        switch (req.body) {
            .none, .bytes => {
                const payload: []const u8 = switch (req.body) {
                    .bytes => |b| b,
                    else => "",
                };

                if (use_expect_continue) {
                    const cont_res = try ex.sendHeadAndWaitContinue(&conn, req, head_bytes, can_retry);
                    switch (cont_res) {
                        .@"continue" => {
                            sendSerialized(conn, "", payload) catch |err| return ex.fail(err);
                            ex.phase = .awaiting_head;
                            ex.request_sent_at = zio.Timestamp.now(.awake);
                        },
                        .final_head => |early_head| {
                            var h = early_head;
                            h.keep_alive = false;
                            ex.installHead(conn, h);
                        },
                    }
                    return;
                }

                sendSerialized(conn, head_bytes, payload) catch |err| {
                    if (conn.reused and can_retry and isStaleConnectionError(err)) {
                        conn = try ex.redialFresh(conn, req.origin);
                        sendSerialized(conn, head_bytes, payload) catch |send_err| return ex.fail(send_err);
                    } else {
                        return ex.fail(err);
                    }
                };
                ex.phase = .awaiting_head;
                ex.request_sent_at = zio.Timestamp.now(.awake);

                // Keep optional replay bytes until receiveHead() reads the first response byte.
                // Skip replay silently on OOM since the request is already on the wire.
                if (conn.reused and can_retry and payload.len <= pool.config.max_replay_body_bytes) {
                    ex.saveReplayStateBestEffort(gpa, head_bytes, &overflow_head, used_overflow, payload, req.origin);
                }
            },
            .stream_fixed, .stream_chunked => {
                if (use_expect_continue) {
                    const cont_res = try ex.sendHeadAndWaitContinue(&conn, req, head_bytes, false);
                    switch (cont_res) {
                        .@"continue" => {
                            ex.body_writer.init(conn.writer(), framing, ex.body_read_buf[0..2048]);
                            ex.has_body_writer = true;
                            ex.phase = .streaming_body;
                        },
                        .final_head => |early_head| {
                            var h = early_head;
                            h.keep_alive = false;
                            ex.body_writer.initEarlyRejected(conn.writer());
                            ex.has_body_writer = true;
                            ex.installHead(conn, h);
                        },
                    }
                } else {
                    sendSerialized(conn, head_bytes, "") catch |err| return ex.fail(err);
                    ex.body_writer.init(conn.writer(), framing, ex.body_read_buf[0..2048]);
                    ex.has_body_writer = true;
                    ex.phase = .streaming_body;
                }
            },
        }
    }

    fn saveReplayStateBestEffort(
        self: *PoolExchange,
        gpa: Allocator,
        head_bytes: []const u8,
        overflow_head: *Writer.Allocating,
        used_overflow: bool,
        payload: []const u8,
        origin: http.Origin,
    ) void {
        const saved_head = if (used_overflow)
            overflow_head.toOwnedSlice() catch return
        else
            gpa.dupe(u8, head_bytes) catch return;
        errdefer gpa.free(saved_head);

        const saved_body: ?[]u8 = if (payload.len > 0)
            gpa.dupe(u8, payload) catch {
                gpa.free(saved_head);
                return;
            }
        else
            null;

        const saved_origin = origin.dupeOwned(gpa) catch {
            if (saved_body) |b| gpa.free(b);
            gpa.free(saved_head);
            return;
        };

        self.replay_head = saved_head;
        self.replay_body = saved_body;
        self.origin_owned = saved_origin;
    }

    fn fail(self: *PoolExchange, err: anyerror) anyerror {
        self.phase = .failed;
        self.last_err = err;
        return err;
    }

    fn redialFresh(self: *PoolExchange, stale_conn: *Connection, origin: http.Origin) !*Connection {
        self.conn = null;
        self.pool.releaseConnection(stale_conn, false);
        const t_dial = zio.Timestamp.now(.awake);
        const fresh = self.pool.acquireConnection(origin, self.connect_timeout, true) catch |dial_err| {
            return self.fail(dial_err);
        };
        self.conn = fresh;
        self.connect_ns = zio.Timestamp.now(.awake).toNanoseconds() -| t_dial.toNanoseconds();
        self.recordConnTimings(fresh);
        return fresh;
    }

    fn recordConnTimings(self: *PoolExchange, conn: *const Connection) void {
        self.reused_conn = conn.reused;
        self.proxied_conn = conn.proxied;
        if (conn.reused) {
            self.dns_ns = 0;
            self.tcp_ns = 0;
            self.tls_ns = 0;
        } else {
            self.dns_ns = conn.connect_timings.dns_ns;
            self.tcp_ns = conn.connect_timings.tcp_ns;
            self.tls_ns = conn.connect_timings.tls_ns;
        }
    }

    fn sendHeadAndWaitContinue(
        self: *PoolExchange,
        conn_ptr: **Connection,
        req: Transport.ExchangeRequest,
        head_bytes: []const u8,
        can_retry: bool,
    ) !h1.ContinueResult {
        var conn = conn_ptr.*;
        var retried = false;

        while (true) {
            const step_res: anyerror!h1.ContinueResult = blk: {
                sendSerialized(conn, head_bytes, "") catch |err| break :blk err;
                self.request_sent_at = zio.Timestamp.now(.awake);
                break :blk waitForContinue(
                    self.pool.gpa,
                    conn,
                    req.method,
                    req.parse_options,
                    req.expect_continue_timeout.?,
                );
            };
            if (step_res) |cont| return cont else |err| {
                // Only treat timeout as "proceed with body" if zero bytes arrived on both
                // plaintext and underlying wire buffers, and clear stale Canceled errors.
                if (err == error.Timeout and conn.tryResetIdleReadAfterCancel()) return .@"continue";
                if (!retried and conn.reused and can_retry and isStaleConnectionError(err)) {
                    retried = true;
                    conn = try self.redialFresh(conn, req.origin);
                    conn_ptr.* = conn;
                    continue;
                }
                return self.fail(err);
            }
        }
    }

    fn clearReplayState(self: *PoolExchange) void {
        const gpa = self.pool.gpa;
        if (self.replay_head) |b| {
            gpa.free(b);
            self.replay_head = null;
        }
        if (self.replay_body) |b| {
            gpa.free(b);
            self.replay_body = null;
        }
        if (self.origin_owned) |*o| {
            o.deinitOwned(gpa);
            self.origin_owned = null;
        }
    }

    fn hasHead(self: *const PoolExchange) bool {
        return self.phase == .head_ready;
    }

    fn destroy(self: *PoolExchange) void {
        const gpa = self.pool.gpa;

        if (self.pool.config.trace) |trace| {
            if (self.trace_origin) |orig| {
                const total_ns = zio.Timestamp.now(.awake).toNanoseconds() -| self.started_at.toNanoseconds();
                const final_err: ?anyerror = self.last_err orelse
                    if (self.hasHead() and self.body_reader.err != null)
                        unwrapReadErrorImpl(self)
                    else if (self.has_body_writer and self.body_writer.err != null and
                        !(self.hasHead() and self.body_writer.err.? == error.EarlyResponse))
                        unwrapWriteErrorImpl(self)
                    else
                        null;
                trace.record(.{
                    .method = self.method,
                    .origin = orig,
                    .target = self.trace_target orelse "/",
                    .reused_connection = self.reused_conn,
                    .proxied = self.proxied_conn,
                    .dns_ns = self.dns_ns,
                    .tcp_ns = self.tcp_ns,
                    .tls_ns = self.tls_ns,
                    .connect_ns = self.connect_ns,
                    .ttfb_ns = self.ttfb_ns,
                    .total_ns = total_ns,
                    .status = self.head_status,
                    .err = final_err,
                });
            }
        }

        if (self.trace_origin) |*orig| {
            orig.deinitOwned(gpa);
            self.trace_origin = null;
        }
        if (self.trace_target) |t| {
            gpa.free(t);
            self.trace_target = null;
        }

        self.clearReplayState();

        if (self.hasHead()) {
            const reusable = !self.close_connection and
                self.head_keep_alive and
                self.body_reader.isComplete();
            self.response_head.deinit(gpa);
            if (self.conn) |conn| {
                self.conn = null;
                self.pool.releaseConnection(conn, reusable);
            }
        } else if (self.conn) |conn| {
            self.conn = null;
            self.pool.releaseConnection(conn, false);
        }

        if (self.registered_active) {
            self.pool.mutex.lockUncancelable();
            assert(self.pool.active_exchanges > 0);
            self.pool.active_exchanges -= 1;
            self.pool.mutex.unlock();
            self.registered_active = false;
        }

        gpa.destroy(self);
    }

    fn installHead(self: *PoolExchange, conn: *Connection, head: h1.ResponseHead) void {
        self.ttfb_ns = zio.Timestamp.now(.awake).toNanoseconds() -| self.request_sent_at.toNanoseconds();
        self.clearReplayState();
        self.head_keep_alive = head.keep_alive;
        self.head_status = head.status;
        self.response_head = head;
        self.body_reader.init(conn.reader(), head.framing, &self.body_read_buf);
        conn.setReadIdleTimeout(self.read_idle_timeout);
        self.phase = .head_ready;
    }

    fn writerImpl(ptr: *anyopaque) *Writer {
        const self: *PoolExchange = @ptrCast(@alignCast(ptr));
        assert(self.has_body_writer);
        return &self.body_writer.interface;
    }

    fn unwrapWriteErrorImpl(ptr: *const anyopaque) ?anyerror {
        const self: *const PoolExchange = @ptrCast(@alignCast(ptr));
        if (self.has_body_writer) {
            if (self.body_writer.err) |bw_err| {
                if (bw_err != error.WriteFailed) return bw_err;
            }
        }
        if (self.conn) |conn| return conn.unwrapWriteError();
        return null;
    }

    fn receiveHeadImpl(ptr: *anyopaque) anyerror!*const h1.ResponseHead {
        const self: *PoolExchange = @ptrCast(@alignCast(ptr));
        switch (self.phase) {
            .head_ready => return &self.response_head,
            .failed => return self.last_err orelse error.ConnectionClosed,
            .streaming_body, .awaiting_head => {},
        }

        var conn = self.conn orelse return self.fail(error.ConnectionClosed);

        if (self.phase == .streaming_body) {
            assert(self.has_body_writer);
            self.body_writer.finish() catch |err| {
                const unwrapped = if (err == error.WriteFailed)
                    conn.unwrapWriteError() orelse error.WriteFailed
                else
                    err;
                return self.fail(unwrapped);
            };
            self.has_body_writer = false;
            self.phase = .awaiting_head;
            self.request_sent_at = zio.Timestamp.now(.awake);
        }

        const head = readHeadTimed(self.pool.gpa, conn, self.method, self.parse_options, self.response_header_timeout) catch |err| blk: {
            if (self.replay_head != null and isStaleConnectionError(err)) {
                const replay_head = self.replay_head.?;
                const replay_body = self.replay_body orelse "";
                const retry_origin = self.origin_owned.?;

                conn = try self.redialFresh(conn, retry_origin);
                sendSerialized(conn, replay_head, replay_body) catch |send_err| return self.fail(send_err);
                self.request_sent_at = zio.Timestamp.now(.awake);
                self.clearReplayState();

                break :blk readHeadTimed(self.pool.gpa, conn, self.method, self.parse_options, self.response_header_timeout) catch |retry_err| {
                    return self.fail(retry_err);
                };
            }
            return self.fail(err);
        };

        self.installHead(conn, head);
        return &self.response_head;
    }

    fn readerImpl(ptr: *anyopaque) *Reader {
        const self: *PoolExchange = @ptrCast(@alignCast(ptr));
        assert(self.hasHead());
        return &self.body_reader.interface;
    }

    fn unwrapReadErrorImpl(ptr: *const anyopaque) ?anyerror {
        const self: *const PoolExchange = @ptrCast(@alignCast(ptr));
        if (self.hasHead()) {
            if (self.body_reader.err) |br_err| {
                if (br_err != error.ReadFailed) return br_err;
            }
        }
        if (self.conn) |conn| return conn.unwrapReadError();
        return null;
    }

    fn deinitImpl(ptr: *anyopaque) void {
        const self: *PoolExchange = @ptrCast(@alignCast(ptr));
        self.destroy();
    }
};

fn sendSerialized(conn: *Connection, head_bytes: []const u8, body_bytes: []const u8) !void {
    const w = conn.writer();
    w.writeAll(head_bytes) catch {
        return conn.unwrapWriteError() orelse error.WriteFailed;
    };
    if (body_bytes.len > 0) {
        w.writeAll(body_bytes) catch {
            return conn.unwrapWriteError() orelse error.WriteFailed;
        };
    }
    try conn.flush();
}

fn waitForContinue(
    gpa: Allocator,
    conn: *Connection,
    method: http.Method,
    opts: h1.ParseOptions,
    timeout: zio.Duration,
) !h1.ContinueResult {
    const Op = struct {
        fn run(alloc: Allocator, c: *Connection, m: http.Method, o: h1.ParseOptions) !h1.ContinueResult {
            return h1.readContinueOrFinalHead(alloc, c.reader(), m, o) catch |err| switch (err) {
                error.ReadFailed => return c.unwrapReadError() orelse error.ReadFailed,
                else => return err,
            };
        }
    };
    return zio.withTimeout(.{ .duration = timeout }, Op.run, .{ gpa, conn, method, opts });
}

fn readHeadTimed(
    gpa: Allocator,
    conn: *Connection,
    method: http.Method,
    opts: h1.ParseOptions,
    timeout: zio.Timeout,
) !h1.ResponseHead {
    const Op = struct {
        fn run(alloc: Allocator, c: *Connection, m: http.Method, o: h1.ParseOptions) !h1.ResponseHead {
            return h1.readResponseHead(alloc, c.reader(), m, o) catch |err| switch (err) {
                error.ReadFailed => return c.unwrapReadError() orelse error.ReadFailed,
                else => return err,
            };
        }
    };
    return zio.withTimeout(timeout, Op.run, .{ gpa, conn, method, opts });
}

fn formatAbsoluteHttpTarget(gpa: Allocator, origin: http.Origin, target: []const u8) ![]u8 {
    if (std.ascii.startsWithIgnoreCase(target, "http://") or
        std.ascii.startsWithIgnoreCase(target, "https://"))
    {
        return gpa.dupe(u8, target);
    }
    var out: Writer.Allocating = .init(gpa);
    errdefer out.deinit();

    try out.writer.writeAll("http://");
    try origin.writeHostHeader(&out.writer);
    if (target.len == 0 or std.mem.eql(u8, target, "*")) {
        try out.writer.writeAll("/");
    } else if (target[0] != '/') {
        try out.writer.writeByte('/');
        try out.writer.writeAll(target);
    } else {
        try out.writer.writeAll(target);
    }
    return out.toOwnedSlice();
}

fn isStaleConnectionError(err: anyerror) bool {
    return switch (err) {
        error.EndOfStream,
        error.ConnectionResetByPeer,
        error.ConnectionAborted,
        error.BrokenPipe,
        error.TlsConnectionTruncated,
        => true,
        else => false,
    };
}

// ===========================================================================
// Concurrency, Backpressure, Stale-Retry & Fault-Injection Tests
// ===========================================================================

const MockServer = @import("testing/MockServer.zig");

test "Pool reuses keep-alive connections and enforces max_conns_per_origin backpressure" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const Counter = struct {
        accepted: std.atomic.Value(usize) = .init(0),
        active: std.atomic.Value(usize) = .init(0),
        peak_active: std.atomic.Value(usize) = .init(0),

        fn handle(ctx: ?*anyopaque, stream: zio.net.Stream) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            _ = self.accepted.fetchAdd(1, .monotonic);

            var rbuf: [512]u8 = undefined;
            var wbuf: [512]u8 = undefined;
            var r = stream.reader(&rbuf);
            var w = stream.writer(&wbuf);

            while (true) {
                MockServer.drainHeaders(&r.interface) catch return;

                const cur = self.active.fetchAdd(1, .acq_rel) + 1;
                var prev = self.peak_active.load(.acquire);
                while (cur > prev) {
                    prev = self.peak_active.cmpxchgWeak(prev, cur, .acq_rel, .acquire) orelse break;
                }

                zio.sleep(.fromMilliseconds(15)) catch {
                    _ = self.active.fetchSub(1, .acq_rel);
                    return;
                };
                _ = self.active.fetchSub(1, .acq_rel);

                w.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") catch return;
                w.interface.flush() catch return;
            }
        }
    };

    var counter: Counter = .{};
    var srv: MockServer = undefined;
    try srv.start(&counter, Counter.handle);
    defer srv.stop();

    var pool = Pool.init(gpa, rt.io(), .{
        .max_conns_per_origin = 3,
        .max_idle_conns = 8,
        .max_idle_conns_per_origin = 3,
    });
    defer pool.deinit();

    const Worker = struct {
        fn run(p: *Pool, origin: http.Origin, alloc: Allocator) !void {
            const tr = p.transport();
            var ex = try tr.openExchange(.{
                .method = .GET,
                .origin = origin,
                .target = "/ping",
            });
            defer ex.deinit();

            const head = try ex.receiveHead();
            try std.testing.expectEqual(http.Status.ok, head.status);

            const body = try ex.reader().allocRemaining(alloc, .limited(64));
            defer alloc.free(body);
            try std.testing.expectEqualStrings("ok", body);
        }
    };

    var group: zio.Group = .init;
    defer group.cancel();

    // Launch 12 concurrent coroutines through a pool capped at 3 conns per origin.
    for (0..12) |_| {
        try group.spawn(Worker.run, .{ &pool, srv.origin(), gpa });
    }
    try group.wait();

    // Peak concurrent requests at the server MUST NEVER exceed max_conns_per_origin (3),
    // and total TCP connections accepted MUST be <= 3 thanks to keep-alive reuse.
    try std.testing.expect(counter.peak_active.load(.acquire) <= 3);
    try std.testing.expect(counter.accepted.load(.acquire) <= 3);

    const s = pool.stats();
    try std.testing.expectEqual(@as(usize, 0), s.total_in_flight);
    try std.testing.expect(s.total_idle >= 1 and s.total_idle <= 3);
}

test "Pool retries stale reused connection once for GET, but NEVER retries POST" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    // Server serves 1 response on connection #1 and then immediately closes the socket
    // (simulating server idle timeout closing a keep-alive connection while pooled).
    const StaleServer = struct {
        conn_count: std.atomic.Value(usize) = .init(0),

        fn handle(ctx: ?*anyopaque, stream: zio.net.Stream) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            const num = self.conn_count.fetchAdd(1, .acq_rel) + 1;

            var rbuf: [512]u8 = undefined;
            var wbuf: [512]u8 = undefined;
            var r = stream.reader(&rbuf);
            var w = stream.writer(&wbuf);

            // Serve exactly one request, claiming keep-alive, then close the TCP socket!
            MockServer.drainHeaders(&r.interface) catch return;
            var resp_buf: [128]u8 = undefined;
            const resp = std.fmt.bufPrint(
                &resp_buf,
                "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{d}",
                .{num},
            ) catch return;
            w.interface.writeAll(resp) catch return;
            w.interface.flush() catch return;
            // Closing here makes the pooled client socket stale on its next reuse.
        }
    };

    var st: StaleServer = .{};
    var srv: MockServer = undefined;
    try srv.start(&st, StaleServer.handle);
    defer srv.stop();

    var pool = Pool.init(gpa, rt.io(), .{});
    defer pool.deinit();
    const tr = pool.transport();

    // 1. First GET populates the pool with connection #1.
    {
        var ex = try tr.openExchange(.{ .method = .GET, .origin = srv.origin(), .target = "/a" });
        defer ex.deinit();
        _ = try ex.receiveHead();
        const body = try ex.reader().allocRemaining(gpa, .limited(16));
        defer gpa.free(body);
        try std.testing.expectEqualStrings("1", body);
    }

    // Give the server coroutine a moment to close connection #1.
    try zio.sleep(.fromMilliseconds(20));

    // 2. Second GET picks stale connection #1, sees EOF, transparently retries on connection #2!
    {
        var ex = try tr.openExchange(.{ .method = .GET, .origin = srv.origin(), .target = "/b" });
        defer ex.deinit();
        const head = try ex.receiveHead();
        try std.testing.expectEqual(http.Status.ok, head.status);
        const body = try ex.reader().allocRemaining(gpa, .limited(16));
        defer gpa.free(body);
        try std.testing.expectEqualStrings("2", body);
    }

    try zio.sleep(.fromMilliseconds(20));

    // 3. POST picks stale connection #2 -> MUST NOT auto-retry (non-idempotent)!
    {
        var ex = try tr.openExchange(.{
            .method = .POST,
            .origin = srv.origin(),
            .target = "/orders",
            .body = .{ .bytes = "pay=100" },
        });
        defer ex.deinit();
        const res = ex.receiveHead();
        try std.testing.expect(std.meta.isError(res));
    }

    // Server must only have accepted 2 connections total (no 3rd connection dialed for POST).
    try std.testing.expectEqual(@as(usize, 2), st.conn_count.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), pool.stats().total_in_flight);
}

test "Pool discards tainted connection when body is unread or response_header_timeout fires" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const FaultHandler = struct {
        fn handle(_: ?*anyopaque, stream: zio.net.Stream) void {
            var rbuf: [256]u8 = undefined;
            var wbuf: [256]u8 = undefined;
            var r = stream.reader(&rbuf);
            var w = stream.writer(&wbuf);

            var line_buf: [128]u8 = undefined;
            const req_line = MockServer.readRequestHead(&r.interface, &line_buf) catch return;

            if (std.mem.startsWith(u8, req_line, "GET /slow ")) {
                zio.sleep(.fromSeconds(5)) catch {};
                return;
            }

            w.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789") catch return;
            w.interface.flush() catch return;
            zio.sleep(.fromMilliseconds(100)) catch {};
        }
    };

    var srv: MockServer = undefined;
    try srv.start(null, FaultHandler.handle);
    defer srv.stop();

    var pool = Pool.init(gpa, rt.io(), .{});
    defer pool.deinit();
    const tr = pool.transport();

    // Case A: Caller drops Exchange without draining the 10-byte body -> MUST discard, NOT pool.
    {
        var ex = try tr.openExchange(.{ .method = .GET, .origin = srv.origin(), .target = "/unread" });
        defer ex.deinit();
        _ = try ex.receiveHead();
        // Deliberately do NOT read the body!
    }
    try std.testing.expectEqual(@as(usize, 0), pool.stats().total_idle);
    try std.testing.expectEqual(@as(usize, 0), pool.stats().total_in_flight);

    // Case B: response_header_timeout fires -> returns error.Timeout and discards connection cleanly.
    {
        var ex = try tr.openExchange(.{
            .method = .GET,
            .origin = srv.origin(),
            .target = "/slow",
            .response_header_timeout = .fromMilliseconds(30),
        });
        defer ex.deinit();
        try std.testing.expectError(error.Timeout, ex.receiveHead());
    }
    try std.testing.expectEqual(@as(usize, 0), pool.stats().total_idle);
    try std.testing.expectEqual(@as(usize, 0), pool.stats().total_in_flight);
}

test "Pool streaming chunked upload auto-finishes in receiveHead" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const EchoChunkedHandler = struct {
        fn handle(_: ?*anyopaque, stream: zio.net.Stream) void {
            var rbuf: [1024]u8 = undefined;
            var wbuf: [1024]u8 = undefined;
            var r = stream.reader(&rbuf);
            var w = stream.writer(&wbuf);

            MockServer.drainHeaders(&r.interface) catch return;
            // Read chunked request body using our own h1.BodyReader!
            var bbuf: [64]u8 = undefined;
            var br: h1.BodyReader = undefined;
            br.init(&r.interface, .chunked, &bbuf);

            var out: [64]u8 = undefined;
            var total: usize = 0;
            while (true) {
                const n = br.interface.readSliceShort(out[total..]) catch break;
                if (n == 0) break;
                total += n;
            }

            w.interface.print(
                "HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n{s}",
                .{ total, out[0..total] },
            ) catch return;
            w.interface.flush() catch return;
            zio.sleep(.fromMilliseconds(100)) catch {};
        }
    };

    var srv: MockServer = undefined;
    try srv.start(null, EchoChunkedHandler.handle);
    defer srv.stop();

    var pool = Pool.init(gpa, rt.io(), .{});
    defer pool.deinit();

    {
        var ex = try pool.transport().openExchange(.{
            .method = .POST,
            .origin = srv.origin(),
            .target = "/upload",
            .body = .stream_chunked,
        });
        defer ex.deinit();
        try ex.writer().writeAll("part1-");
        try ex.writer().writeAll("part2");
        // No manual finish() required — receiveHead() auto-finishes the chunked stream!
        const head = try ex.receiveHead();
        try std.testing.expectEqual(http.Status.ok, head.status);

        const body = try ex.reader().allocRemaining(gpa, .limited(64));
        defer gpa.free(body);
        try std.testing.expectEqualStrings("part1-part2", body);
    }

    try std.testing.expectEqual(@as(usize, 1), pool.stats().total_idle);
}

test "Pool routes plain HTTP through forward proxy using absolute-form target, Proxy-Authorization, and keep-alive" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const ProxyState = struct {
        accepted: std.atomic.Value(usize) = .init(0),
        saw_abs_target: std.atomic.Value(bool) = .init(false),
        saw_proxy_auth: std.atomic.Value(bool) = .init(false),

        fn handle(ctx: ?*anyopaque, stream: zio.net.Stream) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            _ = self.accepted.fetchAdd(1, .acq_rel);

            var rbuf: [1024]u8 = undefined;
            var wbuf: [1024]u8 = undefined;
            var r = stream.reader(&rbuf);
            var w = stream.writer(&wbuf);

            while (true) {
                const req_line = r.interface.takeDelimiterInclusive('\n') catch return;
                if (std.mem.eql(u8, req_line, "GET http://upstream.example.test:8080/hello?x=1 HTTP/1.1\r\n")) {
                    self.saw_abs_target.store(true, .release);
                }
                while (true) {
                    const line = r.interface.takeDelimiterInclusive('\n') catch return;
                    if (std.mem.eql(u8, line, "\r\n")) break;
                    if (std.mem.eql(u8, line, "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n")) {
                        self.saw_proxy_auth.store(true, .release);
                    }
                }
                w.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nvia-proxy") catch return;
                w.interface.flush() catch return;
            }
        }
    };

    var st: ProxyState = .{};
    var proxy_srv: MockServer = undefined;
    try proxy_srv.start(&st, ProxyState.handle);
    defer proxy_srv.stop();

    var pool = Pool.init(gpa, rt.io(), .{
        .proxy = .{
            .host = "127.0.0.1",
            .port = proxy_srv.port(),
            .protocol = .{ .http = .{ .authorization = "Basic dXNlcjpwYXNz" } },
        },
    });
    defer pool.deinit();

    const origins = [_]http.Origin{
        .initNet(.http, "upstream.example.test", 8080),
        .initNet(.http, "other.example.test", 80),
    };

    // Send requests to distinct upstream hosts through the proxy; both share 1 keep-alive proxy connection & bucket!
    for (origins) |orig| {
        var ex = try pool.transport().openExchange(.{
            .method = .GET,
            .origin = orig,
            .target = "/hello?x=1",
        });
        defer ex.deinit();
        const head = try ex.receiveHead();
        try std.testing.expectEqual(http.Status.ok, head.status);
        const body = try ex.reader().allocRemaining(gpa, .limited(64));
        defer gpa.free(body);
        try std.testing.expectEqualStrings("via-proxy", body);
    }

    try std.testing.expect(st.saw_abs_target.load(.acquire));
    try std.testing.expect(st.saw_proxy_auth.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), st.accepted.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), pool.stats().origin_count);
}

test "Pool establishes HTTPS CONNECT tunnel (407 rejection and 200 -> in-place TLS ClientHello upgrade)" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    // Case A: Proxy rejects CONNECT with 407 Proxy Authentication Required.
    {
        const Reject407 = struct {
            saw_connect: std.atomic.Value(bool) = .init(false),
            fn handle(ctx: ?*anyopaque, stream: zio.net.Stream) void {
                const self: *@This() = @ptrCast(@alignCast(ctx.?));
                var rbuf: [512]u8 = undefined;
                var wbuf: [512]u8 = undefined;
                var r = stream.reader(&rbuf);
                var w = stream.writer(&wbuf);

                var line_buf: [128]u8 = undefined;
                const req_line = MockServer.readRequestHead(&r.interface, &line_buf) catch return;
                if (std.mem.eql(u8, req_line, "CONNECT secret.example.test:8443 HTTP/1.1\r\n")) {
                    self.saw_connect.store(true, .release);
                }
                w.interface.writeAll("HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n") catch return;
                w.interface.flush() catch return;
            }
        };

        var st: Reject407 = .{};
        var srv: MockServer = undefined;
        try srv.start(&st, Reject407.handle);
        defer srv.stop();

        var pool = Pool.init(gpa, rt.io(), .{
            .tls = .no_verification,
            .proxy = .{ .host = "127.0.0.1", .port = srv.port() },
        });
        defer pool.deinit();

        const target: http.Origin = .initNet(.https, "secret.example.test", 8443);
        try std.testing.expectError(
            error.ProxyAuthRequired,
            pool.transport().openExchange(.{ .method = .GET, .origin = target }),
        );
        try std.testing.expect(st.saw_connect.load(.acquire));
    }

    // Case B: Proxy replies 200 Connection Established and verifies client immediately
    // begins a TLS handshake record (0x16 = Handshake) on the exact same TCP socket.
    {
        const TunnelVerifier = struct {
            saw_connect: std.atomic.Value(bool) = .init(false),
            saw_tls_client_hello: std.atomic.Value(bool) = .init(false),

            fn handle(ctx: ?*anyopaque, stream: zio.net.Stream) void {
                const self: *@This() = @ptrCast(@alignCast(ctx.?));
                var rbuf: [512]u8 = undefined;
                var wbuf: [512]u8 = undefined;
                var r = stream.reader(&rbuf);
                var w = stream.writer(&wbuf);

                var line_buf: [128]u8 = undefined;
                const req_line = MockServer.readRequestHead(&r.interface, &line_buf) catch return;
                if (std.mem.eql(u8, req_line, "CONNECT secret.example.test:443 HTTP/1.1\r\n")) {
                    self.saw_connect.store(true, .release);
                }
                w.interface.writeAll("HTTP/1.1 200 Connection Established\r\n\r\n") catch return;
                w.interface.flush() catch return;

                // First byte after 200 MUST be TLS Record Type 0x16 (Handshake / ClientHello).
                const first_tls_byte = r.interface.takeByte() catch return;
                if (first_tls_byte == 0x16) {
                    self.saw_tls_client_hello.store(true, .release);
                }
            }
        };

        var st: TunnelVerifier = .{};
        var srv: MockServer = undefined;
        try srv.start(&st, TunnelVerifier.handle);
        defer srv.stop();

        var pool = Pool.init(gpa, rt.io(), .{
            .tls = .no_verification,
            .proxy = .{ .host = "127.0.0.1", .port = srv.port() },
        });
        defer pool.deinit();

        const target: http.Origin = .initNet(.https, "secret.example.test", 443);
        // Proxy closes right after verifying the TLS ClientHello byte -> clean error, 0 leaks.
        const res = pool.transport().openExchange(.{ .method = .GET, .origin = target });
        try std.testing.expect(std.meta.isError(res));
        try std.testing.expect(st.saw_connect.load(.acquire));
        try std.testing.expect(st.saw_tls_client_hello.load(.acquire));
        try std.testing.expectEqual(@as(usize, 0), pool.stats().total_in_flight);
    }
}

test "Pool Trace emits per-exchange timing and connection reuse metrics" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const FastServer = struct {
        fn handle(_: ?*anyopaque, stream: zio.net.Stream) void {
            var rbuf: [512]u8 = undefined;
            var wbuf: [512]u8 = undefined;
            var r = stream.reader(&rbuf);
            var w = stream.writer(&wbuf);
            while (true) {
                MockServer.drainHeaders(&r.interface) catch return;
                w.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") catch return;
                w.interface.flush() catch return;
            }
        }
    };

    var srv: MockServer = undefined;
    try srv.start(null, FastServer.handle);
    defer srv.stop();

    const Recorder = struct {
        count: usize = 0,
        reused: [2]bool = .{ false, false },
        statuses: [2]?http.Status = .{ null, null },
        ok: bool = true,

        fn onExchange(ctx: ?*anyopaque, m: Transport.ExchangeMetrics) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (self.count < 2) {
                self.reused[self.count] = m.reused_connection;
                self.statuses[self.count] = m.status;
                if (m.err != null or m.total_ns < m.ttfb_ns) self.ok = false;
                if (m.reused_connection) {
                    if (m.dns_ns != 0 or m.tcp_ns != 0 or m.tls_ns != 0) self.ok = false;
                } else {
                    if (m.connect_ns < m.tcp_ns) self.ok = false;
                }
            }
            self.count += 1;
        }
    };

    var rec: Recorder = .{};
    var pool = Pool.init(gpa, rt.io(), .{
        .trace = .{
            .ctx = &rec,
            .on_exchange = Recorder.onExchange,
        },
    });
    defer pool.deinit();

    for (0..2) |_| {
        var ex = try pool.transport().openExchange(.{
            .method = .GET,
            .origin = srv.origin(),
            .target = "/trace",
        });
        defer ex.deinit();
        _ = try ex.receiveHead();
        const body = try ex.reader().allocRemaining(gpa, .limited(32));
        defer gpa.free(body);
    }

    try std.testing.expect(rec.ok);
    try std.testing.expectEqual(@as(usize, 2), rec.count);
    try std.testing.expect(!rec.reused[0]); // 1st request dialed fresh TCP
    try std.testing.expect(rec.reused[1]); // 2nd request reused keep-alive connection
    try std.testing.expectEqual(@as(?http.Status, .ok), rec.statuses[0]);
    try std.testing.expectEqual(@as(?http.Status, .ok), rec.statuses[1]);
}

test "Pool reclaims empty OriginBuckets on LRU eviction and pruneExpired" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const ProxyOk = struct {
        fn handle(_: ?*anyopaque, stream: zio.net.Stream) void {
            var rbuf: [512]u8 = undefined;
            var wbuf: [512]u8 = undefined;
            var r = stream.reader(&rbuf);
            var w = stream.writer(&wbuf);
            while (true) {
                MockServer.drainHeaders(&r.interface) catch return;
                w.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") catch return;
                w.interface.flush() catch return;
            }
        }
    };

    var srv1: MockServer = undefined;
    var srv2: MockServer = undefined;
    var srv3: MockServer = undefined;
    try srv1.start(null, ProxyOk.handle);
    defer srv1.stop();
    try srv2.start(null, ProxyOk.handle);
    defer srv2.stop();
    try srv3.start(null, ProxyOk.handle);
    defer srv3.stop();

    var pool = Pool.init(gpa, rt.io(), .{
        .max_idle_conns = 2,
        .max_idle_time = .fromMilliseconds(20),
    });
    defer pool.deinit();

    // Contact 3 distinct direct Origins; global LRU cap = 2 MUST evict srv1 and reclaim its empty bucket.
    const origins = [_]http.Origin{ srv1.origin(), srv2.origin(), srv3.origin() };
    for (origins) |orig| {
        var ex = try pool.transport().openExchange(.{
            .method = .GET,
            .origin = orig,
            .target = "/",
        });
        defer ex.deinit();
        _ = try ex.receiveHead();
        const body = try ex.reader().allocRemaining(gpa, .limited(16));
        defer gpa.free(body);
    }

    const s1 = pool.stats();
    try std.testing.expectEqual(@as(usize, 2), s1.total_idle);
    try std.testing.expectEqual(@as(usize, 2), s1.origin_count);

    try zio.sleep(.fromMilliseconds(30));
    try std.testing.expectEqual(@as(usize, 2), pool.pruneExpired());
    try std.testing.expectEqual(@as(usize, 0), pool.stats().origin_count);
}

test "Pool Expect: 100-continue handles buffered and streaming chunked uploads (100 approve & 413 early reject)" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const ExpectServer = struct {
        saw_body_on_reject: std.atomic.Value(bool) = .init(false),

        fn handle(ctx: ?*anyopaque, stream: zio.net.Stream) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            var rbuf: [1024]u8 = undefined;
            var wbuf: [1024]u8 = undefined;
            var r = stream.reader(&rbuf);
            var w = stream.writer(&wbuf);

            var req_buf: [128]u8 = undefined;
            const first = r.interface.takeDelimiterInclusive('\n') catch return;
            const rlen = @min(first.len, req_buf.len);
            @memcpy(req_buf[0..rlen], first[0..rlen]);
            const req_line = req_buf[0..rlen];

            var cl: usize = 0;
            var is_chunked = false;
            while (true) {
                const line = r.interface.takeDelimiterInclusive('\n') catch return;
                if (std.mem.eql(u8, line, "\r\n")) break;
                if (std.ascii.startsWithIgnoreCase(line, "Content-Length:")) {
                    const v = std.mem.trim(u8, line["Content-Length:".len..], " \t\r\n");
                    cl = std.fmt.parseInt(usize, v, 10) catch 0;
                } else if (std.ascii.startsWithIgnoreCase(line, "Transfer-Encoding:")) {
                    is_chunked = true;
                }
            }

            if (std.mem.startsWith(u8, req_line, "POST /reject ") or std.mem.startsWith(u8, req_line, "PUT /deny ")) {
                w.interface.writeAll("HTTP/1.1 413 Content Too Large\r\nContent-Length: 8\r\nConnection: close\r\n\r\ntoo-big!") catch return;
                w.interface.flush() catch return;
                // Client must NOT send the body after 413.
                r.timeout = .fromMilliseconds(20);
                var probe: [1]u8 = undefined;
                if ((r.interface.readSliceShort(&probe) catch 0) > 0) {
                    self.saw_body_on_reject.store(true, .release);
                }
                return;
            }

            // Approve upload with 100 Continue, then read full body and echo it back.
            w.interface.writeAll("HTTP/1.1 100 Continue\r\n\r\n") catch return;
            w.interface.flush() catch return;

            var body_buf: [64]u8 = undefined;
            var total: usize = 0;
            if (is_chunked) {
                var br: h1.BodyReader = undefined;
                var bbuf: [128]u8 = undefined;
                br.init(&r.interface, .chunked, &bbuf);
                while (true) {
                    const n = br.interface.readSliceShort(body_buf[total..]) catch return;
                    if (n == 0) break;
                    total += n;
                }
            } else {
                total = cl;
                r.interface.readSliceAll(body_buf[0..total]) catch return;
            }
            w.interface.print("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {d}\r\n\r\n{s}", .{ total, body_buf[0..total] }) catch return;
            w.interface.flush() catch return;
        }
    };

    var st: ExpectServer = .{};
    var srv: MockServer = undefined;
    try srv.start(&st, ExpectServer.handle);
    defer srv.stop();

    var pool = Pool.init(gpa, rt.io(), .{});
    defer pool.deinit();

    // Case 1: Buffered upload approved with 100 Continue
    {
        var ex = try pool.transport().openExchange(.{
            .method = .POST,
            .origin = srv.origin(),
            .target = "/ok",
            .body = .{ .bytes = "upload-payload" },
            .expect_continue_timeout = .fromSeconds(1),
        });
        defer ex.deinit();
        const head = try ex.receiveHead();
        try std.testing.expectEqual(http.Status.ok, head.status);
        const body = try ex.reader().allocRemaining(gpa, .limited(64));
        defer gpa.free(body);
        try std.testing.expectEqualStrings("upload-payload", body);
    }

    // Case 2: Buffered upload rejected early with 413 before client sends body
    {
        var ex = try pool.transport().openExchange(.{
            .method = .POST,
            .origin = srv.origin(),
            .target = "/reject",
            .body = .{ .bytes = "huge-unwanted-body" },
            .expect_continue_timeout = .fromSeconds(1),
        });
        defer ex.deinit();
        const head = try ex.receiveHead();
        try std.testing.expectEqual(http.Status.payload_too_large, head.status);
        const body = try ex.reader().allocRemaining(gpa, .limited(64));
        defer gpa.free(body);
        try std.testing.expectEqualStrings("too-big!", body);
    }

    // Case 3: Streaming chunked upload approved with 100 Continue
    {
        var ex = try pool.transport().openExchange(.{
            .method = .PUT,
            .origin = srv.origin(),
            .target = "/allow",
            .body = .stream_chunked,
            .expect_continue_timeout = .fromMilliseconds(500),
        });
        defer ex.deinit();
        try ex.writer().writeAll("hello ");
        try ex.writer().writeAll("world!");
        const head = try ex.receiveHead();
        try std.testing.expectEqual(http.Status.ok, head.status);
        const body = try ex.reader().allocRemaining(gpa, .limited(32));
        defer gpa.free(body);
        try std.testing.expectEqualStrings("hello world!", body);
    }

    // Case 4: Streaming chunked upload rejected early with 413 -> writer fails fast with error.EarlyResponse
    {
        var ex = try pool.transport().openExchange(.{
            .method = .PUT,
            .origin = srv.origin(),
            .target = "/deny",
            .body = .stream_chunked,
            .expect_continue_timeout = .fromMilliseconds(500),
        });
        defer ex.deinit();
        try std.testing.expectError(error.WriteFailed, ex.writer().writeAll("should not send"));
        try std.testing.expectEqual(@as(?anyerror, error.EarlyResponse), ex.unwrapWriteError());

        const head = try ex.receiveHead();
        try std.testing.expectEqual(http.Status.payload_too_large, head.status);
        const body = try ex.reader().allocRemaining(gpa, .limited(32));
        defer gpa.free(body);
        try std.testing.expectEqualStrings("too-big!", body);
    }
    try std.testing.expect(!st.saw_body_on_reject.load(.acquire));
}

test "Pool enforces per-read idle timeout against mid-body Slowloris stall" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const SlowBodyServer = struct {
        fn handle(_: ?*anyopaque, stream: zio.net.Stream) void {
            var rbuf: [256]u8 = undefined;
            var wbuf: [256]u8 = undefined;
            var r = stream.reader(&rbuf);
            var w = stream.writer(&wbuf);

            MockServer.drainHeaders(&r.interface) catch return;
            // Send valid headers + first 3 bytes of a 10-byte body, then stall!
            w.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc") catch return;
            w.interface.flush() catch return;
            zio.sleep(.fromSeconds(5)) catch {};
        }
    };

    var srv: MockServer = undefined;
    try srv.start(null, SlowBodyServer.handle);
    defer srv.stop();

    var pool = Pool.init(gpa, rt.io(), .{});
    defer pool.deinit();

    var ex = try pool.transport().openExchange(.{
        .method = .GET,
        .origin = srv.origin(),
        .target = "/drip",
        .read_idle_timeout = .fromMilliseconds(25),
    });
    defer ex.deinit();

    _ = try ex.receiveHead();
    var buf: [16]u8 = undefined;
    // First read gets the initial 3 available bytes cleanly
    const n1 = try ex.reader().readSliceShort(buf[0..3]);
    try std.testing.expectEqual(@as(usize, 3), n1);
    try std.testing.expectEqualStrings("abc", buf[0..3]);
    // Next read stalls and triggers per-read idle timeout -> error.Timeout!
    try std.testing.expectError(error.ReadFailed, ex.reader().readSliceShort(&buf));
    try std.testing.expectEqual(@as(?anyerror, error.Timeout), ex.unwrapReadError());
}

test "Pool 48-coroutine concurrency stress with mixed fast, slow, and canceled requests" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const StressServer = struct {
        fn handle(_: ?*anyopaque, stream: zio.net.Stream) void {
            var rbuf: [512]u8 = undefined;
            var wbuf: [512]u8 = undefined;
            var r = stream.reader(&rbuf);
            var w = stream.writer(&wbuf);

            while (true) {
                var line_buf: [128]u8 = undefined;
                const req_line = MockServer.readRequestHead(&r.interface, &line_buf) catch return;
                if (std.mem.startsWith(u8, req_line, "GET /slow ")) {
                    zio.sleep(.fromMilliseconds(60)) catch return;
                }
                w.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") catch return;
                w.interface.flush() catch return;
            }
        }
    };

    var srv: MockServer = undefined;
    try srv.start(null, StressServer.handle);
    defer srv.stop();

    var pool = Pool.init(gpa, rt.io(), .{
        .max_conns_per_origin = 6,
        .max_idle_conns = 6,
        .max_idle_conns_per_origin = 6,
    });
    defer pool.deinit();

    const Worker = struct {
        fn run(p: *Pool, origin: http.Origin, alloc: Allocator, idx: usize, ok_count: *std.atomic.Value(usize)) !void {
            const is_slow = (idx % 4 == 0);
            var ex = p.transport().openExchange(.{
                .method = .GET,
                .origin = origin,
                .target = if (is_slow) "/slow" else "/fast",
                .connect_timeout = .fromMilliseconds(500),
                .response_header_timeout = if (is_slow) .fromMilliseconds(15) else .fromMilliseconds(500),
            }) catch |err| switch (err) {
                error.Timeout => return,
                else => return err,
            };
            defer ex.deinit();

            _ = ex.receiveHead() catch |err| switch (err) {
                error.Timeout => return,
                else => return err,
            };
            const body = try ex.reader().allocRemaining(alloc, .limited(32));
            defer alloc.free(body);
            try std.testing.expectEqualStrings("ok", body);
            _ = ok_count.fetchAdd(1, .acq_rel);
        }
    };

    var ok_count: std.atomic.Value(usize) = .init(0);
    var group: zio.Group = .init;
    defer group.cancel();
    for (0..48) |i| {
        try group.spawn(Worker.run, .{ &pool, srv.origin(), gpa, i, &ok_count });
    }
    try group.wait();

    try std.testing.expect(ok_count.load(.acquire) >= 36);
    try std.testing.expectEqual(@as(usize, 0), pool.stats().total_in_flight);
}

test "Pool waiter cancel reclaims empty bucket, deinit drains waiters safely, and Reaper prunes idle conns" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const HoldServer = struct {
        fn handle(_: ?*anyopaque, stream: zio.net.Stream) void {
            var rbuf: [512]u8 = undefined;
            var wbuf: [512]u8 = undefined;
            var r = stream.reader(&rbuf);
            var w = stream.writer(&wbuf);

            while (true) {
                MockServer.drainHeaders(&r.interface) catch return;
                w.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") catch return;
                w.interface.flush() catch return;
            }
        }
    };

    var srv: MockServer = undefined;
    try srv.start(null, HoldServer.handle);
    defer srv.stop();

    // 1. Canceled waiter reclaims empty bucket + Reaper automatically prunes expired idle conns
    {
        var pool = Pool.init(gpa, rt.io(), .{
            .max_conns_per_origin = 1,
            .max_idle_conns = 1,
            .max_idle_time = .fromMilliseconds(20),
        });
        defer pool.deinit();

        var reaper = try pool.startReaper(.fromMilliseconds(10));
        defer reaper.stop();

        // Hold the sole slot with close_connection=true so releasing does not pool it.
        var ex1 = try pool.transport().openExchange(.{
            .method = .GET,
            .origin = srv.origin(),
            .target = "/",
            .close_connection = true,
        });

        // Spawn a second request that parks on bucket.cond and times out after 15ms.
        const Waiter = struct {
            err: ?anyerror = null,
            fn run(self: *@This(), p: *Pool, orig: http.Origin) void {
                var ex2 = p.transport().openExchange(.{
                    .method = .GET,
                    .origin = orig,
                    .target = "/",
                    .connect_timeout = .fromMilliseconds(15),
                }) catch |err| {
                    self.err = err;
                    return;
                };
                ex2.deinit();
            }
        };
        var w_state: Waiter = .{};
        var h = try zio.spawn(Waiter.run, .{ &w_state, &pool, srv.origin() });
        try zio.sleep(.fromMilliseconds(5));
        // Cancel waiter explicitly while ex1 is held, then drop ex1 -> empty bucket is reclaimed.
        h.cancel();
        h.join();
        try std.testing.expectEqual(@as(?anyerror, error.Canceled), w_state.err);
        ex1.deinit();
        try std.testing.expectEqual(@as(usize, 0), pool.stats().origin_count);

        // Open a keep-alive request and let background Reaper auto-prune it.
        {
            var ex3 = try pool.transport().openExchange(.{
                .method = .GET,
                .origin = srv.origin(),
                .target = "/",
            });
            defer ex3.deinit();
            _ = try ex3.receiveHead();
            const body = try ex3.reader().allocRemaining(gpa, .limited(16));
            defer gpa.free(body);
        }
        try std.testing.expectEqual(@as(usize, 1), pool.stats().total_idle);
        try zio.sleep(.fromMilliseconds(50));
        try std.testing.expectEqual(@as(usize, 0), pool.stats().total_idle);
        try std.testing.expectEqual(@as(usize, 0), pool.stats().origin_count);
    }

    // 2. Pool.close() + Pool.deinit() safely wakes parked waiters with error.PoolClosed (zero UAF).
    {
        var pool = Pool.init(gpa, rt.io(), .{
            .max_conns_per_origin = 1,
            .max_idle_conns = 0,
        });

        var ex_hold = try pool.transport().openExchange(.{
            .method = .GET,
            .origin = srv.origin(),
            .target = "/",
            .close_connection = true,
        });

        const Parked = struct {
            err: ?anyerror = null,
            fn run(self: *@This(), p: *Pool, orig: http.Origin) void {
                var ex = p.transport().openExchange(.{
                    .method = .GET,
                    .origin = orig,
                    .target = "/",
                }) catch |err| {
                    self.err = err;
                    return;
                };
                ex.deinit();
            }
        };
        var parked: Parked = .{};
        var h = try zio.spawn(Parked.run, .{ &parked, &pool, srv.origin() });
        try zio.sleep(.fromMilliseconds(10));

        pool.close();
        h.join();
        try std.testing.expectEqual(@as(?anyerror, error.PoolClosed), parked.err);

        ex_hold.deinit();
        pool.deinit();
    }
}

test "Pool isolates forward-proxy buckets from direct buckets" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const OkServer = struct {
        accepted: std.atomic.Value(usize) = .init(0),
        fn handle(ctx: ?*anyopaque, stream: zio.net.Stream) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            _ = self.accepted.fetchAdd(1, .acq_rel);
            var rbuf: [512]u8 = undefined;
            var wbuf: [512]u8 = undefined;
            var r = stream.reader(&rbuf);
            var w = stream.writer(&wbuf);
            while (true) {
                MockServer.drainHeaders(&r.interface) catch return;
                w.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") catch return;
                w.interface.flush() catch return;
            }
        }
    };

    var st: OkServer = .{};
    var srv: MockServer = undefined;
    try srv.start(&st, OkServer.handle);
    defer srv.stop();

    // Configure srv as HTTP forward proxy, with `no_proxy = {"127.0.0.1"}` so direct requests to
    // 127.0.0.1:<port> go direct while requests to `http://upstream.example` go via forward proxy.
    var pool = Pool.init(gpa, rt.io(), .{
        .proxy = .{
            .host = "127.0.0.1",
            .port = srv.port(),
            .no_proxy = &.{"127.0.0.1"},
        },
    });
    defer pool.deinit();

    // 1. Proxied request to http://upstream.example -> (.http_forward_proxy, 127.0.0.1:port)
    {
        var ex = try pool.transport().openExchange(.{
            .method = .GET,
            .origin = .initNet(.http, "upstream.example", 80),
            .target = "/via-proxy",
        });
        defer ex.deinit();
        _ = try ex.receiveHead();
        const body = try ex.reader().allocRemaining(gpa, .limited(16));
        defer gpa.free(body);
        try std.testing.expectEqualStrings("ok", body);
    }

    // 2. Direct request to 127.0.0.1:port -> (.direct_or_tunnel, 127.0.0.1:port) must not reuse proxy bucket.
    {
        var ex = try pool.transport().openExchange(.{
            .method = .GET,
            .origin = srv.origin(),
            .target = "/direct",
        });
        defer ex.deinit();
        _ = try ex.receiveHead();
        const body = try ex.reader().allocRemaining(gpa, .limited(16));
        defer gpa.free(body);
        try std.testing.expectEqualStrings("ok", body);
    }

    // Two distinct buckets and two distinct TCP connections prove zero cross-role collision!
    try std.testing.expectEqual(@as(usize, 2), st.accepted.load(.acquire));
    try std.testing.expectEqual(@as(usize, 2), pool.stats().origin_count);
}

test "Pool offline HTTPS TLS 1.3 keep-alive pooling, setProxy PoolBusy guard, and startReaper(0) validation" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const tls_fixtures = @import("testing/tls_fixtures.zig");
    const tls_config = @import("tls_config.zig");

    const HttpsCounter = struct {
        handshakes: std.atomic.Value(u32) = .init(0),
        requests: std.atomic.Value(u32) = .init(0),

        fn handle(ctx: ?*anyopaque, tls_stream: *MockServer.TlsStream) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            _ = self.handshakes.fetchAdd(1, .acq_rel);
            while (true) {
                MockServer.drainHeaders(tls_stream.reader()) catch return;
                _ = self.requests.fetchAdd(1, .acq_rel);
                tls_stream.writer().writeAll("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhttps") catch return;
                tls_stream.flush() catch return;
            }
        }
    };

    var srv_cert = try tls_config.CertKeyPair.fromPem(gpa, tls_fixtures.server_crt, tls_fixtures.server_key);
    defer srv_cert.deinit(gpa);

    var ca: tls_config.CaStore = .init;
    defer ca.deinit(gpa);
    try ca.addCertsFromPem(gpa, rt.io(), tls_fixtures.ca_crt);

    var st: HttpsCounter = .{};
    var srv: MockServer = undefined;
    try srv.startTls(gpa, .{
        .identity = .{ .static = &srv_cert },
        .io = rt.io(),
    }, &st, HttpsCounter.handle);
    defer srv.stop();

    var pool = Pool.init(gpa, rt.io(), .{
        .tls = .customCa(&ca),
    });
    defer pool.deinit();

    // startReaper rejects 0 interval.
    try std.testing.expectError(error.InvalidInterval, pool.startReaper(.zero));

    const https_origin: http.Origin = .initNet(.https, "localhost", srv.port());

    // First HTTPS exchange dials TLS 1.3; while active, setProxy MUST return error.PoolBusy!
    {
        var ex1 = try pool.transport().openExchange(.{
            .method = .GET,
            .origin = https_origin,
            .target = "/1",
        });
        defer ex1.deinit();

        try std.testing.expectError(error.PoolBusy, pool.setProxy("http://127.0.0.1:8080"));
        _ = try ex1.receiveHead();
        const body = try ex1.reader().allocRemaining(gpa, .limited(32));
        defer gpa.free(body);
        try std.testing.expectEqualStrings("https", body);
    }

    // Second HTTPS exchange reuses the exact same pooled TLS 1.3 connection (1 handshake, 2 requests)!
    {
        var ex2 = try pool.transport().openExchange(.{
            .method = .GET,
            .origin = https_origin,
            .target = "/2",
        });
        defer ex2.deinit();
        _ = try ex2.receiveHead();
        const body = try ex2.reader().allocRemaining(gpa, .limited(32));
        defer gpa.free(body);
        try std.testing.expectEqualStrings("https", body);
    }

    try std.testing.expectEqual(@as(u32, 1), st.handshakes.load(.acquire));
    try std.testing.expectEqual(@as(u32, 2), st.requests.load(.acquire));

    // Once all exchanges finish, setProxy succeeds and drains idle connections.
    try pool.setProxy("http://127.0.0.1:8080");
    try std.testing.expectEqual(@as(usize, 0), pool.stats().total_idle);
}

test "Pool relays wakeup when a waiter cancels and resumes cleanly after Expect: 100-continue timeout" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    // 1. Two waiters parked on max_conns_per_origin = 1: canceling waiter 1 must not lose wakeup for waiter 2.
    {
        const FastOk = struct {
            fn handle(_: ?*anyopaque, stream: zio.net.Stream) void {
                var rbuf: [256]u8 = undefined;
                var wbuf: [256]u8 = undefined;
                var r = stream.reader(&rbuf);
                var w = stream.writer(&wbuf);
                while (true) {
                    MockServer.drainHeaders(&r.interface) catch return;
                    w.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") catch return;
                    w.interface.flush() catch return;
                }
            }
        };
        var srv: MockServer = undefined;
        try srv.start(null, FastOk.handle);
        defer srv.stop();

        var pool = Pool.init(gpa, rt.io(), .{ .max_conns_per_origin = 1 });
        defer pool.deinit();

        var ex1 = try pool.transport().openExchange(.{ .method = .GET, .origin = srv.origin(), .target = "/1" });

        const Waiter = struct {
            ok: bool = false,
            err: ?anyerror = null,
            fn run(self: *@This(), p: *Pool, orig: http.Origin, alloc: Allocator, timeout: zio.Timeout) void {
                var ex = p.transport().openExchange(.{
                    .method = .GET,
                    .origin = orig,
                    .target = "/w",
                    .connect_timeout = timeout,
                }) catch |err| {
                    self.err = err;
                    return;
                };
                defer ex.deinit();
                _ = ex.receiveHead() catch |err| {
                    self.err = err;
                    return;
                };
                const b = ex.reader().allocRemaining(alloc, .limited(16)) catch |err| {
                    self.err = err;
                    return;
                };
                defer alloc.free(b);
                self.ok = std.mem.eql(u8, b, "ok");
            }
        };

        var w1: Waiter = .{};
        var w2: Waiter = .{};
        var h1_task = try zio.spawn(Waiter.run, .{ &w1, &pool, srv.origin(), gpa, zio.Timeout.fromMilliseconds(20) });
        var h2_task = try zio.spawn(Waiter.run, .{ &w2, &pool, srv.origin(), gpa, zio.Timeout.fromMilliseconds(500) });

        // Hold ex1 past w1's timeout, then release it so w2 must acquire the slot cleanly.
        try zio.sleep(.fromMilliseconds(40));
        _ = try ex1.receiveHead();
        const b1 = try ex1.reader().allocRemaining(gpa, .limited(16));
        gpa.free(b1);
        ex1.deinit();

        h1_task.join();
        h2_task.join();
        try std.testing.expectEqual(@as(?anyerror, error.Timeout), w1.err);
        try std.testing.expect(w2.ok);
    }

    // 2. Expect: 100-continue timeout with 0 server bytes resets read error and uploads body cleanly.
    {
        const SilentContinueServer = struct {
            fn handle(_: ?*anyopaque, stream: zio.net.Stream) void {
                var rbuf: [512]u8 = undefined;
                var wbuf: [256]u8 = undefined;
                var r = stream.reader(&rbuf);
                var w = stream.writer(&wbuf);
                MockServer.drainHeaders(&r.interface) catch return;
                // Deliberately omit `100 Continue`; read the 5-byte body once client falls back.
                var body: [5]u8 = undefined;
                r.interface.readSliceAll(&body) catch return;
                w.interface.print("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{s}", .{&body}) catch return;
                w.interface.flush() catch return;
            }
        };
        var srv: MockServer = undefined;
        try srv.start(null, SilentContinueServer.handle);
        defer srv.stop();

        var pool = Pool.init(gpa, rt.io(), .{});
        defer pool.deinit();

        var ex = try pool.transport().openExchange(.{
            .method = .PUT,
            .origin = srv.origin(),
            .target = "/upload",
            .body = .{ .bytes = "hello" },
            .expect_continue_timeout = .fromMilliseconds(20),
        });
        defer ex.deinit();

        const head = try ex.receiveHead();
        try std.testing.expectEqual(http.Status.ok, head.status);
        const res_body = try ex.reader().allocRemaining(gpa, .limited(16));
        defer gpa.free(res_body);
        try std.testing.expectEqualStrings("hello", res_body);
    }

    // 3. Same Expect: 100-continue timeout fallback over HTTPS (dacheng-zig/tls >= 0.1.2).
    {
        const tls_fixtures = @import("testing/tls_fixtures.zig");
        const SilentTlsContinueServer = struct {
            fn handle(_: ?*anyopaque, ts: *MockServer.TlsStream) void {
                MockServer.drainHeaders(ts.reader()) catch return;
                var body: [5]u8 = undefined;
                ts.reader().readSliceAll(&body) catch return;
                ts.writer().print("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{s}", .{&body}) catch return;
                ts.flush() catch return;
            }
        };

        var srv_cert = try Connection.CertKeyPair.fromPem(gpa, tls_fixtures.server_crt, tls_fixtures.server_key);
        defer srv_cert.deinit(gpa);
        var ca: Connection.CaStore = .init;
        defer ca.deinit(gpa);
        try ca.addCertsFromPem(gpa, rt.io(), tls_fixtures.ca_crt);

        var srv: MockServer = .empty;
        try srv.startTls(gpa, .{
            .identity = .{ .static = &srv_cert },
            .io = rt.io(),
        }, null, SilentTlsContinueServer.handle);
        defer srv.stop();

        var pool = Pool.init(gpa, rt.io(), .{
            .tls = .customCa(&ca),
        });
        defer pool.deinit();

        var ex = try pool.transport().openExchange(.{
            .method = .PUT,
            .origin = srv.httpsOrigin("localhost"),
            .target = "/upload-tls",
            .body = .{ .bytes = "world" },
            .expect_continue_timeout = .fromMilliseconds(20),
        });
        defer ex.deinit();

        const head = try ex.receiveHead();
        try std.testing.expectEqual(http.Status.ok, head.status);
        const res_body = try ex.reader().allocRemaining(gpa, .limited(16));
        defer gpa.free(res_body);
        try std.testing.expectEqualStrings("world", res_body);
    }
}
