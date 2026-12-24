//! RFC 9111 in-memory private HTTP cache decorator implementing `kite.Transport`.
//!
//! Features:
//! - Caches safe `GET` / `HEAD` responses governed by `Cache-Control` (`max-age`,
//!   `no-store`, `no-cache`, `private`, `public`, `only-if-cached`), `Age`, and
//!   `Expires` / `Date` (policy helpers live in `cache_policy.zig`).
//! - Multi-variant `Vary` storage: canonicalized (sorted, deduplicated) `Vary`
//!   headers cache up to `max_variants_per_key` distinct combinations per URL,
//!   while rejecting `Vary: *`.
//! - Conditional revalidation (`If-None-Match` via `ETag`, `If-Modified-Since`
//!   via `Last-Modified`) upgrading `304 Not Modified` into a fresh cached
//!   response with merged headers (or evicting on `304` `no-store` / `Vary: *`).
//! - Automatic RFC 9111 §4.4 invalidation on unsafe methods (`POST`/`PUT`/`PATCH`/
//!   `DELETE`) returning `2xx`/`3xx`, including same-origin `Location` and
//!   `Content-Location` targets.
//! - O(1) LRU memory governance (`max_entries`, `max_entry_bytes`, `max_total_bytes`),
//!   empty-bucket reclamation, and streaming capture that commits only after full
//!   response completion (partial or aborted reads never enter the cache).

const std = @import("std");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

const zio = @import("zio");
const http = @import("http.zig");
const h1 = @import("h1.zig");
const Transport = @import("Transport.zig");
const policy = @import("cache_policy.zig");

const CacheControl = policy.CacheControl;
const VaryPair = policy.VaryPair;

const CacheTransport = @This();

pub const Config = struct {
    /// Maximum number of distinct cached responses retained in memory.
    max_entries: usize = 256,
    /// Maximum concurrent `Vary` variants retained for any single `(method, origin, target)` (`0` = unlimited).
    max_variants_per_key: usize = 8,
    /// Maximum body size of any single cacheable response.
    max_entry_bytes: usize = 1 * 1024 * 1024,
    /// Hard ceiling on total cached body + header bytes across all entries (`0` = disable caching).
    max_total_bytes: usize = 32 * 1024 * 1024,
    /// Allow caching requests carrying `Authorization` (default `false`: completely bypasses
    /// cache lookup & storage so credentials never hit anonymous entries or leak validators).
    /// Enable only for single-identity private caches.
    cache_authorized_requests: bool = false,
    /// Allow caching requests carrying `Cookie` headers (default `false`: bypasses lookup & storage).
    /// Enable only for single-identity private caches.
    cache_cookie_requests: bool = false,
};

pub const Stats = struct {
    entries: usize,
    total_bytes: usize,
    hits: u64,
    revalidated_hits: u64,
    misses: u64,
};

const CacheKey = struct {
    method: http.Method,
    origin: http.Origin,
    target: []const u8,

    fn hash(self: CacheKey) u64 {
        var h = std.hash.Wyhash.init(self.origin.hash());
        h.update(self.method.name());
        h.update(&.{0});
        h.update(self.target);
        return h.final();
    }

    fn eql(a: CacheKey, b: CacheKey) bool {
        return a.method.eql(b.method) and
            a.origin.eql(b.origin) and
            std.mem.eql(u8, a.target, b.target);
    }
};

const KeyContext = struct {
    pub fn hash(_: KeyContext, k: CacheKey) u64 {
        return k.hash();
    }
    pub fn eql(_: KeyContext, a: CacheKey, b: CacheKey) bool {
        return a.eql(b);
    }
};

const KeyBucket = struct {
    /// Always canonical `.GET` or `.HEAD` (static string slice, no heap allocation).
    method: http.Method,
    origin: http.Origin,
    target: []u8,
    variants: std.DoublyLinkedList = .{},
    variant_count: usize = 0,

    fn key(self: *const KeyBucket) CacheKey {
        return .{
            .method = self.method,
            .origin = self.origin,
            .target = self.target,
        };
    }

    fn findMatching(self: *KeyBucket, req_headers: []const http.Header) ?*CacheEntry {
        // Scan from most-recent (`last`) to oldest (`first`) per RFC 9111 §4 so newer
        // `Vary` entries are never shadowed by older un-varied entries.
        var cursor = self.variants.last;
        while (cursor) |node| {
            const entry: *CacheEntry = @fieldParentPtr("variant_node", node);
            if (entry.matchesVary(req_headers)) return entry;
            cursor = node.prev;
        }
        return null;
    }

    fn destroy(self: *KeyBucket, gpa: Allocator) void {
        var o = self.origin;
        o.deinitOwned(gpa);
        gpa.free(self.target);
        gpa.destroy(self);
    }
};

const SharedBody = struct {
    ref_count: std.atomic.Value(usize) = .init(1),
    bytes: []u8,

    fn create(gpa: Allocator, bytes: []u8) Allocator.Error!*SharedBody {
        const sb = try gpa.create(SharedBody);
        sb.* = .{ .bytes = bytes };
        return sb;
    }

    fn acquire(self: *SharedBody) *SharedBody {
        _ = self.ref_count.fetchAdd(1, .monotonic);
        return self;
    }

    fn release(self: *SharedBody, gpa: Allocator) void {
        if (self.ref_count.fetchSub(1, .acq_rel) == 1) {
            gpa.free(self.bytes);
            gpa.destroy(self);
        }
    }
};

const EntryPayload = struct {
    ref_count: std.atomic.Value(usize) = .init(1),
    status: http.Status,
    reason: []u8,
    headers: http.Headers,
    body: *SharedBody,
    body_forbidden: bool,

    fn create(
        gpa: Allocator,
        status: http.Status,
        reason: []u8,
        headers: http.Headers,
        body: *SharedBody,
        body_forbidden: bool,
    ) Allocator.Error!*EntryPayload {
        const p = try gpa.create(EntryPayload);
        p.* = .{
            .status = status,
            .reason = reason,
            .headers = headers,
            .body = body,
            .body_forbidden = body_forbidden,
        };
        return p;
    }

    fn acquire(self: *EntryPayload) *EntryPayload {
        _ = self.ref_count.fetchAdd(1, .monotonic);
        return self;
    }

    fn release(self: *EntryPayload, gpa: Allocator) void {
        if (self.ref_count.fetchSub(1, .acq_rel) == 1) {
            gpa.free(self.reason);
            self.headers.deinit(gpa);
            self.body.release(gpa);
            gpa.destroy(self);
        }
    }
};

const CacheEntry = struct {
    bucket: *KeyBucket,
    payload: *EntryPayload,

    etag: ?[]u8 = null,
    last_modified: ?[]u8 = null,
    vary: []VaryPair = &.{},

    stored_at_ns: u64,
    fresh_until_ns: u64,
    base_age_s: u64 = 0,
    /// True when the entry must revalidate with the origin before serving (`no-cache`,
    /// or `Authorization` + `must-revalidate` under RFC 9111 §3.5).
    must_revalidate: bool = false,
    byte_size: usize,

    variant_node: std.DoublyLinkedList.Node = .{},
    lru_node: std.DoublyLinkedList.Node = .{},

    fn matchesVary(self: *const CacheEntry, req_headers: []const http.Header) bool {
        for (self.vary) |vp| {
            if (!policy.matchesCombinedHeaderValue(req_headers, vp.name, vp.value)) return false;
        }
        return true;
    }

    fn sameVarySignature(self: *const CacheEntry, other_vary: []const VaryPair) bool {
        if (self.vary.len != other_vary.len) return false;
        for (self.vary, other_vary) |a, b| {
            if (!std.ascii.eqlIgnoreCase(a.name, b.name)) return false;
            if (!std.mem.eql(u8, a.value, b.value)) return false;
        }
        return true;
    }

    fn currentAgeNs(self: *const CacheEntry, now_ns: u64) u64 {
        const resident_ns = now_ns -| self.stored_at_ns;
        return (self.base_age_s *| std.time.ns_per_s) +| resident_ns;
    }

    fn currentAgeSeconds(self: *const CacheEntry, now_ns: u64) u64 {
        return self.base_age_s +| ((now_ns -| self.stored_at_ns) / std.time.ns_per_s);
    }

    fn isFresh(self: *const CacheEntry, now_ns: u64, req_max_age_s: ?u64) bool {
        if (self.must_revalidate) return false;
        if (now_ns >= self.fresh_until_ns) return false;
        if (req_max_age_s) |req_max| {
            if (req_max == 0) return false;
            if (self.currentAgeNs(now_ns) >= req_max *| std.time.ns_per_s) return false;
        }
        return true;
    }

    fn destroy(self: *CacheEntry, gpa: Allocator) void {
        self.payload.release(gpa);
        if (self.etag) |e| gpa.free(e);
        if (self.last_modified) |lm| gpa.free(lm);
        VaryPair.freeSlice(gpa, self.vary);
        gpa.destroy(self);
    }
};

gpa: Allocator,
inner: Transport,
config: Config,
mutex: zio.Mutex = .init,
buckets: std.HashMapUnmanaged(CacheKey, *KeyBucket, KeyContext, std.hash_map.default_max_load_percentage) = .empty,
lru: std.DoublyLinkedList = .{},
entry_count: usize = 0,
total_bytes: usize = 0,
hits: u64 = 0,
revalidated_hits: u64 = 0,
misses: u64 = 0,
active_exchanges: std.atomic.Value(usize) = .init(0),

pub fn init(gpa: Allocator, inner: Transport, config: Config) CacheTransport {
    return .{
        .gpa = gpa,
        .inner = inner,
        .config = config,
    };
}

/// Releases all cached entries. Callers must ensure active exchanges created
/// through `transport()` have been deinited before calling `deinit()`.
pub fn deinit(self: *CacheTransport) void {
    std.debug.assert(self.active_exchanges.load(.acquire) == 0);
    self.mutex.lockUncancelable();
    self.clearLocked();
    self.buckets.deinit(self.gpa);
    self.mutex.unlock();
}

/// Returns a `Transport` vtable handle bound to `self`'s address; `self` must
/// remain pinned in memory while the returned handle is in use.
pub fn transport(self: *CacheTransport) Transport {
    return .{
        .ptr = self,
        .vtable = &.{
            .openExchange = openExchangeImpl,
        },
    };
}

pub fn stats(self: *CacheTransport) Stats {
    self.mutex.lockUncancelable();
    defer self.mutex.unlock();
    return .{
        .entries = self.entry_count,
        .total_bytes = self.total_bytes,
        .hits = self.hits,
        .revalidated_hits = self.revalidated_hits,
        .misses = self.misses,
    };
}

pub fn clear(self: *CacheTransport) void {
    self.mutex.lockUncancelable();
    defer self.mutex.unlock();
    self.clearLocked();
}

/// Explicitly evicts cached `GET` and `HEAD` variants for `(origin, target)`.
pub fn invalidate(self: *CacheTransport, origin: http.Origin, target: []const u8) void {
    self.invalidateUrl(origin, normalizeTarget(target));
}

fn clearLocked(self: *CacheTransport) void {
    while (self.lru.popFirst()) |node| {
        const entry: *CacheEntry = @fieldParentPtr("lru_node", node);
        entry.destroy(self.gpa);
    }
    var it = self.buckets.valueIterator();
    while (it.next()) |bp| {
        bp.*.destroy(self.gpa);
    }
    self.buckets.clearRetainingCapacity();
    self.entry_count = 0;
    self.total_bytes = 0;
}

fn normalizeTarget(target: []const u8) []const u8 {
    return if (target.len == 0) "/" else target;
}

fn openExchangeImpl(ptr: *anyopaque, req: Transport.ExchangeRequest) anyerror!Transport.Exchange {
    const self: *CacheTransport = @ptrCast(@alignCast(ptr));
    const norm_target = normalizeTarget(req.target);

    const canonical_method: ?http.Method = if (req.method.eql(.GET))
        .GET
    else if (req.method.eql(.HEAD))
        .HEAD
    else
        null;

    // Non-GET/HEAD methods: safe methods (OPTIONS/TRACE/QUERY) pass straight through;
    // unsafe methods (POST/PUT/PATCH/DELETE) invalidate matching GET/HEAD entries on 2xx/3xx.
    const cache_method = canonical_method orelse {
        if (req.method.isSafe()) {
            return self.inner.openExchange(req);
        }
        const inner_ex = try self.inner.openExchange(req);
        const inv = self.gpa.create(InvalidatingExchange) catch |err| {
            var ex_copy = inner_ex;
            ex_copy.deinit();
            return err;
        };
        const origin_copy = req.origin.dupeOwned(self.gpa) catch |err| {
            var ex_copy = inner_ex;
            ex_copy.deinit();
            self.gpa.destroy(inv);
            return err;
        };
        const target_copy = self.gpa.dupe(u8, norm_target) catch |err| {
            var ex_copy = inner_ex;
            ex_copy.deinit();
            var o = origin_copy;
            o.deinitOwned(self.gpa);
            self.gpa.destroy(inv);
            return err;
        };
        inv.* = .{
            .cache = self,
            .origin = origin_copy,
            .target = target_copy,
            .inner = inner_ex,
        };
        _ = self.active_exchanges.fetchAdd(1, .acq_rel);
        return inv.handle();
    };

    const req_cc = CacheControl.parse(req.headers);
    const has_body = switch (req.body) {
        .none => false,
        .bytes => |b| b.len > 0,
        .stream_fixed, .stream_chunked => true,
    };
    const has_range = http.findHeaderValue(req.headers, "Range") != null;
    const has_cookie = http.findHeaderValue(req.headers, "Cookie") != null;
    const has_auth = http.findHeaderValue(req.headers, "Authorization") != null;

    // Bypass cache lookup & storage for `no-store`, body-bearing GET/HEAD, `Range`,
    // `Cookie` (unless opted in), and `Authorization` (unless opted in).
    if (req_cc.no_store or has_body or has_range or
        (has_cookie and !self.config.cache_cookie_requests) or
        (has_auth and !self.config.cache_authorized_requests))
    {
        if (req_cc.only_if_cached) return CachedExchange.createGatewayTimeout(self.gpa);
        return self.inner.openExchange(req);
    }

    const caller_has_inm = http.findHeaderValue(req.headers, "If-None-Match") != null;
    const caller_has_ims = http.findHeaderValue(req.headers, "If-Modified-Since") != null;
    const caller_has_im = http.findHeaderValue(req.headers, "If-Match") != null;
    const caller_has_ius = http.findHeaderValue(req.headers, "If-Unmodified-Since") != null;
    const caller_conditional = caller_has_inm or caller_has_ims or caller_has_im or caller_has_ius;

    const lookup_key: CacheKey = .{
        .method = cache_method,
        .origin = req.origin,
        .target = norm_target,
    };

    var hit_payload: ?*EntryPayload = null;
    var hit_age_s: u64 = 0;
    var reval_etag: ?[]u8 = null;
    defer if (reval_etag) |e| self.gpa.free(e);
    var reval_lm: ?[]u8 = null;
    defer if (reval_lm) |lm| self.gpa.free(lm);

    {
        self.mutex.lockUncancelable();
        defer self.mutex.unlock();

        if (self.buckets.get(lookup_key)) |bucket| {
            if (bucket.findMatching(req.headers)) |entry| {
                const now_ns = zio.Timestamp.now(.awake).toNanoseconds();
                const force_reval = req_cc.no_cache or caller_conditional;

                if (!force_reval and entry.isFresh(now_ns, req_cc.max_age_s)) {
                    // Fresh cache hit: increment refcount & promote both global and per-bucket LRU.
                    bucket.variants.remove(&entry.variant_node);
                    bucket.variants.append(&entry.variant_node);
                    self.lru.remove(&entry.lru_node);
                    self.lru.append(&entry.lru_node);
                    self.hits += 1;
                    hit_payload = entry.payload.acquire();
                    hit_age_s = entry.currentAgeSeconds(now_ns);
                } else if (!req_cc.only_if_cached and !caller_conditional) {
                    // Stale or `no-cache`: extract validators for conditional revalidation.
                    if (entry.etag) |e| {
                        reval_etag = self.gpa.dupe(u8, e) catch null;
                    }
                    if (entry.last_modified) |lm| {
                        reval_lm = self.gpa.dupe(u8, lm) catch null;
                    }
                }
            }
        }
        if (hit_payload == null) self.misses += 1;
    }

    if (hit_payload) |payload| {
        // Emit accurate RFC 9111 §5.1 `Age` when age > 0 (or differs from stored Age);
        // keep zero-header-copy fast path when age is 0 and no `Age` header is stored.
        var headers_override: ?http.Headers = null;
        if (hit_age_s > 0 or payload.headers.has("Age")) {
            var cloned = payload.headers.clone(self.gpa) catch |err| {
                payload.release(self.gpa);
                return err;
            };
            var age_buf: [24]u8 = undefined;
            const age_str = std.fmt.bufPrint(&age_buf, "{d}", .{hit_age_s}) catch unreachable;
            cloned.set(self.gpa, "Age", age_str) catch |err| {
                cloned.deinit(self.gpa);
                payload.release(self.gpa);
                return err;
            };
            headers_override = cloned;
        }
        return CachedExchange.createFromPayload(self.gpa, payload, headers_override) catch |err| {
            if (headers_override) |*h| h.deinit(self.gpa);
            payload.release(self.gpa);
            return err;
        };
    }

    // RFC 9111 §5.2.1.7: `only-if-cached` MUST return 504 Gateway Timeout on miss without network I/O.
    if (req_cc.only_if_cached) {
        return CachedExchange.createGatewayTimeout(self.gpa);
    }

    // Build forwarded request (adding If-None-Match / If-Modified-Since when we have validators
    // and the caller did not already provide conditional headers).
    var fwd_headers: std.ArrayList(http.Header) = .empty;
    defer fwd_headers.deinit(self.gpa);

    var fwd_req = req;
    const add_inm = reval_etag != null and !caller_conditional;
    const add_ims = reval_lm != null and !caller_conditional;

    if (add_inm or add_ims) {
        try fwd_headers.ensureTotalCapacity(self.gpa, req.headers.len + 2);
        fwd_headers.appendSliceAssumeCapacity(req.headers);
        if (add_inm) {
            fwd_headers.appendAssumeCapacity(.{ .name = "If-None-Match", .value = reval_etag.? });
        }
        if (add_ims) {
            fwd_headers.appendAssumeCapacity(.{ .name = "If-Modified-Since", .value = reval_lm.? });
        }
        fwd_req.headers = fwd_headers.items;
    }

    const inner_ex = try self.inner.openExchange(fwd_req);

    // Wrap the live exchange to handle 304 revalidation or capture a cacheable body.
    const cap = CachingExchange.create(
        self,
        cache_method,
        norm_target,
        req,
        inner_ex,
        add_inm or add_ims,
        has_auth,
    ) catch |err| {
        var ex_copy = inner_ex;
        ex_copy.deinit();
        return err;
    };
    return cap.handle();
}

fn invalidateUrl(self: *CacheTransport, origin: http.Origin, target: []const u8) void {
    self.mutex.lockUncancelable();
    defer self.mutex.unlock();
    const methods = [_]http.Method{ .GET, .HEAD };
    for (methods) |m| {
        const k: CacheKey = .{ .method = m, .origin = origin, .target = target };
        if (self.buckets.fetchRemove(k)) |kv| {
            const bucket = kv.value;
            while (bucket.variants.popFirst()) |node| {
                const entry: *CacheEntry = @fieldParentPtr("variant_node", node);
                self.lru.remove(&entry.lru_node);
                self.entry_count -|= 1;
                self.total_bytes -|= entry.byte_size;
                entry.destroy(self.gpa);
            }
            bucket.destroy(self.gpa);
        }
    }
}

fn unlinkAndDestroyEntryLocked(self: *CacheTransport, entry: *CacheEntry, reclaim_empty_bucket: bool) void {
    const bucket = entry.bucket;
    bucket.variants.remove(&entry.variant_node);
    bucket.variant_count -|= 1;
    self.lru.remove(&entry.lru_node);
    self.entry_count -|= 1;
    self.total_bytes -|= entry.byte_size;
    entry.destroy(self.gpa);

    if (reclaim_empty_bucket and bucket.variant_count == 0) {
        _ = self.buckets.remove(bucket.key());
        bucket.destroy(self.gpa);
    }
}

fn getOrCreateBucketLocked(
    self: *CacheTransport,
    method: http.Method,
    origin: http.Origin,
    target: []const u8,
) Allocator.Error!*KeyBucket {
    const k: CacheKey = .{ .method = method, .origin = origin, .target = target };
    if (self.buckets.get(k)) |existing| return existing;

    const bucket = try self.gpa.create(KeyBucket);
    errdefer self.gpa.destroy(bucket);

    const origin_copy = try origin.dupeOwned(self.gpa);
    errdefer {
        var o = origin_copy;
        o.deinitOwned(self.gpa);
    }
    const target_copy = try self.gpa.dupe(u8, target);
    errdefer self.gpa.free(target_copy);

    bucket.* = .{
        .method = method,
        .origin = origin_copy,
        .target = target_copy,
    };
    try self.buckets.put(self.gpa, bucket.key(), bucket);
    return bucket;
}

/// Transfers ownership of `reason_owned`, `headers_owned`, and `body_owned` into the cache
/// (or frees them cleanly if storage is rejected or OOM occurs).
fn commitOwnedEntry(
    self: *CacheTransport,
    method: http.Method,
    origin: http.Origin,
    target: []const u8,
    req_headers: []const http.Header,
    has_auth: bool,
    status: http.Status,
    received_at_ns: u64,
    reason_owned: []u8,
    headers_owned: *http.Headers,
    body_owned: []u8,
) void {
    var reason = reason_owned;
    var hdrs = headers_owned.*;
    headers_owned.* = .empty;
    var body = body_owned;
    var transferred = false;
    defer if (!transferred) {
        if (reason.len > 0) self.gpa.free(reason);
        hdrs.deinit(self.gpa);
        if (body.len > 0) self.gpa.free(body);
    };

    if (self.config.max_entries == 0 or self.config.max_total_bytes == 0) return;
    if (body.len > self.config.max_entry_bytes or body.len > self.config.max_total_bytes) return;

    const now_epoch_s: i64 = @intCast(zio.Timestamp.now(.real).toSeconds());
    const decision = policy.evaluateStoreability(
        status,
        &hdrs,
        has_auth,
        self.config.cache_authorized_requests,
        now_epoch_s,
    ) orelse return;
    const freshness_ns = decision.freshness_ns;

    const base_age_s = policy.parseAgeSeconds(&hdrs);

    // Strip hop-by-hop headers and `Set-Cookie` BEFORE storing in the cache so
    // cached hits never replay connection-scoped headers or session cookies.
    policy.stripUncacheableHeaders(&hdrs);

    if (reason.len == 0) reason = self.gpa.dupe(u8, "") catch return;
    if (body.len == 0) body = self.gpa.dupe(u8, "") catch return;

    const etag_owned: ?[]u8 = if (hdrs.get("ETag")) |e| (self.gpa.dupe(u8, e) catch return) else null;
    defer if (!transferred) if (etag_owned) |e| self.gpa.free(e);

    const lm_owned: ?[]u8 = if (hdrs.get("Last-Modified")) |lm| (self.gpa.dupe(u8, lm) catch return) else null;
    defer if (!transferred) if (lm_owned) |lm| self.gpa.free(lm);

    const vary_pairs = policy.captureVaryPairs(self.gpa, &hdrs, req_headers) catch return;
    defer if (!transferred) VaryPair.freeSlice(self.gpa, vary_pairs);

    const body_forbidden = method.forbidsResponseBody() or http.statusForbidsResponseBody(status);
    const shared_body = SharedBody.create(self.gpa, body) catch return;
    body = &.{};
    var payload_transferred = false;
    defer if (!payload_transferred) shared_body.release(self.gpa);

    const payload = EntryPayload.create(self.gpa, status, reason, hdrs, shared_body, body_forbidden) catch return;
    reason = &.{};
    hdrs = .empty;
    payload_transferred = true;
    defer if (!transferred) payload.release(self.gpa);

    const byte_size = computeEntryByteSize(payload, target.len, origin, etag_owned, lm_owned, vary_pairs);
    if (byte_size > self.config.max_total_bytes) return;

    self.mutex.lockUncancelable();
    defer self.mutex.unlock();

    const bucket = self.getOrCreateBucketLocked(method, origin, target) catch return;

    // Replace existing variant with the exact same canonical Vary signature if present.
    var cursor = bucket.variants.first;
    while (cursor) |node| {
        const existing: *CacheEntry = @fieldParentPtr("variant_node", node);
        const next_node = node.next;
        if (existing.sameVarySignature(vary_pairs)) {
            self.unlinkAndDestroyEntryLocked(existing, false);
            break;
        }
        cursor = next_node;
    }

    // Cap per-key Vary variants (evict oldest variant in this bucket).
    while (self.config.max_variants_per_key > 0 and
        bucket.variant_count >= self.config.max_variants_per_key and
        bucket.variants.first != null)
    {
        const victim: *CacheEntry = @fieldParentPtr("variant_node", bucket.variants.first.?);
        self.unlinkAndDestroyEntryLocked(victim, false);
    }

    // Evict global LRU entries until both entry-count and byte-budget invariants hold.
    while ((self.entry_count >= self.config.max_entries or
        self.total_bytes + byte_size > self.config.max_total_bytes) and
        self.lru.first != null)
    {
        const victim: *CacheEntry = @fieldParentPtr("lru_node", self.lru.first.?);
        self.unlinkAndDestroyEntryLocked(victim, victim.bucket != bucket);
    }

    if (self.total_bytes + byte_size > self.config.max_total_bytes) {
        if (bucket.variant_count == 0) {
            _ = self.buckets.remove(bucket.key());
            bucket.destroy(self.gpa);
        }
        return;
    }

    const entry = self.gpa.create(CacheEntry) catch {
        if (bucket.variant_count == 0) {
            _ = self.buckets.remove(bucket.key());
            bucket.destroy(self.gpa);
        }
        return;
    };
    entry.* = .{
        .bucket = bucket,
        .payload = payload,
        .etag = etag_owned,
        .last_modified = lm_owned,
        .vary = vary_pairs,
        .stored_at_ns = received_at_ns,
        .fresh_until_ns = received_at_ns +| freshness_ns,
        .base_age_s = base_age_s,
        .must_revalidate = decision.force_revalidate,
        .byte_size = byte_size,
    };
    transferred = true;

    bucket.variants.append(&entry.variant_node);
    bucket.variant_count += 1;
    self.lru.append(&entry.lru_node);
    self.entry_count += 1;
    self.total_bytes += entry.byte_size;
}

/// Applies a `304 Not Modified` response onto an existing cached entry: merges headers
/// outside the global mutex into a new immutable `EntryPayload`, refreshes freshness
/// lifetime (or evicts on `no-store` / `Vary: *`), and returns a synthesized `CachedExchange`.
fn revalidateEntryWith304(
    self: *CacheTransport,
    lookup_key: CacheKey,
    req_headers: []const http.Header,
    not_modified_head: *const h1.ResponseHead,
    has_auth: bool,
) !?Transport.Exchange {
    // 1. Acquire a refcounted snapshot of the cached payload under lock, then unlock
    // before doing header cloning/merging and metadata allocations.
    const old_payload: *EntryPayload = blk: {
        self.mutex.lockUncancelable();
        defer self.mutex.unlock();
        const bucket = self.buckets.get(lookup_key) orelse return null;
        const entry = bucket.findMatching(req_headers) orelse return null;
        break :blk entry.payload.acquire();
    };
    defer old_payload.release(self.gpa);

    var merged = try policy.merge304Headers(self.gpa, &old_payload.headers, &not_modified_head.headers);
    var merged_stored_owned = true;
    errdefer if (merged_stored_owned) merged.stored.deinit(self.gpa);
    var response_only_headers = merged.response_only;
    errdefer if (response_only_headers) |*h| h.deinit(self.gpa);

    const new_etag: ?[]u8 = if (not_modified_head.headers.get("ETag")) |e|
        try self.gpa.dupe(u8, e)
    else
        null;
    var new_etag_owned = true;
    errdefer if (new_etag_owned) if (new_etag) |e| self.gpa.free(e);

    const new_lm: ?[]u8 = if (not_modified_head.headers.get("Last-Modified")) |lm|
        try self.gpa.dupe(u8, lm)
    else
        null;
    var new_lm_owned = true;
    errdefer if (new_lm_owned) if (new_lm) |lm| self.gpa.free(lm);

    const vary_changed = not_modified_head.headers.has("Vary");
    const wildcard_vary = policy.hasWildcardVary(&merged.stored);
    const new_vary: ?[]VaryPair = if (vary_changed and !wildcard_vary)
        try policy.captureVaryPairs(self.gpa, &merged.stored, req_headers)
    else
        null;
    var new_vary_owned = true;
    errdefer if (new_vary_owned) if (new_vary) |vp| VaryPair.freeSlice(self.gpa, vp);

    const new_reason = try self.gpa.dupe(u8, old_payload.reason);
    var reason_owned = true;
    errdefer if (reason_owned) self.gpa.free(new_reason);

    const shared_body = old_payload.body.acquire();
    var body_owned = true;
    errdefer if (body_owned) shared_body.release(self.gpa);

    const new_payload = try EntryPayload.create(
        self.gpa,
        old_payload.status,
        new_reason,
        merged.stored,
        shared_body,
        old_payload.body_forbidden,
    );
    merged_stored_owned = false;
    reason_owned = false;
    body_owned = false;

    // 2. Re-acquire lock solely to commit pointers/accounting (zero fallible ops under lock).
    var resp_payload: *EntryPayload = undefined;
    {
        self.mutex.lockUncancelable();
        defer self.mutex.unlock();

        self.revalidated_hits += 1;
        // Reclassify the tentative miss recorded in `openExchangeImpl` as a revalidated hit.
        self.misses -|= 1;

        if (self.buckets.get(lookup_key)) |bucket| {
            // Verify `entry.payload == old_payload` so a concurrent fresh 200 OK is never
            // overwritten with stale body/headers merged outside the lock.
            if (bucket.findMatching(req_headers)) |entry| {
                if (entry.payload != old_payload) {
                    resp_payload = new_payload;
                } else {
                    if (new_etag) |dup| {
                        if (entry.etag) |old| self.gpa.free(old);
                        entry.etag = dup;
                        new_etag_owned = false;
                    }
                    if (new_lm) |dup| {
                        if (entry.last_modified) |old| self.gpa.free(old);
                        entry.last_modified = dup;
                        new_lm_owned = false;
                    }
                    if (new_vary) |vp| {
                        // Maintain unique Vary signature invariant if 304 changed Vary to match a sibling.
                        var cursor = bucket.variants.first;
                        while (cursor) |node| {
                            const sibling: *CacheEntry = @fieldParentPtr("variant_node", node);
                            const next_node = node.next;
                            if (sibling != entry and sibling.sameVarySignature(vp)) {
                                self.unlinkAndDestroyEntryLocked(sibling, false);
                            }
                            cursor = next_node;
                        }
                        VaryPair.freeSlice(self.gpa, entry.vary);
                        entry.vary = vp;
                        new_vary_owned = false;
                    }

                    entry.payload.release(self.gpa);
                    entry.payload = new_payload;
                    resp_payload = new_payload.acquire();

                    const now_ns = zio.Timestamp.now(.awake).toNanoseconds();
                    const now_epoch_s: i64 = @intCast(zio.Timestamp.now(.real).toSeconds());
                    const store_decision = policy.evaluateStoreability(
                        new_payload.status,
                        &new_payload.headers,
                        has_auth,
                        self.config.cache_authorized_requests,
                        now_epoch_s,
                    );
                    const new_byte_size = computeEntryByteSize(
                        new_payload,
                        bucket.target.len,
                        bucket.origin,
                        entry.etag,
                        entry.last_modified,
                        entry.vary,
                    );

                    if (store_decision == null or new_byte_size > self.config.max_total_bytes) {
                        self.unlinkAndDestroyEntryLocked(entry, true);
                    } else {
                        const decision = store_decision.?;
                        self.total_bytes = self.total_bytes -| entry.byte_size + new_byte_size;
                        entry.byte_size = new_byte_size;

                        entry.stored_at_ns = now_ns;
                        entry.base_age_s = policy.parseAgeSeconds(&new_payload.headers);
                        entry.fresh_until_ns = now_ns +| decision.freshness_ns;
                        entry.must_revalidate = decision.force_revalidate;

                        bucket.variants.remove(&entry.variant_node);
                        bucket.variants.append(&entry.variant_node);
                        self.lru.remove(&entry.lru_node);
                        self.lru.append(&entry.lru_node);

                        while (self.total_bytes > self.config.max_total_bytes and self.lru.first != null) {
                            const victim: *CacheEntry = @fieldParentPtr("lru_node", self.lru.first.?);
                            if (victim == entry) {
                                self.unlinkAndDestroyEntryLocked(entry, true);
                                break;
                            }
                            self.unlinkAndDestroyEntryLocked(victim, true);
                        }
                    }
                }
            } else {
                resp_payload = new_payload;
            }
        } else {
            resp_payload = new_payload;
        }
    }

    if (new_etag_owned) if (new_etag) |e| self.gpa.free(e);
    if (new_lm_owned) if (new_lm) |lm| self.gpa.free(lm);
    if (new_vary_owned) if (new_vary) |vp| VaryPair.freeSlice(self.gpa, vp);

    const extra_hdrs = response_only_headers;
    response_only_headers = null;
    return CachedExchange.createFromPayload(self.gpa, resp_payload, extra_hdrs) catch |err| {
        if (extra_hdrs) |h| {
            var copy = h;
            copy.deinit(self.gpa);
        }
        resp_payload.release(self.gpa);
        return err;
    };
}

// ---------------------------------------------------------------------------
// Exchange implementations
// ---------------------------------------------------------------------------

/// Synthesized zero-network `Exchange` served directly from a refcounted `EntryPayload`
/// (zero body memcpy on cache hit) or synthesized `504 Gateway Timeout` on `only-if-cached`.
const CachedExchange = struct {
    gpa: Allocator,
    payload: ?*EntryPayload = null,
    /// Owned header override (used for 504 Gateway Timeout, updated `Age`, or 304 `Set-Cookie`).
    owned_headers: bool = false,
    head: h1.ResponseHead,
    body_reader: Reader,

    fn createFromPayload(gpa: Allocator, payload: *EntryPayload, headers_override: ?http.Headers) !Transport.Exchange {
        const ex = try gpa.create(CachedExchange);
        const body_slice: []const u8 = if (payload.body_forbidden) "" else payload.body.bytes;
        const framing: h1.ResponseFraming = if (payload.body_forbidden) .none else .{ .fixed = body_slice.len };

        ex.* = .{
            .gpa = gpa,
            .payload = payload,
            .owned_headers = headers_override != null,
            .head = .{
                .version = .@"HTTP/1.1",
                .status = payload.status,
                .reason = payload.reason,
                .headers = headers_override orelse payload.headers,
                .framing = framing,
                .keep_alive = true,
            },
            .body_reader = .fixed(body_slice),
        };
        return ex.handle();
    }

    fn createGatewayTimeout(gpa: Allocator) !Transport.Exchange {
        const ex = try gpa.create(CachedExchange);
        errdefer gpa.destroy(ex);

        const reason_copy = try gpa.dupe(u8, http.statusReasonPhrase(.gateway_timeout));
        errdefer gpa.free(reason_copy);

        ex.* = .{
            .gpa = gpa,
            .payload = null,
            .owned_headers = true,
            .head = .{
                .version = .@"HTTP/1.1",
                .status = .gateway_timeout,
                .reason = reason_copy,
                .headers = .empty,
                .framing = .{ .fixed = 0 },
                .keep_alive = true,
            },
            .body_reader = .fixed(""),
        };
        return ex.handle();
    }

    fn handle(self: *CachedExchange) Transport.Exchange {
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

    fn writerImpl(_: *anyopaque) *Writer {
        return @constCast(&Writer.failing);
    }

    fn unwrapWriteErrorImpl(_: *const anyopaque) ?anyerror {
        return null;
    }

    fn receiveHeadImpl(ptr: *anyopaque) anyerror!*const h1.ResponseHead {
        const self: *CachedExchange = @ptrCast(@alignCast(ptr));
        return &self.head;
    }

    fn readerImpl(ptr: *anyopaque) *Reader {
        const self: *CachedExchange = @ptrCast(@alignCast(ptr));
        return &self.body_reader;
    }

    fn unwrapReadErrorImpl(_: *const anyopaque) ?anyerror {
        return null;
    }

    fn deinitImpl(ptr: *anyopaque) void {
        const self: *CachedExchange = @ptrCast(@alignCast(ptr));
        if (self.payload) |p| {
            if (self.owned_headers) {
                self.head.headers.deinit(self.gpa);
            }
            p.release(self.gpa);
        } else {
            self.head.deinit(self.gpa);
        }
        self.gpa.destroy(self);
    }
};

/// Passthrough exchange that streams bytes directly to the caller while capturing
/// cacheable responses until complete EOF (partial/aborted reads never enter the cache).
const CachingExchange = struct {
    const State = enum {
        open,
        head_received,
        revalidated,
        failed,
    };

    cache: *CacheTransport,
    method: http.Method,
    origin: http.Origin,
    target: []u8,
    req_headers: http.Headers,
    parse_options: h1.ParseOptions,
    connect_timeout: zio.Timeout,
    response_header_timeout: zio.Timeout,
    read_idle_timeout: zio.Timeout,
    expect_continue_timeout: ?zio.Duration,
    close_connection: bool,

    inner: Transport.Exchange,
    inner_alive: bool = true,
    revalidated_delegate: ?Transport.Exchange = null,
    state: State = .open,
    fail_err: ?anyerror = null,
    sent_validators: bool,
    has_auth: bool,

    // Captured response metadata for committing to cache on EOF
    capturing: bool = false,
    eof_reached: bool = false,
    expected_fixed_len: ?u64 = null,
    received_at_ns: u64 = 0,
    capture_status: http.Status = .ok,
    capture_reason: []u8 = &.{},
    capture_headers: http.Headers = .empty,
    capture_body: std.ArrayList(u8) = .empty,
    tee_reader: Reader = undefined,
    tee_buf: [4096]u8 = undefined,

    fn create(
        cache: *CacheTransport,
        method: http.Method,
        norm_target: []const u8,
        req: Transport.ExchangeRequest,
        inner: Transport.Exchange,
        sent_validators: bool,
        has_auth: bool,
    ) !*CachingExchange {
        const gpa = cache.gpa;
        const ex = try gpa.create(CachingExchange);
        errdefer gpa.destroy(ex);

        const origin_copy = try req.origin.dupeOwned(gpa);
        errdefer {
            var o = origin_copy;
            o.deinitOwned(gpa);
        }
        const target_copy = try gpa.dupe(u8, norm_target);
        errdefer gpa.free(target_copy);

        var req_hdrs = try http.Headers.initSlice(gpa, req.headers);
        errdefer req_hdrs.deinit(gpa);

        ex.* = .{
            .cache = cache,
            .method = method,
            .origin = origin_copy,
            .target = target_copy,
            .req_headers = req_hdrs,
            .parse_options = req.parse_options,
            .connect_timeout = req.connect_timeout,
            .response_header_timeout = req.response_header_timeout,
            .read_idle_timeout = req.read_idle_timeout,
            .expect_continue_timeout = req.expect_continue_timeout,
            .close_connection = req.close_connection,
            .inner = inner,
            .sent_validators = sent_validators,
            .has_auth = has_auth,
        };
        // Non-empty buffer required so callers using `peek`/`takeByte`/`takeDelimiter`
        // work identically on cache misses as on cache hits and uncached streams.
        ex.tee_reader = .{
            .vtable = &.{ .stream = teeStreamImpl },
            .buffer = &ex.tee_buf,
            .seek = 0,
            .end = 0,
        };
        _ = cache.active_exchanges.fetchAdd(1, .acq_rel);
        return ex;
    }

    fn handle(self: *CachingExchange) Transport.Exchange {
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
        const self: *CachingExchange = @ptrCast(@alignCast(ptr));
        return self.inner.writer();
    }

    fn unwrapWriteErrorImpl(ptr: *const anyopaque) ?anyerror {
        const self: *const CachingExchange = @ptrCast(@alignCast(ptr));
        return self.inner.unwrapWriteError();
    }

    fn receiveHeadImpl(ptr: *anyopaque) anyerror!*const h1.ResponseHead {
        const self: *CachingExchange = @ptrCast(@alignCast(ptr));
        switch (self.state) {
            .revalidated => return self.revalidated_delegate.?.receiveHead(),
            .head_received => return self.inner.receiveHead(),
            .failed => return self.fail_err orelse error.ConnectionClosed,
            .open => {},
        }

        var head = try self.inner.receiveHead();

        // Handle 304 Not Modified conditional revalidation.
        if (self.sent_validators and head.status == .not_modified) {
            const k: CacheKey = .{
                .method = self.method,
                .origin = self.origin,
                .target = self.target,
            };
            if (try self.cache.revalidateEntryWith304(k, self.req_headers.items(), head, self.has_auth)) |deleg| {
                self.inner.deinit();
                self.inner_alive = false;
                self.revalidated_delegate = deleg;
                self.state = .revalidated;
                return self.revalidated_delegate.?.receiveHead();
            }

            // Cached entry was evicted between conditional injection and 304 response:
            // fall back to an unconditional GET instead of leaking a raw 304.
            self.inner.deinit();
            self.inner_alive = false;
            self.sent_validators = false;
            self.inner = self.cache.inner.openExchange(.{
                .method = self.method,
                .origin = self.origin,
                .target = self.target,
                .headers = self.req_headers.items(),
                .body = .none,
                .parse_options = self.parse_options,
                .connect_timeout = self.connect_timeout,
                .response_header_timeout = self.response_header_timeout,
                .read_idle_timeout = self.read_idle_timeout,
                .expect_continue_timeout = self.expect_continue_timeout,
                .close_connection = self.close_connection,
            }) catch |err| {
                self.state = .failed;
                self.fail_err = err;
                return err;
            };
            self.inner_alive = true;
            head = self.inner.receiveHead() catch |err| {
                self.state = .failed;
                self.fail_err = err;
                return err;
            };
        }

        const now_epoch_s: i64 = @intCast(zio.Timestamp.now(.real).toSeconds());
        const fits_fixed = switch (head.framing) {
            .fixed => |len| len <= self.cache.config.max_entry_bytes and len <= self.cache.config.max_total_bytes,
            else => true,
        };
        if (fits_fixed and policy.evaluateStoreability(
            head.status,
            &head.headers,
            self.has_auth,
            self.cache.config.cache_authorized_requests,
            now_epoch_s,
        ) != null) {
            const gpa = self.cache.gpa;
            const reason_dup = try gpa.dupe(u8, head.reason);
            errdefer gpa.free(reason_dup);
            const hdrs_dup = try head.headers.clone(gpa);
            self.capture_status = head.status;
            self.capture_reason = reason_dup;
            self.capture_headers = hdrs_dup;
            self.received_at_ns = zio.Timestamp.now(.awake).toNanoseconds();
            self.capturing = true;

            // Fixed-length readers may satisfy `readSliceAll(len)` without a trailing 0-byte
            // read, so track `expected_fixed_len` to detect exact EOF during capture.
            switch (head.framing) {
                .none => self.eof_reached = true,
                .fixed => |len| {
                    self.expected_fixed_len = len;
                    if (len == 0) self.eof_reached = true;
                },
                else => self.expected_fixed_len = null,
            }
        }

        self.state = .head_received;
        return head;
    }

    fn readerImpl(ptr: *anyopaque) *Reader {
        const self: *CachingExchange = @ptrCast(@alignCast(ptr));
        if (self.revalidated_delegate) |*d| return d.reader();
        if (self.capturing) return &self.tee_reader;
        return self.inner.reader();
    }

    fn teeStreamImpl(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const self: *CachingExchange = @fieldParentPtr("tee_reader", r);
        const inner_r = self.inner.reader();

        if (!self.capturing) {
            return inner_r.stream(w, limit);
        }

        // Non-blocking chunk read via `peekGreedy(1)` preserves incremental streaming
        // latency (never stalls waiting to fill a large scratch buffer).
        const avail = inner_r.peekGreedy(1) catch |err| switch (err) {
            error.EndOfStream => {
                self.eof_reached = true;
                return error.EndOfStream;
            },
            error.ReadFailed => {
                self.abortCapture();
                return error.ReadFailed;
            },
        };

        const n = limit.minInt(avail.len);
        if (n == 0) return 0;
        const slice = avail[0..n];

        w.writeAll(slice) catch |err| {
            self.abortCapture();
            return err;
        };
        inner_r.toss(n);

        const max_cap = @min(self.cache.config.max_entry_bytes, self.cache.config.max_total_bytes);
        if (self.capture_body.items.len + n > max_cap) {
            self.abortCapture();
        } else {
            self.capture_body.appendSlice(self.cache.gpa, slice) catch {
                self.abortCapture();
            };
            if (self.expected_fixed_len) |expected| {
                if (self.capture_body.items.len == expected) {
                    self.eof_reached = true;
                }
            }
        }
        return n;
    }

    fn abortCapture(self: *CachingExchange) void {
        self.capturing = false;
        self.eof_reached = false;
        self.capture_body.clearAndFree(self.cache.gpa);
    }

    fn unwrapReadErrorImpl(ptr: *const anyopaque) ?anyerror {
        const self: *const CachingExchange = @ptrCast(@alignCast(ptr));
        if (self.revalidated_delegate) |*d| return d.unwrapReadError();
        return self.inner.unwrapReadError();
    }

    fn deinitImpl(ptr: *anyopaque) void {
        const self: *CachingExchange = @ptrCast(@alignCast(ptr));
        const gpa = self.cache.gpa;

        // Commit to cache only if capturing succeeded through complete response EOF
        // and the caller actually consumed all buffered bytes from `tee_reader`.
        if (self.capturing and self.eof_reached and self.tee_reader.bufferedLen() == 0) {
            if (self.capture_body.toOwnedSlice(gpa)) |body_owned| {
                const reason_moved = self.capture_reason;
                self.capture_reason = &.{};
                self.cache.commitOwnedEntry(
                    self.method,
                    self.origin,
                    self.target,
                    self.req_headers.items(),
                    self.has_auth,
                    self.capture_status,
                    self.received_at_ns,
                    reason_moved,
                    &self.capture_headers,
                    body_owned,
                );
            } else |_| {}
        }

        if (self.revalidated_delegate) |*d| d.deinit();
        if (self.inner_alive) self.inner.deinit();

        if (self.capture_reason.len > 0) gpa.free(self.capture_reason);
        self.capture_headers.deinit(gpa);
        self.capture_body.deinit(gpa);
        self.req_headers.deinit(gpa);
        var o = self.origin;
        o.deinitOwned(gpa);
        gpa.free(self.target);
        const cache = self.cache;
        gpa.destroy(self);
        _ = cache.active_exchanges.fetchSub(1, .acq_rel);
    }
};

/// Passthrough exchange for unsafe methods that invalidates cached GET/HEAD entries
/// (effective target plus same-origin `Location` / `Content-Location`) per RFC 9111 §4.4.
const InvalidatingExchange = struct {
    const State = enum {
        open,
        head_received,
    };

    cache: *CacheTransport,
    origin: http.Origin,
    target: []u8,
    inner: Transport.Exchange,
    state: State = .open,

    fn handle(self: *InvalidatingExchange) Transport.Exchange {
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
        const self: *InvalidatingExchange = @ptrCast(@alignCast(ptr));
        return self.inner.writer();
    }

    fn unwrapWriteErrorImpl(ptr: *const anyopaque) ?anyerror {
        const self: *const InvalidatingExchange = @ptrCast(@alignCast(ptr));
        return self.inner.unwrapWriteError();
    }

    fn receiveHeadImpl(ptr: *anyopaque) anyerror!*const h1.ResponseHead {
        const self: *InvalidatingExchange = @ptrCast(@alignCast(ptr));
        switch (self.state) {
            .head_received => return self.inner.receiveHead(),
            .open => {},
        }

        const head = try self.inner.receiveHead();
        const code = http.statusCode(head.status);
        if (code >= 200 and code <= 399) {
            self.cache.invalidateUrl(self.origin, self.target);
            if (head.headers.get("Location")) |loc| {
                self.invalidateRelatedLocation(loc);
            }
            if (head.headers.get("Content-Location")) |cloc| {
                self.invalidateRelatedLocation(cloc);
            }
        }
        self.state = .head_received;
        return head;
    }

    fn invalidateRelatedLocation(self: *InvalidatingExchange, raw_loc: []const u8) void {
        const loc = http.trimOws(raw_loc);
        if (loc.len == 0) return;

        // Build base URL for `(self.origin, self.target)` so relative, scheme-relative,
        // and `#fragment`-bearing `Location` / `Content-Location` values resolve accurately.
        const base_url = switch (self.origin) {
            .net => |n| if (self.origin.isIpv6())
                self.cache.gpa.print("{s}://[{s}]:{d}{s}", .{ @tagName(n.scheme), n.host, n.port, self.target }) catch return
            else
                self.cache.gpa.print("{s}://{s}:{d}{s}", .{ @tagName(n.scheme), n.host, n.port, self.target }) catch return,
            .unix => {
                if (loc[0] == '/') {
                    const clean = if (std.mem.findScalar(u8, loc, '#')) |hash| loc[0..hash] else loc;
                    self.cache.invalidateUrl(self.origin, normalizeTarget(clean));
                }
                return;
            },
        };
        defer self.cache.gpa.free(base_url);

        const base_uri = std.Uri.parse(base_url) catch return;
        const resolved = http.resolveRedirectUrl(self.cache.gpa, base_uri, loc) catch return;
        defer self.cache.gpa.free(resolved);

        const uri = std.Uri.parse(resolved) catch return;
        var hbuf: [http.Origin.max_host_len]u8 = undefined;
        const loc_origin = http.Origin.fromUri(uri, &hbuf) catch return;
        if (!loc_origin.eql(self.origin)) return;

        const target = http.extractRequestTargetAlloc(self.cache.gpa, resolved) catch return;
        defer self.cache.gpa.free(target);
        self.cache.invalidateUrl(self.origin, normalizeTarget(target));
    }

    fn readerImpl(ptr: *anyopaque) *Reader {
        const self: *InvalidatingExchange = @ptrCast(@alignCast(ptr));
        return self.inner.reader();
    }

    fn unwrapReadErrorImpl(ptr: *const anyopaque) ?anyerror {
        const self: *const InvalidatingExchange = @ptrCast(@alignCast(ptr));
        return self.inner.unwrapReadError();
    }

    fn deinitImpl(ptr: *anyopaque) void {
        const self: *InvalidatingExchange = @ptrCast(@alignCast(ptr));
        const gpa = self.cache.gpa;
        self.inner.deinit();
        var o = self.origin;
        o.deinitOwned(gpa);
        gpa.free(self.target);
        const cache = self.cache;
        gpa.destroy(self);
        _ = cache.active_exchanges.fetchSub(1, .acq_rel);
    }
};

fn computeEntryByteSize(
    payload: *const EntryPayload,
    target_len: usize,
    origin: http.Origin,
    etag: ?[]const u8,
    last_modified: ?[]const u8,
    vary: []const VaryPair,
) usize {
    var total: usize = payload.body.bytes.len + payload.reason.len + payload.headers.byteSize() +
        target_len + origin.hostOrPath().len + 128;
    if (etag) |e| total += e.len;
    if (last_modified) |lm| total += lm.len;
    for (vary) |vp| total += vp.name.len + vp.value.len;
    return total;
}

// ===========================================================================
// Tests
// ===========================================================================

const MockTransport = @import("testing/MockTransport.zig");
const RetryTransport = @import("RetryTransport.zig");
const Client = @import("Client.zig");

test "CacheTransport multi-variant Vary coexistence, Expires header, only-if-cached 504, and Location invalidation" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    var mock: MockTransport = .init(gpa);
    defer mock.deinit();

    try mock.pushResponse(.{
        .status = .ok,
        .headers = &.{
            .{ .name = "Cache-Control", .value = "max-age=60" },
            .{ .name = "Vary", .value = "Accept-Language" },
            .{ .name = "Set-Cookie", .value = "sid=first-call-only" },
            .{ .name = "Keep-Alive", .value = "timeout=5" },
        },
        .body = "en-body",
    });
    try mock.pushResponse(.{
        .status = .ok,
        .headers = &.{
            .{ .name = "Cache-Control", .value = "max-age=60" },
            .{ .name = "Vary", .value = "Accept-Language" },
        },
        .body = "zh-body",
    });
    try mock.pushResponse(.{
        .status = .ok,
        .headers = &.{
            .{ .name = "Date", .value = "Mon, 01 Jan 2026 00:00:00 GMT" },
            .{ .name = "Expires", .value = "Mon, 01 Jan 2026 01:00:00 GMT" },
        },
        .body = "expires-cached",
    });
    // Safe OPTIONS must NOT invalidate cached GET entries.
    try mock.pushResponse(.{ .status = .no_content });
    // POST /submit returning 201 + relative Location with fragment invalidates /items.
    try mock.pushResponse(.{
        .status = .created,
        .headers = &.{.{ .name = "Location", .value = "/items#top" }},
    });
    try mock.pushResponse(.{
        .status = .ok,
        .body = "after-location-invalidation",
    });

    var cache = CacheTransport.init(gpa, mock.transport(), .{});
    defer cache.deinit();

    var client = Client.initWithTransport(gpa, rt.io(), cache.transport(), .{});
    defer client.deinit();

    {
        var r_en = try client.fetch(.{
            .url = "http://api.example/items",
            .headers = &.{.{ .name = "Accept-Language", .value = "en" }},
        });
        defer r_en.deinit();
        try std.testing.expectEqualStrings("en-body", r_en.body);
        // Live miss response still receives Set-Cookie.
        try std.testing.expectEqualStrings("sid=first-call-only", r_en.headers.get("Set-Cookie").?);

        var r_zh = try client.fetch(.{
            .url = "http://api.example/items",
            .headers = &.{.{ .name = "Accept-Language", .value = "zh" }},
        });
        defer r_zh.deinit();
        try std.testing.expectEqualStrings("zh-body", r_zh.body);
    }

    // Both variants hit cache with zero upstream calls AND Set-Cookie / Keep-Alive stripped!
    {
        var hit_en = try client.fetch(.{
            .url = "http://api.example/items",
            .headers = &.{.{ .name = "Accept-Language", .value = "en" }},
        });
        defer hit_en.deinit();
        try std.testing.expectEqualStrings("en-body", hit_en.body);
        try std.testing.expect(!hit_en.headers.has("Set-Cookie"));
        try std.testing.expect(!hit_en.headers.has("Keep-Alive"));

        var hit_zh = try client.fetch(.{
            .url = "http://api.example/items",
            .headers = &.{.{ .name = "Accept-Language", .value = "zh" }},
        });
        defer hit_zh.deinit();
        try std.testing.expectEqualStrings("zh-body", hit_zh.body);
        try std.testing.expectEqual(@as(usize, 2), mock.requests().len);
        try std.testing.expectEqual(@as(u64, 2), cache.stats().hits);
    }

    // `only-if-cached` on uncached URL returns 504 Gateway Timeout without upstream I/O
    {
        var miss = try client.fetch(.{
            .url = "http://api.example/never-cached",
            .headers = &.{.{ .name = "Cache-Control", .value = "only-if-cached" }},
        });
        defer miss.deinit();
        try std.testing.expectEqual(http.Status.gateway_timeout, miss.status);
        try std.testing.expectEqual(@as(usize, 2), mock.requests().len);
    }

    // `Expires` + `Date` caches cleanly for 1 hour
    {
        var e1 = try client.get("http://api.example/legacy-expires");
        defer e1.deinit();
        try std.testing.expectEqualStrings("expires-cached", e1.body);

        var e2 = try client.get("http://api.example/legacy-expires");
        defer e2.deinit();
        try std.testing.expectEqualStrings("expires-cached", e2.body);
        try std.testing.expectEqual(@as(usize, 3), mock.requests().len);
    }

    // OPTIONS /items MUST NOT invalidate GET /items
    {
        var ro = try client.fetch(.{ .method = .OPTIONS, .url = "http://api.example/items" });
        defer ro.deinit();
        try std.testing.expectEqual(@as(usize, 4), mock.requests().len);

        var still_cached = try client.fetch(.{
            .url = "http://api.example/items",
            .headers = &.{.{ .name = "Accept-Language", .value = "en" }},
        });
        defer still_cached.deinit();
        try std.testing.expectEqualStrings("en-body", still_cached.body);
        try std.testing.expectEqual(@as(usize, 4), mock.requests().len);
    }

    // POST /submit with `Location: /items#top` invalidates `/items` per RFC 9111 §4.4
    {
        var rp = try client.fetch(.{ .method = .POST, .url = "http://api.example/submit" });
        defer rp.deinit();
        try std.testing.expectEqual(http.Status.created, rp.status);

        var after = try client.fetch(.{
            .url = "http://api.example/items",
            .headers = &.{.{ .name = "Accept-Language", .value = "en" }},
        });
        defer after.deinit();
        try std.testing.expectEqualStrings("after-location-invalidation", after.body);
        try std.testing.expectEqual(@as(usize, 6), mock.requests().len);
    }
}

test "CacheTransport ETag/Last-Modified 304 revalidation, 304 no-store eviction, multi-value headers, and LRU order" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    var mock: MockTransport = .init(gpa);
    defer mock.deinit();

    // 1. Response with ETag + Last-Modified + no-cache
    try mock.pushResponse(.{
        .status = .ok,
        .headers = &.{
            .{ .name = "Cache-Control", .value = "no-cache" },
            .{ .name = "ETag", .value = "\"v1\"" },
            .{ .name = "Last-Modified", .value = "Wed, 21 Oct 2015 07:28:00 GMT" },
            .{ .name = "X-Tag", .value = "old1" },
            .{ .name = "X-Tag", .value = "old2" },
        },
        .body = "cached-payload",
    });
    // 2. 304 Not Modified with multiple X-Tag headers & max-age=120
    try mock.pushResponse(.{
        .status = .not_modified,
        .headers = &.{
            .{ .name = "Cache-Control", .value = "max-age=120" },
            .{ .name = "X-Tag", .value = "new1" },
            .{ .name = "X-Tag", .value = "new2" },
        },
    });
    // 3. 304 transitioning entry to `no-store` (forced by request `Cache-Control: no-cache`)
    try mock.pushResponse(.{
        .status = .not_modified,
        .headers = &.{.{ .name = "Cache-Control", .value = "no-store" }},
    });
    // 4-6. LRU test: cache A, cache B, touch A, cache C -> B evicted, A stays!
    try mock.pushResponse(.{
        .status = .ok,
        .headers = &.{.{ .name = "Cache-Control", .value = "max-age=60" }},
        .body = "a",
    });
    try mock.pushResponse(.{
        .status = .ok,
        .headers = &.{.{ .name = "Cache-Control", .value = "max-age=60" }},
        .body = "b",
    });
    try mock.pushResponse(.{
        .status = .ok,
        .headers = &.{.{ .name = "Cache-Control", .value = "max-age=60" }},
        .body = "c",
    });

    var cache = CacheTransport.init(gpa, mock.transport(), .{
        .max_entries = 2,
    });
    defer cache.deinit();

    var client = Client.initWithTransport(gpa, rt.io(), cache.transport(), .{});
    defer client.deinit();

    // Initial fetch stores payload + ETag + Last-Modified
    {
        var r1 = try client.get("http://cdn.example/item");
        defer r1.deinit();
        try std.testing.expectEqualStrings("cached-payload", r1.body);
        try std.testing.expectEqual(@as(u64, 1), cache.stats().misses);
    }

    // Second fetch sends both If-None-Match and If-Modified-Since, receives 304 with multi-value X-Tag
    {
        var r2 = try client.get("http://cdn.example/item");
        defer r2.deinit();
        try std.testing.expectEqual(http.Status.ok, r2.status);
        try std.testing.expectEqualStrings("cached-payload", r2.body);

        var tag_it = r2.headers.valueIterator("X-Tag");
        try std.testing.expectEqualStrings("new1", tag_it.next().?);
        try std.testing.expectEqualStrings("new2", tag_it.next().?);
        try std.testing.expectEqual(@as(?[]const u8, null), tag_it.next());

        const second_req = mock.requests()[1];
        try std.testing.expectEqualStrings("\"v1\"", second_req.headers.get("If-None-Match").?);
        try std.testing.expectEqualStrings("Wed, 21 Oct 2015 07:28:00 GMT", second_req.headers.get("If-Modified-Since").?);
        try std.testing.expectEqual(@as(u64, 1), cache.stats().revalidated_hits);
        // Revalidated hit must NOT double-count as a miss.
        try std.testing.expectEqual(@as(u64, 1), cache.stats().misses);
    }

    // Force revalidation -> 304 `no-store` serves snapshot once and evicts entry
    {
        var r3 = try client.fetch(.{
            .url = "http://cdn.example/item",
            .headers = &.{.{ .name = "Cache-Control", .value = "no-cache" }},
        });
        defer r3.deinit();
        try std.testing.expectEqualStrings("cached-payload", r3.body);
        try std.testing.expectEqual(@as(usize, 0), cache.stats().entries);
    }

    // True LRU order verification: cache /a, cache /b, hit /a (promotes /a), cache /c -> /b evicted, /a still hits!
    {
        var ra = try client.get("http://cdn.example/a");
        defer ra.deinit();
        var rb = try client.get("http://cdn.example/b");
        defer rb.deinit();
        var ra_hit = try client.get("http://cdn.example/a");
        defer ra_hit.deinit();
        var rc = try client.get("http://cdn.example/c");
        defer rc.deinit();
        try std.testing.expectEqual(@as(usize, 2), cache.stats().entries);

        const reqs_before = mock.requests().len;
        var ra_still = try client.get("http://cdn.example/a");
        defer ra_still.deinit();
        try std.testing.expectEqualStrings("a", ra_still.body);
        try std.testing.expectEqual(reqs_before, mock.requests().len);

        // Explicit invalidate() removes /a
        cache.invalidate(.initNet(.http, "cdn.example", 80), "/a");
        try std.testing.expectEqual(@as(usize, 1), cache.stats().entries);
    }
}

test "CacheTransport partial streaming read does not cache, exact Content-Length read does cache, 304 OOM is leak-free" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    // 1. Partial streaming read does NOT cache; exact Content-Length read DOES cache.
    {
        var mock: MockTransport = .init(gpa);
        defer mock.deinit();

        try mock.pushResponse(.{
            .status = .ok,
            .headers = &.{.{ .name = "Cache-Control", .value = "max-age=60" }},
            .body = "0123456789abcdef",
        });
        try mock.pushResponse(.{
            .status = .ok,
            .headers = &.{.{ .name = "Cache-Control", .value = "max-age=60" }},
            .body = "exact16bytesbody",
        });

        var cache = CacheTransport.init(gpa, mock.transport(), .{});
        defer cache.deinit();

        var client = Client.initWithTransport(gpa, rt.io(), cache.transport(), .{});
        defer client.deinit();

        {
            var req = try client.open(.{ .url = "http://api.example/partial" });
            defer req.deinit();
            var resp = try req.receiveHead();
            var small: [4]u8 = undefined;
            _ = try resp.reader().readSliceShort(&small);
            resp.deinit();
            try std.testing.expectEqual(@as(usize, 0), cache.stats().entries);
        }

        // Caller reads exact 16 bytes without an extra EOF read -> still commits cleanly!
        {
            var req = try client.open(.{ .url = "http://api.example/exact" });
            defer req.deinit();
            var resp = try req.receiveHead();
            var exact: [16]u8 = undefined;
            try resp.reader().readSliceAll(&exact);
            resp.deinit();
            try std.testing.expectEqual(@as(usize, 1), cache.stats().entries);
        }
    }

    // 2. OOM inside revalidateEntryWith304 leaves existing cache entry intact with zero leaks/double-free.
    {
        var mock: MockTransport = .init(gpa);
        defer mock.deinit();

        try mock.pushResponse(.{
            .status = .ok,
            .headers = &.{
                .{ .name = "Cache-Control", .value = "no-cache" },
                .{ .name = "ETag", .value = "\"v1\"" },
            },
            .body = "payload",
        });

        var cache = CacheTransport.init(gpa, mock.transport(), .{});
        defer cache.deinit();

        const origin: http.Origin = .initNet(.http, "oom.example", 80);
        {
            var ex = try cache.transport().openExchange(.{ .method = .GET, .origin = origin, .target = "/r" });
            defer ex.deinit();
            _ = try ex.receiveHead();
            const b = try ex.reader().allocRemaining(gpa, .limited(64));
            gpa.free(b);
        }

        var not_mod_hdrs: http.Headers = .empty;
        defer not_mod_hdrs.deinit(gpa);
        try not_mod_hdrs.append(gpa, "Cache-Control", "max-age=60");
        try not_mod_hdrs.append(gpa, "ETag", "\"v2\"");
        try not_mod_hdrs.append(gpa, "Last-Modified", "Wed, 21 Oct 2015 07:28:00 GMT");
        const not_mod: h1.ResponseHead = .{
            .version = .@"HTTP/1.1",
            .status = .not_modified,
            .reason = "Not Modified",
            .headers = not_mod_hdrs,
            .framing = .none,
            .keep_alive = true,
        };

        // Sweep every allocation fail-point during 304 merge to guarantee zero double-free / leak.
        const saved_gpa = cache.gpa;
        defer cache.gpa = saved_gpa;
        var fail_idx: usize = 0;
        while (fail_idx < 16) : (fail_idx += 1) {
            var fa = std.testing.FailingAllocator.init(gpa, .{ .fail_index = fail_idx });
            cache.gpa = fa.allocator();
            const res = cache.revalidateEntryWith304(
                .{ .method = .GET, .origin = origin, .target = "/r" },
                &.{},
                &not_mod,
                false,
            );
            if (res) |ex_opt| {
                if (ex_opt) |ex| {
                    var copy = ex;
                    copy.deinit();
                }
                break;
            } else |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
            }
        }
    }
}

test "CacheTransport -> RetryTransport stacking, 304 Set-Cookie isolation, evicted fallback, and multi-value Vary" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    // 1. Recommended stacking: CacheTransport -> RetryTransport -> MockTransport
    {
        var mock: MockTransport = .init(gpa);
        defer mock.deinit();

        try mock.pushResponse(.{ .status = .service_unavailable });
        try mock.pushResponse(.{
            .status = .ok,
            .headers = &.{
                .{ .name = "Cache-Control", .value = "no-cache" },
                .{ .name = "ETag", .value = "\"v1\"" },
                .{ .name = "X-Rev", .value = "1" },
            },
            .body = "hello-stacked",
        });
        try mock.pushResponse(.{
            .status = .not_modified,
            .headers = &.{
                .{ .name = "Cache-Control", .value = "max-age=60" },
                .{ .name = "X-Rev", .value = "2" },
                .{ .name = "Set-Cookie", .value = "sid=fresh304" },
                .{ .name = "Connection", .value = "keep-alive, X-Custom-Hop" },
                .{ .name = "Keep-Alive", .value = "timeout=5" },
                .{ .name = "X-Custom-Hop", .value = "drop-me" },
            },
        });

        var retry = RetryTransport.init(mock.transport(), .{
            .max_retries = 2,
            .initial_backoff = .fromMilliseconds(1),
        });
        var cache = CacheTransport.init(gpa, retry.transport(), .{});
        defer cache.deinit();

        var client = Client.initWithTransport(gpa, rt.io(), cache.transport(), .{});
        defer client.deinit();

        // First GET retries 503 -> 200 and stores in cache
        {
            var r1 = try client.get("http://stack.example/item");
            defer r1.deinit();
            try std.testing.expectEqualStrings("hello-stacked", r1.body);
            try std.testing.expectEqual(@as(usize, 2), mock.requests().len);
        }

        // Second GET revalidates via 304 -> live response gets Set-Cookie, hop-by-hop dropped
        {
            var r2 = try client.get("http://stack.example/item");
            defer r2.deinit();
            try std.testing.expectEqualStrings("hello-stacked", r2.body);
            try std.testing.expectEqualStrings("2", r2.headers.get("X-Rev").?);
            try std.testing.expectEqualStrings("sid=fresh304", r2.headers.get("Set-Cookie").?);
            try std.testing.expect(!r2.headers.has("Keep-Alive"));
            try std.testing.expect(!r2.headers.has("X-Custom-Hop"));
        }

        // Third GET hits cache with 0 upstream calls and no Set-Cookie
        {
            var r3 = try client.get("http://stack.example/item");
            defer r3.deinit();
            try std.testing.expectEqualStrings("hello-stacked", r3.body);
            try std.testing.expect(!r3.headers.has("Set-Cookie"));
            try std.testing.expectEqual(@as(usize, 3), mock.requests().len);
        }
    }

    // 2. 304 after entry eviction falls back cleanly to unconditional GET (and handles fallback open failure safely)
    {
        var mock: MockTransport = .init(gpa);
        defer mock.deinit();

        try mock.pushResponse(.{
            .status = .ok,
            .headers = &.{
                .{ .name = "Cache-Control", .value = "no-cache" },
                .{ .name = "ETag", .value = "\"e1\"" },
            },
            .body = "v1",
        });
        try mock.pushResponse(.{ .status = .not_modified });
        try mock.pushResponse(.{
            .status = .ok,
            .headers = &.{.{ .name = "Cache-Control", .value = "max-age=60" }},
            .body = "fresh-unconditional",
        });

        var cache = CacheTransport.init(gpa, mock.transport(), .{});
        defer cache.deinit();

        const origin: http.Origin = .initNet(.http, "evict.example", 80);
        {
            var ex = try cache.transport().openExchange(.{ .method = .GET, .origin = origin, .target = "/r" });
            defer ex.deinit();
            _ = try ex.receiveHead();
            const b = try ex.reader().allocRemaining(gpa, .limited(64));
            gpa.free(b);
        }

        {
            var ex = try cache.transport().openExchange(.{ .method = .GET, .origin = origin, .target = "/r" });
            defer ex.deinit();
            cache.clear();

            const head = try ex.receiveHead();
            try std.testing.expectEqual(http.Status.ok, head.status);
            const b = try ex.reader().allocRemaining(gpa, .limited(64));
            defer gpa.free(b);
            try std.testing.expectEqualStrings("fresh-unconditional", b);
            try std.testing.expectEqual(@as(usize, 3), mock.requests().len);
            try std.testing.expect(!mock.requests()[2].headers.has("If-None-Match"));
        }
    }

    // 3. Multi-value Vary + Vary: * non-cacheable + concurrent zio.Group access
    {
        var mock: MockTransport = .init(gpa);
        defer mock.deinit();

        try mock.pushResponse(.{
            .status = .ok,
            .headers = &.{
                .{ .name = "Cache-Control", .value = "max-age=60" },
                .{ .name = "Vary", .value = "Accept-Language" },
                .{ .name = "Vary", .value = "*" },
            },
            .body = "never-cached",
        });
        try mock.pushResponse(.{
            .status = .ok,
            .headers = &.{
                .{ .name = "Cache-Control", .value = "max-age=60" },
                .{ .name = "Vary", .value = "Accept-Language" },
            },
            .body = "en-fr",
        });

        var cache = CacheTransport.init(gpa, mock.transport(), .{});
        defer cache.deinit();

        var client = Client.initWithTransport(gpa, rt.io(), cache.transport(), .{});
        defer client.deinit();

        var r_star = try client.get("http://vary.example/star");
        defer r_star.deinit();
        try std.testing.expectEqual(@as(usize, 0), cache.stats().entries);

        var r1 = try client.fetch(.{
            .url = "http://vary.example/doc",
            .headers = &.{
                .{ .name = "Accept-Language", .value = "en" },
                .{ .name = "Accept-Language", .value = "fr" },
            },
        });
        defer r1.deinit();

        // Concurrent hits against the same cached variant via zio.Group
        const ReaderTask = struct {
            ok: std.atomic.Value(u32) = .init(0),
            fn run(self: *@This(), c: *Client) void {
                var r = c.fetch(.{
                    .url = "http://vary.example/doc",
                    .headers = &.{
                        .{ .name = "Accept-Language", .value = "en" },
                        .{ .name = "Accept-Language", .value = "fr" },
                    },
                }) catch return;
                defer r.deinit();
                if (std.mem.eql(u8, r.body, "en-fr")) {
                    _ = self.ok.fetchAdd(1, .acq_rel);
                }
            }
        };
        var task_state: ReaderTask = .{};
        var grp: zio.Group = .init;
        for (0..6) |_| try grp.spawn(ReaderTask.run, .{ &task_state, &client });
        try grp.wait();
        try std.testing.expectEqual(@as(u32, 6), task_state.ok.load(.acquire));
        try std.testing.expectEqual(@as(usize, 2), mock.requests().len);
        try std.testing.expectEqual(@as(u64, 6), cache.stats().hits);
    }
}

test "CacheTransport guards Cookie bypass, Authorization must-revalidate, buffered miss takeDelimiter, Vary LRU, and 3-layer stack" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    // 1. Streaming cache miss supports buffered takeDelimiter('\n') and still commits to cache on EOF.
    {
        var mock: MockTransport = .init(gpa);
        defer mock.deinit();
        try mock.pushResponse(.{
            .status = .ok,
            .headers = &.{.{ .name = "Cache-Control", .value = "max-age=60" }},
            .body = "row1\nrow2\n",
        });

        var cache = CacheTransport.init(gpa, mock.transport(), .{});
        defer cache.deinit();
        var client = Client.initWithTransport(gpa, rt.io(), cache.transport(), .{});
        defer client.deinit();

        var req = try client.open(.{ .url = "http://stream.example/rows" });
        defer req.deinit();
        var stream = try req.receiveHead();
        try std.testing.expectEqualStrings("row1", (try stream.reader().takeDelimiter('\n')).?);
        try std.testing.expectEqualStrings("row2", (try stream.reader().takeDelimiter('\n')).?);
        try std.testing.expectEqual(@as(?[]u8, null), try stream.reader().takeDelimiter('\n'));
        stream.deinit();

        var hit = try client.get("http://stream.example/rows");
        defer hit.deinit();
        try std.testing.expectEqualStrings("row1\nrow2\n", hit.body);
        try std.testing.expectEqual(@as(u64, 1), cache.stats().hits);
    }

    // 2. Requests carrying Cookie or Authorization bypass cache lookup & storage by default.
    {
        var mock: MockTransport = .init(gpa);
        defer mock.deinit();
        try mock.pushResponse(.{
            .status = .ok,
            .headers = &.{.{ .name = "Cache-Control", .value = "private, max-age=60" }},
            .body = "session-a",
        });
        try mock.pushResponse(.{
            .status = .ok,
            .headers = &.{.{ .name = "Cache-Control", .value = "private, max-age=60" }},
            .body = "session-b",
        });
        try mock.pushResponse(.{
            .status = .ok,
            .headers = &.{.{ .name = "Cache-Control", .value = "max-age=60" }},
            .body = "anon-public",
        });
        try mock.pushResponse(.{
            .status = .ok,
            .headers = &.{
                .{ .name = "Cache-Control", .value = "must-revalidate, max-age=60" },
                .{ .name = "ETag", .value = "\"u1\"" },
            },
            .body = "secret-u1",
        });
        try mock.pushResponse(.{
            .status = .unauthorized,
            .body = "denied",
        });

        var cache = CacheTransport.init(gpa, mock.transport(), .{});
        defer cache.deinit();
        var client = Client.initWithTransport(gpa, rt.io(), cache.transport(), .{});
        defer client.deinit();

        var c1 = try client.fetch(.{
            .url = "http://app.example/me",
            .headers = &.{.{ .name = "Cookie", .value = "sid=a" }},
        });
        defer c1.deinit();
        var c2 = try client.fetch(.{
            .url = "http://app.example/me",
            .headers = &.{.{ .name = "Cookie", .value = "sid=b" }},
        });
        defer c2.deinit();
        try std.testing.expectEqualStrings("session-b", c2.body);
        try std.testing.expectEqual(@as(u64, 0), cache.stats().hits);

        // Anonymous cached entry must NOT be served to an Authorization request, and user1's
        // ETag must never leak into user2's request.
        var anon = try client.get("http://app.example/vault");
        defer anon.deinit();
        try std.testing.expectEqualStrings("anon-public", anon.body);

        var a1 = try client.fetch(.{
            .url = "http://app.example/vault",
            .headers = &.{.{ .name = "Authorization", .value = "Bearer user1" }},
        });
        defer a1.deinit();
        try std.testing.expectEqualStrings("secret-u1", a1.body);

        var a2 = try client.fetch(.{
            .url = "http://app.example/vault",
            .headers = &.{.{ .name = "Authorization", .value = "Bearer user2" }},
        });
        defer a2.deinit();
        try std.testing.expectEqual(http.Status.unauthorized, a2.status);
        try std.testing.expect(!mock.requests()[4].headers.has("If-None-Match"));
        try std.testing.expectEqual(@as(u64, 0), cache.stats().hits);
    }

    // 2b. Newer Vary variant is not shadowed by an older empty-Vary entry (reverse scan order).
    {
        var mock: MockTransport = .init(gpa);
        defer mock.deinit();
        try mock.pushResponse(.{
            .status = .ok,
            .headers = &.{ .{ .name = "Cache-Control", .value = "no-cache" }, .{ .name = "ETag", .value = "\"v0\"" } },
            .body = "old-unvaried",
        });
        try mock.pushResponse(.{
            .status = .ok,
            .headers = &.{
                .{ .name = "Cache-Control", .value = "max-age=60" },
                .{ .name = "Vary", .value = "Accept-Language" },
            },
            .body = "new-en",
        });

        var cache = CacheTransport.init(gpa, mock.transport(), .{});
        defer cache.deinit();
        var client = Client.initWithTransport(gpa, rt.io(), cache.transport(), .{});
        defer client.deinit();

        var r0 = try client.fetch(.{
            .url = "http://shadow.example/p",
            .headers = &.{.{ .name = "Accept-Language", .value = "en" }},
        });
        defer r0.deinit();
        var r1 = try client.fetch(.{
            .url = "http://shadow.example/p",
            .headers = &.{.{ .name = "Accept-Language", .value = "en" }},
        });
        defer r1.deinit();
        try std.testing.expectEqualStrings("new-en", r1.body);

        var r2 = try client.fetch(.{
            .url = "http://shadow.example/p",
            .headers = &.{.{ .name = "Accept-Language", .value = "en" }},
        });
        defer r2.deinit();
        try std.testing.expectEqualStrings("new-en", r2.body);
        try std.testing.expectEqual(@as(u64, 1), cache.stats().hits);
    }

    // 3. Per-key Vary eviction uses LRU (evicts cold variant, keeps hot variant).
    {
        var mock: MockTransport = .init(gpa);
        defer mock.deinit();
        try mock.pushResponse(.{ .status = .ok, .headers = &.{ .{ .name = "Cache-Control", .value = "max-age=60" }, .{ .name = "Vary", .value = "Accept-Language" } }, .body = "en" });
        try mock.pushResponse(.{ .status = .ok, .headers = &.{ .{ .name = "Cache-Control", .value = "max-age=60" }, .{ .name = "Vary", .value = "Accept-Language" } }, .body = "fr" });
        try mock.pushResponse(.{ .status = .ok, .headers = &.{ .{ .name = "Cache-Control", .value = "max-age=60" }, .{ .name = "Vary", .value = "Accept-Language" } }, .body = "de" });

        var cache = CacheTransport.init(gpa, mock.transport(), .{ .max_variants_per_key = 2 });
        defer cache.deinit();
        var client = Client.initWithTransport(gpa, rt.io(), cache.transport(), .{});
        defer client.deinit();

        var r_en = try client.fetch(.{ .url = "http://v.example/p", .headers = &.{.{ .name = "Accept-Language", .value = "en" }} });
        defer r_en.deinit();
        var r_fr = try client.fetch(.{ .url = "http://v.example/p", .headers = &.{.{ .name = "Accept-Language", .value = "fr" }} });
        defer r_fr.deinit();
        // Touch `en` so `fr` becomes the LRU variant.
        var r_en_hit = try client.fetch(.{ .url = "http://v.example/p", .headers = &.{.{ .name = "Accept-Language", .value = "en" }} });
        defer r_en_hit.deinit();
        // Insert `de` -> must evict `fr` while keeping `en`.
        var r_de = try client.fetch(.{ .url = "http://v.example/p", .headers = &.{.{ .name = "Accept-Language", .value = "de" }} });
        defer r_de.deinit();
        var r_en_still = try client.fetch(.{ .url = "http://v.example/p", .headers = &.{.{ .name = "Accept-Language", .value = "en" }} });
        defer r_en_still.deinit();
        try std.testing.expectEqual(@as(u64, 2), cache.stats().hits);
        try std.testing.expectEqual(@as(usize, 3), mock.requests().len);
    }

    // 4. Full 3-layer stack: Client -> CacheTransport -> RetryTransport -> CircuitBreakerTransport -> Pool.
    {
        const MockServer = @import("testing/MockServer.zig");
        const CircuitBreakerTransport = @import("CircuitBreakerTransport.zig");
        const Pool = @import("Pool.zig");

        const FlakyOnce = struct {
            calls: std.atomic.Value(u32) = .init(0),
            fn handle(ctx: ?*anyopaque, stream: zio.net.Stream) void {
                const self: *@This() = @ptrCast(@alignCast(ctx.?));
                var rbuf: [512]u8 = undefined;
                var wbuf: [512]u8 = undefined;
                var r = stream.reader(&rbuf);
                var w = stream.writer(&wbuf);
                while (true) {
                    MockServer.drainHeaders(&r.interface) catch return;
                    const n = self.calls.fetchAdd(1, .acq_rel);
                    if (n == 0) {
                        w.interface.writeAll("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\nbusy") catch return;
                    } else {
                        w.interface.writeAll("HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 6\r\n\r\ncached") catch return;
                    }
                    w.interface.flush() catch return;
                }
            }
        };

        var st: FlakyOnce = .{};
        var srv: MockServer = undefined;
        try srv.start(&st, FlakyOnce.handle);
        defer srv.stop();

        var pool = Pool.init(gpa, rt.io(), .{});
        defer pool.deinit();
        var cb = CircuitBreakerTransport.init(gpa, pool.transport(), .{ .failure_threshold = 3 });
        defer cb.deinit();
        var retry = RetryTransport.init(cb.transport(), .{ .max_retries = 2, .initial_backoff = .fromMilliseconds(1) });
        var cache = CacheTransport.init(gpa, retry.transport(), .{});
        defer cache.deinit();

        var client = Client.initWithTransportAndPool(gpa, rt.io(), cache.transport(), &pool, .{});
        defer client.deinit();

        var url_buf: [64]u8 = undefined;
        const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/item", .{srv.port()});

        var first = try client.get(url);
        defer first.deinit();
        try std.testing.expectEqualStrings("cached", first.body);

        var second = try client.get(url);
        defer second.deinit();
        try std.testing.expectEqualStrings("cached", second.body);
        try std.testing.expectEqual(@as(u32, 2), st.calls.load(.acquire));
        try std.testing.expectEqual(@as(u64, 1), cache.stats().hits);
    }
}
