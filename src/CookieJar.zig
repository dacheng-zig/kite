//! Coroutine-safe RFC 6265 HTTP Cookie Jar.
//!
//! Stores cookies received via `Set-Cookie` response headers and computes the
//! matching `Cookie` request header for subsequent requests and redirect hops.
//! Enforces RFC 6265 domain-matching, host-only isolation, path-matching,
//! `Secure` scheme gating, `Max-Age` > `Expires` precedence, and longest-path ordering.

const std = @import("std");
const Allocator = std.mem.Allocator;

const zio = @import("zio");
const http = @import("http.zig");

const CookieJar = @This();

const Cookie = struct {
    name: []u8,
    value: []u8,
    /// True when `Set-Cookie` omitted `Domain`; matches only the exact request host.
    host_only: bool,
    path: []u8,
    secure: bool,
    http_only: bool,
    /// Unix timestamp in seconds when this cookie expires (`null` = session cookie).
    expires_epoch_s: ?i64,
    /// Monotonic insertion sequence for deterministic oldest-first global eviction.
    seq: u64 = 0,

    fn deinit(self: *Cookie, gpa: Allocator) void {
        gpa.free(self.name);
        gpa.free(self.value);
        gpa.free(self.path);
        self.* = undefined;
    }

    fn isExpired(self: *const Cookie, now_epoch_s: i64) bool {
        const exp = self.expires_epoch_s orelse return false;
        return exp <= now_epoch_s;
    }
};

/// Borrowed/serializable cookie snapshot used by `add`, `exportJsonAlloc`, and `importJson`.
pub const CookieEntry = struct {
    name: []const u8,
    value: []const u8,
    domain: []const u8,
    host_only: bool = true,
    path: []const u8 = "/",
    secure: bool = false,
    http_only: bool = false,
    expires_epoch_s: ?i64 = null,
};

/// Stateful Public Suffix List hook (`domain` is ASCII-lowercased with no trailing `.`).
pub const PublicSuffixHook = struct {
    ctx: ?*anyopaque = null,
    is_public_suffix: *const fn (ctx: ?*anyopaque, domain: []const u8) bool,
};

pub const Limits = struct {
    /// Maximum total cookies retained across all domains (RFC 6265 §6.1 baseline).
    max_cookies: usize = 3000,
    /// Maximum cookies retained per domain (oldest evicted first when exceeded).
    max_cookies_per_domain: usize = 50,
    /// Maximum byte length of a `Set-Cookie` header and stored `name + value + domain + path`.
    max_cookie_bytes: usize = 4096,
    /// Optional caller-supplied public suffix check (e.g. full Mozilla PSL).
    /// When `null`, rejects single-label TLDs and a built-in table of common
    /// multi-label public suffixes (`co.uk`, `com.cn`, `github.io`, etc.).
    public_suffix: ?PublicSuffixHook = null,
};

const DomainBucket = struct {
    key: []u8,
    cookies: std.ArrayList(Cookie) = .empty,

    fn deinit(self: *DomainBucket, gpa: Allocator) void {
        for (self.cookies.items) |*c| c.deinit(gpa);
        self.cookies.deinit(gpa);
        gpa.free(self.key);
        self.* = undefined;
    }
};

gpa: Allocator,
limits: Limits = .{},
mutex: zio.Mutex = .init,
/// Indexed by lowercased cookie domain so request matching runs in O(domain labels).
by_domain: std.StringHashMapUnmanaged(DomainBucket) = .empty,
total_count: usize = 0,
next_seq: u64 = 1,

pub fn init(gpa: Allocator) CookieJar {
    return .{ .gpa = gpa };
}

pub fn initWithLimits(gpa: Allocator, limits: Limits) CookieJar {
    return .{ .gpa = gpa, .limits = limits };
}

pub fn deinit(self: *CookieJar) void {
    self.mutex.lockUncancelable();
    defer self.mutex.unlock();

    var it = self.by_domain.valueIterator();
    while (it.next()) |bucket| {
        bucket.deinit(self.gpa);
    }
    self.by_domain.deinit(self.gpa);
    self.by_domain = .empty;
    self.total_count = 0;
}

/// Removes all stored cookies.
pub fn clear(self: *CookieJar) void {
    self.mutex.lockUncancelable();
    defer self.mutex.unlock();

    var it = self.by_domain.valueIterator();
    while (it.next()) |bucket| {
        bucket.deinit(self.gpa);
    }
    self.by_domain.clearRetainingCapacity();
    self.total_count = 0;
}

fn nowEpochSeconds() i64 {
    return @intCast(zio.Timestamp.now(.real).toSeconds());
}

/// Returns the number of currently stored (non-expired) cookies.
pub fn count(self: *CookieJar) usize {
    return self.countAt(nowEpochSeconds());
}

fn countAt(self: *CookieJar, now_epoch_s: i64) usize {
    // Non-cancelable locking keeps jar invariants consistent across `deinit`/queries that cannot fail with Canceled.
    self.mutex.lockUncancelable();
    defer self.mutex.unlock();
    self.purgeAllExpiredLocked(now_epoch_s, null);
    return self.total_count;
}

/// Returns an owned copy of the first non-expired cookie matching `(domain, name)`.
/// Caller frees the returned slice.
pub fn getValueAlloc(self: *CookieJar, gpa: Allocator, domain: []const u8, name: []const u8) Allocator.Error!?[]u8 {
    return self.getValueAllocAt(gpa, domain, name, nowEpochSeconds());
}

fn getValueAllocAt(
    self: *CookieJar,
    gpa: Allocator,
    domain: []const u8,
    name: []const u8,
    now_epoch_s: i64,
) Allocator.Error!?[]u8 {
    const stripped = if (domain.len > 0 and domain[0] == '.') domain[1..] else domain;
    var lower_buf: [http.Origin.max_host_len]u8 = undefined;
    const key = lowercaseToBuf(stripped, &lower_buf) orelse return null;

    self.mutex.lockUncancelable();
    defer self.mutex.unlock();

    const bucket = self.by_domain.getPtr(key) orelse return null;
    self.purgeBucketExpiredLocked(bucket, now_epoch_s);
    if (bucket.cookies.items.len == 0) {
        self.removeEmptyBucketLocked(key);
        return null;
    }

    for (bucket.cookies.items) |*c| {
        if (std.mem.eql(u8, c.name, name)) {
            return try gpa.dupe(u8, c.value);
        }
    }
    return null;
}

/// Removes a cookie matching `(domain, name, path)`. Returns true if removed.
pub fn remove(self: *CookieJar, domain: []const u8, name: []const u8, path: []const u8) bool {
    const stripped = if (domain.len > 0 and domain[0] == '.') domain[1..] else domain;
    var lower_buf: [http.Origin.max_host_len]u8 = undefined;
    const key = lowercaseToBuf(stripped, &lower_buf) orelse return false;

    self.mutex.lockUncancelable();
    defer self.mutex.unlock();

    const bucket = self.by_domain.getPtr(key) orelse return false;
    for (bucket.cookies.items, 0..) |*c, idx| {
        if (std.mem.eql(u8, c.name, name) and std.mem.eql(u8, c.path, path)) {
            self.removeCookieAtLocked(bucket, key, idx);
            return true;
        }
    }
    return false;
}

/// Programmatically inserts or replaces a cookie entry.
/// Rejects CRLF/NUL/CTL injection, non-`/` paths, and oversized entries; enforces
/// `host_only = true` for IP literals and public suffixes.
pub fn add(self: *CookieJar, entry: CookieEntry) (Allocator.Error || error{InvalidCookie})!void {
    try self.addAt(entry, nowEpochSeconds());
}

fn addAt(self: *CookieJar, entry: CookieEntry, now_epoch_s: i64) (Allocator.Error || error{InvalidCookie})!void {
    const validated = try self.validateEntry(entry);

    self.mutex.lockUncancelable();
    defer self.mutex.unlock();

    try self.upsertLocked(
        entry.name,
        entry.value,
        validated.domain,
        validated.host_only,
        validated.path,
        entry.secure,
        entry.http_only,
        entry.expires_epoch_s,
        now_epoch_s,
        true,
    );
}

const ValidatedEntry = struct {
    domain: []const u8,
    path: []const u8,
    host_only: bool,
};

fn validateEntry(self: *const CookieJar, entry: CookieEntry) error{InvalidCookie}!ValidatedEntry {
    if (entry.name.len == 0 or entry.domain.len == 0) return error.InvalidCookie;
    const stripped = if (entry.domain[0] == '.') entry.domain[1..] else entry.domain;
    if (stripped.len == 0) return error.InvalidCookie;

    const path = if (entry.path.len == 0) "/" else entry.path;
    if (path[0] != '/') return error.InvalidCookie;

    if (!self.isValidCookieFields(entry.name, entry.value, stripped, path)) {
        return error.InvalidCookie;
    }

    var host_only = entry.host_only;
    if (isIpLiteral(stripped) or self.isPublicSuffix(stripped)) {
        host_only = true;
    }
    return .{ .domain = stripped, .path = path, .host_only = host_only };
}

/// Serializes all non-expired cookies (including session cookies) into a deterministic
/// creation-order JSON array (`[]CookieEntry`). Caller frees the returned slice.
pub fn exportJsonAlloc(self: *CookieJar, gpa: Allocator) Allocator.Error![]u8 {
    return self.exportJsonAllocAt(gpa, nowEpochSeconds());
}

fn exportJsonAllocAt(self: *CookieJar, gpa: Allocator, now_epoch_s: i64) Allocator.Error![]u8 {
    const SortItem = struct {
        seq: u64,
        entry: CookieEntry,
    };

    var items: std.ArrayList(SortItem) = .empty;
    defer {
        for (items.items) |it| {
            gpa.free(it.entry.name);
            gpa.free(it.entry.value);
            gpa.free(it.entry.domain);
            gpa.free(it.entry.path);
        }
        items.deinit(gpa);
    }

    {
        self.mutex.lockUncancelable();
        defer self.mutex.unlock();

        self.purgeAllExpiredLocked(now_epoch_s, null);
        try items.ensureTotalCapacity(gpa, self.total_count);

        var it = self.by_domain.valueIterator();
        while (it.next()) |bucket| {
            for (bucket.cookies.items) |*c| {
                const name_c = try gpa.dupe(u8, c.name);
                errdefer gpa.free(name_c);
                const val_c = try gpa.dupe(u8, c.value);
                errdefer gpa.free(val_c);
                const dom_c = try gpa.dupe(u8, bucket.key);
                errdefer gpa.free(dom_c);
                const path_c = try gpa.dupe(u8, c.path);

                items.appendAssumeCapacity(.{
                    .seq = c.seq,
                    .entry = .{
                        .name = name_c,
                        .value = val_c,
                        .domain = dom_c,
                        .host_only = c.host_only,
                        .path = path_c,
                        .secure = c.secure,
                        .http_only = c.http_only,
                        .expires_epoch_s = c.expires_epoch_s,
                    },
                });
            }
        }
    }

    const SortCtx = struct {
        pub fn lessThan(_: @This(), a: SortItem, b: SortItem) bool {
            return a.seq < b.seq;
        }
    };
    std.mem.sort(SortItem, items.items, SortCtx{}, SortCtx.lessThan);

    var entries: std.ArrayList(CookieEntry) = .empty;
    defer entries.deinit(gpa);
    try entries.ensureTotalCapacity(gpa, items.items.len);
    for (items.items) |it| entries.appendAssumeCapacity(it.entry);

    return gpa.print("{f}", .{std.json.fmt(entries.items, .{})});
}

/// Merges cookies from a JSON array produced by `exportJsonAlloc` into this jar.
/// Validates every entry (including `public_suffix` hooks) before locking and mutating.
pub fn importJson(self: *CookieJar, json_bytes: []const u8) !void {
    try self.importJsonAt(json_bytes, nowEpochSeconds());
}

fn importJsonAt(self: *CookieJar, json_bytes: []const u8, now_epoch_s: i64) !void {
    const parsed = try std.json.parseFromSlice([]CookieEntry, self.gpa, json_bytes, .{
        .ignore_unknown_fields = true,
    });
    defer parsed.deinit();

    var validated: std.ArrayList(ValidatedEntry) = .empty;
    defer validated.deinit(self.gpa);
    try validated.ensureTotalCapacity(self.gpa, parsed.value.len);

    for (parsed.value) |entry| {
        validated.appendAssumeCapacity(try self.validateEntry(entry));
    }

    self.mutex.lockUncancelable();
    defer self.mutex.unlock();

    for (parsed.value, validated.items) |entry, v| {
        try self.upsertLocked(
            entry.name,
            entry.value,
            v.domain,
            v.host_only,
            v.path,
            entry.secure,
            entry.http_only,
            entry.expires_epoch_s,
            now_epoch_s,
            true,
        );
    }
}

/// Parses and stores all valid `Set-Cookie` headers from a response received
/// from `(origin, request_path)`.
pub fn storeFromHeaders(
    self: *CookieJar,
    origin: http.Origin,
    request_path: []const u8,
    headers: *const http.Headers,
) Allocator.Error!void {
    try self.storeFromHeadersAt(origin, request_path, headers, nowEpochSeconds());
}

fn storeFromHeadersAt(
    self: *CookieJar,
    origin: http.Origin,
    request_path: []const u8,
    headers: *const http.Headers,
    now_epoch_s: i64,
) Allocator.Error!void {
    self.mutex.lockUncancelable();
    defer self.mutex.unlock();

    var it = headers.valueIterator("Set-Cookie");
    while (it.next()) |raw_header| {
        try self.storeSingleLocked(origin, request_path, raw_header, now_epoch_s);
    }
}

/// Builds the RFC 6265 §5.4 `Cookie` header value (`"a=1; b=2"`) for a request
/// to `(origin, request_path)`, or returns `null` if no cookies match.
/// Caller owns and frees the returned slice.
pub fn cookieHeaderAlloc(
    self: *CookieJar,
    gpa: Allocator,
    origin: http.Origin,
    request_path: []const u8,
) Allocator.Error!?[]u8 {
    return self.cookieHeaderAllocAt(gpa, origin, request_path, nowEpochSeconds());
}

fn cookieHeaderAllocAt(
    self: *CookieJar,
    gpa: Allocator,
    origin: http.Origin,
    request_path: []const u8,
    now_epoch_s: i64,
) Allocator.Error!?[]u8 {
    const net = origin.asNet() orelse return null;
    var lower_buf: [http.Origin.max_host_len]u8 = undefined;
    const host_lower = lowercaseToBuf(net.host, &lower_buf) orelse return null;
    const path_only = stripQuery(request_path);
    const is_ip = isIpLiteral(host_lower);

    self.mutex.lockUncancelable();
    defer self.mutex.unlock();

    var matched: std.ArrayList(*const Cookie) = .empty;
    defer matched.deinit(gpa);

    // Probe exact host bucket first, then parent domain labels (O(labels) lookups).
    var candidate: []const u8 = host_lower;
    var exact = true;
    while (true) {
        if (self.by_domain.getPtr(candidate)) |bucket| {
            self.purgeBucketExpiredLocked(bucket, now_epoch_s);
            if (bucket.cookies.items.len == 0) {
                self.removeEmptyBucketLocked(candidate);
            } else {
                for (bucket.cookies.items) |*c| {
                    if (c.secure and net.scheme != .https) continue;
                    if (!exact and c.host_only) continue;
                    if (!pathMatches(path_only, c.path)) continue;
                    try matched.append(gpa, c);
                }
            }
        }
        if (is_ip) break;
        const dot = std.mem.findScalar(u8, candidate, '.') orelse break;
        candidate = candidate[dot + 1 ..];
        if (candidate.len == 0) break;
        exact = false;
    }

    if (matched.items.len == 0) return null;

    // RFC 6265 §5.4 step 2: longer paths first, then earlier creation order (seq).
    const SortCtx = struct {
        pub fn lessThan(_: @This(), a: *const Cookie, b: *const Cookie) bool {
            if (a.path.len != b.path.len) return a.path.len > b.path.len;
            return a.seq < b.seq;
        }
    };
    std.mem.sort(*const Cookie, matched.items, SortCtx{}, SortCtx.lessThan);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);

    for (matched.items, 0..) |c, i| {
        if (i > 0) try out.appendSlice(gpa, "; ");
        try out.appendSlice(gpa, c.name);
        try out.append(gpa, '=');
        try out.appendSlice(gpa, c.value);
    }

    return try out.toOwnedSlice(gpa);
}

fn storeSingleLocked(
    self: *CookieJar,
    origin: http.Origin,
    request_path: []const u8,
    raw: []const u8,
    now_epoch_s: i64,
) Allocator.Error!void {
    const net = origin.asNet() orelse return;
    if (raw.len > self.limits.max_cookie_bytes) return;

    var parts = std.mem.splitScalar(u8, raw, ';');
    const name_value = parts.next() orelse return;
    const eq = std.mem.findScalar(u8, name_value, '=') orelse return;

    const name = http.trimOws(name_value[0..eq]);
    const value = http.trimOws(name_value[eq + 1 ..]);
    if (name.len == 0) return;

    var domain_attr: ?[]const u8 = null;
    var path_attr: ?[]const u8 = null;
    var max_age: ?i64 = null;
    var expires: ?i64 = null;
    var secure = false;
    var http_only = false;

    while (parts.next()) |raw_attr| {
        const attr = http.trimOws(raw_attr);
        if (attr.len == 0) continue;

        const a_eq = std.mem.findScalar(u8, attr, '=');
        const k = if (a_eq) |idx| http.trimOws(attr[0..idx]) else attr;
        const v: ?[]const u8 = if (a_eq) |idx| http.trimOws(attr[idx + 1 ..]) else null;

        if (std.ascii.eqlIgnoreCase(k, "Secure")) {
            secure = true;
        } else if (std.ascii.eqlIgnoreCase(k, "HttpOnly")) {
            http_only = true;
        } else if (v) |val| {
            if (std.ascii.eqlIgnoreCase(k, "Domain")) {
                if (val.len > 0) domain_attr = val;
            } else if (std.ascii.eqlIgnoreCase(k, "Path")) {
                path_attr = if (val.len > 0 and val[0] == '/') val else null;
            } else if (std.ascii.eqlIgnoreCase(k, "Max-Age")) {
                if (parseCookieMaxAge(val)) |secs| {
                    max_age = secs;
                }
            } else if (std.ascii.eqlIgnoreCase(k, "Expires")) {
                if (http.parseHttpDate(val)) |ts| {
                    expires = ts;
                }
            }
        }
    }

    // RFC 6265bis §5.6: non-HTTPS origins cannot set `Secure` cookies.
    const is_secure_origin = net.scheme == .https;
    if (secure and !is_secure_origin) return;

    var host_only = true;
    var target_domain_slice: []const u8 = net.host;

    if (domain_attr) |raw_dom| {
        const stripped = if (raw_dom.len > 0 and raw_dom[0] == '.') raw_dom[1..] else raw_dom;
        if (stripped.len == 0) return;
        if (!domainMatches(net.host, stripped)) return;

        if (isIpLiteral(net.host)) {
            if (!std.ascii.eqlIgnoreCase(net.host, stripped)) return;
            host_only = true;
            target_domain_slice = stripped;
        } else if (self.isPublicSuffix(stripped)) {
            // RFC 6265 §5.3 step 5: exact match on a public suffix ignores Domain (stays host-only).
            if (!std.ascii.eqlIgnoreCase(net.host, stripped)) return;
            host_only = true;
            target_domain_slice = net.host;
        } else {
            host_only = false;
            target_domain_slice = stripped;
        }
    }

    const effective_path = path_attr orelse defaultPath(stripQuery(request_path));
    if (!self.isValidCookieFields(name, value, target_domain_slice, effective_path)) return;

    const expires_epoch_s: ?i64 = if (max_age) |ma|
        if (ma <= 0) std.math.minInt(i64) else now_epoch_s +| ma
    else
        expires;

    try self.upsertLocked(
        name,
        value,
        target_domain_slice,
        host_only,
        effective_path,
        secure,
        http_only,
        expires_epoch_s,
        now_epoch_s,
        is_secure_origin,
    );
}

/// RFC 6265 §5.2.2 strict Max-Age parser: optional `-` followed by 1+ ASCII digits.
/// Clamps negative/positive overflow instead of silently discarding deletion directives.
fn parseCookieMaxAge(raw: []const u8) ?i64 {
    if (raw.len == 0) return null;
    const negative = raw[0] == '-';
    const digits = if (negative) raw[1..] else raw;
    if (digits.len == 0) return null;
    var acc: u64 = 0;
    var overflowed = false;
    for (digits) |c| {
        if (c < '0' or c > '9') return null;
        if (!overflowed) {
            const mul = @mulWithOverflow(acc, 10);
            const sum = @addWithOverflow(mul[0], @as(u64, c - '0'));
            if (mul[1] != 0 or sum[1] != 0) {
                overflowed = true;
            } else {
                acc = sum[0];
            }
        }
    }
    if (negative) {
        if (overflowed or acc >= @as(u64, std.math.maxInt(i64))) return std.math.minInt(i64);
        return -@as(i64, @intCast(acc));
    }
    if (overflowed or acc > @as(u64, std.math.maxInt(i64))) return std.math.maxInt(i64);
    return @intCast(acc);
}

fn isValidCookieFields(
    self: *const CookieJar,
    name: []const u8,
    value: []const u8,
    domain: []const u8,
    path: []const u8,
) bool {
    if (name.len == 0 or domain.len == 0 or path.len == 0) return false;
    if (domain.len > http.Origin.max_host_len) return false;
    if (name.len +| value.len +| domain.len +| path.len > self.limits.max_cookie_bytes) return false;
    // Cookie-name: forbid CTLs, whitespace, ';', '=' (RFC 6265 §4.1.1 / header injection guard).
    for (name) |c| {
        if (c <= 0x20 or c >= 0x7F or c == ';' or c == '=') return false;
    }
    // Cookie-value: forbid CR/LF/NUL/CTLs and ';' so serialized `Cookie:` header stays well-formed.
    http.validateHeaderValue(value) catch return false;
    if (std.mem.findScalar(u8, value, ';') != null) return false;
    // Domain must be a valid IP literal or hostname without empty/trailing labels or URI separators.
    if (!isIpLiteral(domain)) {
        if (domain[0] == '.' or domain[domain.len - 1] == '.') return false;
        std.Io.net.HostName.validate(domain) catch return false;
    }
    for (path) |c| {
        if (c < 0x20 or c == 0x7F) return false;
    }
    return true;
}

fn upsertLocked(
    self: *CookieJar,
    name: []const u8,
    value: []const u8,
    target_domain: []const u8,
    host_only: bool,
    effective_path: []const u8,
    secure: bool,
    http_only: bool,
    expires_epoch_s: ?i64,
    now_epoch_s: i64,
    allow_overwrite_secure: bool,
) Allocator.Error!void {
    var lower_buf: [http.Origin.max_host_len]u8 = undefined;
    const domain_key = lowercaseToBuf(target_domain, &lower_buf) orelse return;

    var existing_idx: ?usize = null;
    if (self.by_domain.getPtr(domain_key)) |bucket| {
        for (bucket.cookies.items, 0..) |*existing, idx| {
            if (std.mem.eql(u8, existing.name, name) and
                std.mem.eql(u8, existing.path, effective_path))
            {
                if (existing.secure and !allow_overwrite_secure) return;
                existing_idx = idx;
                break;
            }
        }
    }

    if (expires_epoch_s) |exp| {
        if (exp <= now_epoch_s) {
            if (existing_idx) |idx| {
                const bucket = self.by_domain.getPtr(domain_key).?;
                self.removeCookieAtLocked(bucket, domain_key, idx);
            }
            return;
        }
    }

    if (self.limits.max_cookies == 0 or self.limits.max_cookies_per_domain == 0) {
        if (existing_idx) |idx| {
            const bucket = self.by_domain.getPtr(domain_key).?;
            self.removeCookieAtLocked(bucket, domain_key, idx);
        }
        return;
    }

    // Update in place (OOM-atomic, preserving original `seq` creation order per RFC 6265 §5.3 step 11.3).
    if (existing_idx) |idx| {
        const new_value = try self.gpa.dupe(u8, value);
        const bucket = self.by_domain.getPtr(domain_key).?;
        const slot = &bucket.cookies.items[idx];
        self.gpa.free(slot.value);
        slot.value = new_value;
        slot.host_only = host_only;
        slot.secure = secure;
        slot.http_only = http_only;
        slot.expires_epoch_s = expires_epoch_s;
        return;
    }

    // Allocate cookie strings and reserve target bucket capacity BEFORE evicting old entries
    // so OOM never drops existing cookies. `enforceLimitsLocked` keeps `domain_key`'s bucket
    // alive while pruning so no second allocation or dangling pointer is possible.
    const owned_name = try self.gpa.dupe(u8, name);
    errdefer self.gpa.free(owned_name);
    const owned_value = try self.gpa.dupe(u8, value);
    errdefer self.gpa.free(owned_value);
    const owned_path = try self.gpa.dupe(u8, effective_path);
    errdefer self.gpa.free(owned_path);

    const existed = self.by_domain.contains(domain_key);
    const bucket_pre = try self.getOrCreateBucketLocked(domain_key);
    errdefer if (!existed) {
        if (self.by_domain.getPtr(domain_key)) |b| {
            if (b.cookies.items.len == 0) self.removeEmptyBucketLocked(domain_key);
        }
    };
    try bucket_pre.cookies.ensureUnusedCapacity(self.gpa, 1);

    self.enforceLimitsLocked(domain_key, now_epoch_s);
    const bucket = self.by_domain.getPtr(domain_key).?;

    const seq = self.next_seq;
    self.next_seq += 1;

    bucket.cookies.appendAssumeCapacity(.{
        .name = owned_name,
        .value = owned_value,
        .host_only = host_only,
        .path = owned_path,
        .secure = secure,
        .http_only = http_only,
        .expires_epoch_s = expires_epoch_s,
        .seq = seq,
    });
    self.total_count += 1;
}

fn removeCookieAtLocked(self: *CookieJar, bucket: *DomainBucket, domain_key: []const u8, idx: usize) void {
    bucket.cookies.items[idx].deinit(self.gpa);
    _ = bucket.cookies.orderedRemove(idx);
    self.total_count -= 1;
    if (bucket.cookies.items.len == 0) {
        self.removeEmptyBucketLocked(domain_key);
    }
}

fn getOrCreateBucketLocked(self: *CookieJar, domain_key: []const u8) Allocator.Error!*DomainBucket {
    if (self.by_domain.getPtr(domain_key)) |b| return b;

    const owned_key = try self.gpa.dupe(u8, domain_key);
    errdefer self.gpa.free(owned_key);

    try self.by_domain.put(self.gpa, owned_key, .{ .key = owned_key });
    return self.by_domain.getPtr(owned_key).?;
}

fn removeEmptyBucketLocked(self: *CookieJar, domain_key: []const u8) void {
    if (self.by_domain.fetchRemove(domain_key)) |kv| {
        var bucket = kv.value;
        bucket.deinit(self.gpa);
    }
}

fn enforceLimitsLocked(self: *CookieJar, keep_domain: []const u8, now_epoch_s: i64) void {
    if (self.by_domain.getPtr(keep_domain)) |bucket| {
        self.purgeBucketExpiredLocked(bucket, now_epoch_s);
        while (bucket.cookies.items.len >= self.limits.max_cookies_per_domain) {
            bucket.cookies.items[0].deinit(self.gpa);
            _ = bucket.cookies.orderedRemove(0);
            self.total_count -= 1;
        }
    }

    if (self.total_count >= self.limits.max_cookies) {
        self.purgeAllExpiredLocked(now_epoch_s, keep_domain);
    }

    // Evict globally oldest cookie (smallest `seq`) until under global cap.
    while (self.total_count >= self.limits.max_cookies) {
        var oldest_bucket: ?*DomainBucket = null;
        var oldest_seq: u64 = std.math.maxInt(u64);

        var it = self.by_domain.valueIterator();
        while (it.next()) |bucket| {
            if (bucket.cookies.items.len == 0) continue;
            // Each domain bucket's cookies are append-ordered, so index 0 is oldest.
            const head_seq = bucket.cookies.items[0].seq;
            if (head_seq < oldest_seq) {
                oldest_seq = head_seq;
                oldest_bucket = bucket;
            }
        }
        const victim = oldest_bucket orelse break;
        victim.cookies.items[0].deinit(self.gpa);
        _ = victim.cookies.orderedRemove(0);
        self.total_count -= 1;
        if (victim.cookies.items.len == 0 and !std.mem.eql(u8, victim.key, keep_domain)) {
            self.removeEmptyBucketLocked(victim.key);
        }
    }
}

fn isPublicSuffix(self: *const CookieJar, domain: []const u8) bool {
    const trimmed = std.mem.trimEnd(u8, domain, ".");
    if (trimmed.len == 0 or std.mem.findScalar(u8, trimmed, '.') == null) return true;

    var lower_buf: [http.Origin.max_host_len]u8 = undefined;
    const lower = lowercaseToBuf(trimmed, &lower_buf) orelse return true;
    if (self.limits.public_suffix) |hook| return hook.is_public_suffix(hook.ctx, lower);

    const common_public_suffixes = std.StaticStringMap(void).initComptime(.{
        .{ "co.uk", {} },       .{ "org.uk", {} },        .{ "ac.uk", {} },
        .{ "gov.uk", {} },      .{ "com.cn", {} },        .{ "net.cn", {} },
        .{ "org.cn", {} },      .{ "gov.cn", {} },        .{ "com.au", {} },
        .{ "net.au", {} },      .{ "org.au", {} },        .{ "edu.au", {} },
        .{ "co.jp", {} },       .{ "ne.jp", {} },         .{ "or.jp", {} },
        .{ "com.br", {} },      .{ "com.hk", {} },        .{ "com.tw", {} },
        .{ "com.sg", {} },      .{ "co.kr", {} },         .{ "co.in", {} },
        .{ "co.nz", {} },       .{ "github.io", {} },     .{ "pages.dev", {} },
        .{ "vercel.app", {} },  .{ "netlify.app", {} },   .{ "herokuapp.com", {} },
        .{ "appspot.com", {} }, .{ "amazonaws.com", {} },
    });
    return common_public_suffixes.has(lower);
}

fn purgeBucketExpiredLocked(self: *CookieJar, bucket: *DomainBucket, now_epoch_s: i64) void {
    var write_idx: usize = 0;
    for (bucket.cookies.items) |*c| {
        if (c.isExpired(now_epoch_s)) {
            c.deinit(self.gpa);
            self.total_count -= 1;
        } else {
            bucket.cookies.items[write_idx] = c.*;
            write_idx += 1;
        }
    }
    bucket.cookies.items.len = write_idx;
}

fn purgeAllExpiredLocked(self: *CookieJar, now_epoch_s: i64, keep_domain: ?[]const u8) void {
    var empty_keys: [16][]const u8 = undefined;
    while (true) {
        var n_empty: usize = 0;
        var overflow = false;
        var it = self.by_domain.valueIterator();
        while (it.next()) |bucket| {
            self.purgeBucketExpiredLocked(bucket, now_epoch_s);
            if (bucket.cookies.items.len == 0) {
                if (keep_domain) |keep| {
                    if (std.mem.eql(u8, bucket.key, keep)) continue;
                }
                if (n_empty < empty_keys.len) {
                    empty_keys[n_empty] = bucket.key;
                    n_empty += 1;
                } else {
                    overflow = true;
                }
            }
        }
        for (empty_keys[0..n_empty]) |k| {
            self.removeEmptyBucketLocked(k);
        }
        if (!overflow) break;
    }
}

/// RFC 6265 §5.1.3 domain-match (case-insensitive): exact match OR suffix preceded by `.`.
/// `cookie_domain` must be non-empty and stripped of any leading `.`.
pub fn domainMatches(request_host: []const u8, cookie_domain: []const u8) bool {
    if (request_host.len == 0 or cookie_domain.len == 0) return false;
    if (std.ascii.eqlIgnoreCase(request_host, cookie_domain)) return true;
    if (isIpLiteral(request_host)) return false;
    if (request_host.len <= cookie_domain.len) return false;
    const prefix_len = request_host.len - cookie_domain.len;
    if (request_host[prefix_len - 1] != '.') return false;
    return std.ascii.eqlIgnoreCase(request_host[prefix_len..], cookie_domain);
}

/// RFC 6265 §5.1.4 path-match (`request_path` should exclude any `?query` component).
pub fn pathMatches(request_path: []const u8, cookie_path: []const u8) bool {
    if (cookie_path.len == 0) return false;
    const req = if (request_path.len == 0) "/" else request_path;
    if (std.mem.eql(u8, req, cookie_path)) return true;
    if (std.mem.startsWith(u8, req, cookie_path)) {
        if (cookie_path[cookie_path.len - 1] == '/') return true;
        if (req.len > cookie_path.len and req[cookie_path.len] == '/') return true;
    }
    return false;
}

/// RFC 6265 §5.1.4 default-path algorithm (strips any `?query` component first).
pub fn defaultPath(request_path: []const u8) []const u8 {
    const path = stripQuery(request_path);
    if (path.len == 0 or path[0] != '/') return "/";
    const last_slash = std.mem.findScalarLast(u8, path, '/') orelse return "/";
    if (last_slash == 0) return "/";
    return path[0..last_slash];
}

fn stripQuery(target: []const u8) []const u8 {
    if (std.mem.findScalar(u8, target, '?')) |idx| return target[0..idx];
    return target;
}

fn isIpLiteral(host: []const u8) bool {
    if (std.Io.net.IpAddress.parseIp4(host, 0)) |_| return true else |_| {}
    if (std.Io.net.IpAddress.parseIp6(host, 0)) |_| return true else |_| {}
    return false;
}

fn lowercaseToBuf(s: []const u8, buf: *[http.Origin.max_host_len]u8) ?[]const u8 {
    if (s.len > buf.len) return null;
    for (s, 0..) |c, i| buf[i] = std.ascii.toLower(c);
    return buf[0..s.len];
}

test "CookieJar enforces host-only, domain/path matching, Secure, Max-Age, expiration, and domain validation" {
    const gpa = std.testing.allocator;
    var jar = CookieJar.init(gpa);
    defer jar.deinit();

    const now: i64 = 1_700_000_000;
    const api_https: http.Origin = .initNet(.https, "api.example.com", 443);
    const api_http: http.Origin = .initNet(.http, "api.example.com", 80);
    const sub_https: http.Origin = .initNet(.https, "sub.api.example.com", 443);
    const root_https: http.Origin = .initNet(.https, "example.com", 443);

    var resp_headers: http.Headers = .empty;
    defer resp_headers.deinit(gpa);

    try resp_headers.append(gpa, "Set-Cookie", "host_tok=abc; HttpOnly");
    try resp_headers.append(gpa, "Set-Cookie", "shared=1; Domain=.example.com; Path=/; Secure; Max-Age=3600");
    try resp_headers.append(gpa, "Set-Cookie", "scoped=deep; Domain=example.com; Path=/v1");
    try resp_headers.append(gpa, "Set-Cookie", "evil=1; Domain=other.com");
    try resp_headers.append(gpa, "Set-Cookie", "tld=1; Domain=com");

    try jar.storeFromHeadersAt(api_https, "/v1/auth/login", &resp_headers, now);
    try std.testing.expectEqual(@as(usize, 3), jar.countAt(now));

    {
        const hdr = (try jar.cookieHeaderAllocAt(gpa, api_https, "/v1/auth/profile", now)).?;
        defer gpa.free(hdr);
        try std.testing.expectEqualStrings("host_tok=abc; scoped=deep; shared=1", hdr);
    }
    {
        const hdr = (try jar.cookieHeaderAllocAt(gpa, api_http, "/v1/auth/profile", now)).?;
        defer gpa.free(hdr);
        try std.testing.expectEqualStrings("host_tok=abc; scoped=deep", hdr);
    }
    {
        const hdr = (try jar.cookieHeaderAllocAt(gpa, sub_https, "/v1/items", now)).?;
        defer gpa.free(hdr);
        try std.testing.expectEqualStrings("scoped=deep; shared=1", hdr);
    }
    {
        const hdr = (try jar.cookieHeaderAllocAt(gpa, root_https, "/v10", now)).?;
        defer gpa.free(hdr);
        try std.testing.expectEqualStrings("shared=1", hdr);
    }

    // Time progression: `shared` (Max-Age=3600) is live at now+3599 and expires at now+3600.
    const before_exp = (try jar.cookieHeaderAllocAt(gpa, root_https, "/", now + 3599)).?;
    gpa.free(before_exp);
    try std.testing.expectEqual(@as(?[]u8, null), try jar.cookieHeaderAllocAt(gpa, root_https, "/", now + 3600));
    try std.testing.expectEqual(@as(usize, 2), jar.countAt(now + 3600));

    // Malformed domain inputs are rejected by add() and importJson().
    try std.testing.expectError(error.InvalidCookie, jar.addAt(.{ .name = "a", .value = "1", .domain = "..example.com" }, now));
    try std.testing.expectError(error.InvalidCookie, jar.addAt(.{ .name = "a", .value = "1", .domain = "evil.com/path" }, now));
    try std.testing.expectError(error.InvalidCookie, jar.addAt(.{ .name = "a", .value = "1", .domain = "example.com." }, now));
    try std.testing.expect(std.meta.isError(jar.importJsonAt("{not-an-array}", now)));

    // Max-Age=0 deletes existing cookie immediately (taking precedence over future Expires).
    var del_headers: http.Headers = .empty;
    defer del_headers.deinit(gpa);
    try del_headers.append(gpa, "Set-Cookie", "scoped=gone; Domain=example.com; Path=/v1; Max-Age=0; Expires=Wed, 21-Oct-2099 07:28:00 GMT");
    try jar.storeFromHeadersAt(api_https, "/v1", &del_headers, now);
    try std.testing.expectEqual(@as(?[]u8, null), try jar.cookieHeaderAllocAt(gpa, sub_https, "/v1/items", now));
}

test "CookieJar rejects multi-label public suffixes, oversized cookies, and enforces capacity limits" {
    const gpa = std.testing.allocator;
    var jar = CookieJar.initWithLimits(gpa, .{
        .max_cookies = 3,
        .max_cookies_per_domain = 2,
        .max_cookie_bytes = 64,
    });
    defer jar.deinit();

    const now: i64 = 1_700_000_000;
    const uk_site: http.Origin = .initNet(.https, "shop.co.uk", 443);
    const gh_site: http.Origin = .initNet(.https, "alice.github.io", 443);

    var hdrs: http.Headers = .empty;
    defer hdrs.deinit(gpa);
    // Multi-label public suffixes MUST be blocked to prevent supercookies
    try hdrs.append(gpa, "Set-Cookie", "super1=1; Domain=co.uk");
    try hdrs.append(gpa, "Set-Cookie", "super2=1; Domain=github.io");
    // Oversized cookie (> 64 bytes) MUST be ignored
    try hdrs.append(gpa, "Set-Cookie", "huge=0123456789012345678901234567890123456789012345678901234567890123456789");
    try jar.storeFromHeadersAt(uk_site, "/", &hdrs, now);
    try jar.storeFromHeadersAt(gh_site, "/", &hdrs, now);
    try std.testing.expectEqual(@as(usize, 0), jar.countAt(now));

    // Per-domain cap = 2 evicts oldest cookie on same domain
    var dom_hdrs: http.Headers = .empty;
    defer dom_hdrs.deinit(gpa);
    try dom_hdrs.append(gpa, "Set-Cookie", "c1=1; Path=/");
    try dom_hdrs.append(gpa, "Set-Cookie", "c2=2; Path=/");
    try dom_hdrs.append(gpa, "Set-Cookie", "c3=3; Path=/");
    try jar.storeFromHeadersAt(uk_site, "/", &dom_hdrs, now);
    try std.testing.expectEqual(@as(usize, 2), jar.countAt(now));

    const header = (try jar.cookieHeaderAllocAt(gpa, uk_site, "/", now)).?;
    defer gpa.free(header);
    try std.testing.expectEqualStrings("c2=2; c3=3", header);

    // Global cap = 3 across domains evicts oldest across domains (c2 on shop.co.uk)
    const other_site: http.Origin = .initNet(.https, "other.example.com", 443);
    var other_hdrs: http.Headers = .empty;
    defer other_hdrs.deinit(gpa);
    try other_hdrs.append(gpa, "Set-Cookie", "o1=1; Path=/");
    try other_hdrs.append(gpa, "Set-Cookie", "o2=2; Path=/");
    try jar.storeFromHeadersAt(other_site, "/", &other_hdrs, now);
    try std.testing.expectEqual(@as(usize, 3), jar.countAt(now));
    try std.testing.expectEqual(@as(?[]u8, null), try jar.getValueAllocAt(gpa, "shop.co.uk", "c2", now));
}

test "CookieJar supports getValueAlloc, remove, add, and JSON export/import persistence" {
    const gpa = std.testing.allocator;
    const now: i64 = 1_700_000_000;

    var jar = CookieJar.init(gpa);
    defer jar.deinit();

    try jar.addAt(.{
        .name = "session",
        .value = "tok-123",
        .domain = "api.example.com",
        .host_only = true,
        .path = "/",
        .secure = true,
        .expires_epoch_s = now + 3600,
    }, now);
    try jar.addAt(.{
        .name = "theme",
        .value = "dark",
        .domain = "example.com",
        .host_only = false,
        .path = "/",
    }, now);

    const val = (try jar.getValueAllocAt(gpa, "API.EXAMPLE.COM", "session", now)).?;
    defer gpa.free(val);
    try std.testing.expectEqualStrings("tok-123", val);

    const exported = try jar.exportJsonAllocAt(gpa, now);
    defer gpa.free(exported);

    var restored = CookieJar.init(gpa);
    defer restored.deinit();
    try restored.importJsonAt(exported, now);
    try std.testing.expectEqual(@as(usize, 2), restored.countAt(now));

    const hdr = (try restored.cookieHeaderAllocAt(
        gpa,
        .initNet(.https, "api.example.com", 443),
        "/v1",
        now,
    )).?;
    defer gpa.free(hdr);
    try std.testing.expectEqualStrings("session=tok-123; theme=dark", hdr);

    try std.testing.expect(restored.remove("api.example.com", "session", "/"));
    try std.testing.expect(!restored.remove("api.example.com", "session", "/"));
    try std.testing.expectEqual(@as(usize, 1), restored.countAt(now));

    // CRLF/NUL/CTL injection, fake IPv6 domain injection, and oversized entries rejected.
    try std.testing.expectError(error.InvalidCookie, restored.addAt(.{
        .name = "bad\r\nname",
        .value = "1",
        .domain = "example.com",
    }, now));
    try std.testing.expectError(error.InvalidCookie, restored.addAt(.{
        .name = "ok",
        .value = "val\r\nX-Injected: 1",
        .domain = "example.com",
    }, now));
    try std.testing.expectError(error.InvalidCookie, restored.addAt(.{
        .name = "ok",
        .value = "1",
        .domain = "evil:80/path\r\nX:1",
    }, now));
    try std.testing.expectError(error.InvalidCookie, restored.importJsonAt(
        "[{\"name\":\"a\",\"value\":\"b\\r\\nc\",\"domain\":\"example.com\"}]",
        now,
    ));
    const huge_val: [5000]u8 = @splat('v');
    try std.testing.expectError(error.InvalidCookie, restored.addAt(.{
        .name = "big",
        .value = &huge_val,
        .domain = "example.com",
    }, now));

    // Trailing FQDN dot in public suffix is stripped and blocked
    try std.testing.expect(restored.isPublicSuffix("co.uk."));
    try std.testing.expect(restored.isPublicSuffix("com."));

    // Unix socket Origin never emits or stores cookies
    try std.testing.expectEqual(@as(?[]u8, null), try restored.cookieHeaderAllocAt(gpa, .initUnix("/tmp/app.sock"), "/", now));
}

test "CookieJar edge cases: exact PSL host-only, Secure=true, Max-Age, http Secure protection, IP literals, atomic import" {
    const gpa = std.testing.allocator;
    const now: i64 = 1_700_000_000;

    // 1. Exact public suffix origin (`https://github.io`) stores host-only, NOT domain-wide supercookie.
    {
        var jar = CookieJar.init(gpa);
        defer jar.deinit();

        const gh_root: http.Origin = .initNet(.https, "github.io", 443);
        const gh_sub: http.Origin = .initNet(.https, "victim.github.io", 443);
        var hdrs: http.Headers = .empty;
        defer hdrs.deinit(gpa);
        try hdrs.append(gpa, "Set-Cookie", "root=1; Domain=github.io; Path=/");
        try jar.storeFromHeadersAt(gh_root, "/", &hdrs, now);

        const root_cookie = (try jar.cookieHeaderAllocAt(gpa, gh_root, "/", now)).?;
        defer gpa.free(root_cookie);
        try std.testing.expectEqualStrings("root=1", root_cookie);
        try std.testing.expectEqual(@as(?[]u8, null), try jar.cookieHeaderAllocAt(gpa, gh_sub, "/", now));
    }

    // 2. Secure=true / HttpOnly=true attributes, http:// cannot set or overwrite Secure cookies,
    //    pre-1970 Expires deletion, strict Max-Age parsing, and invalid subsequent Path reset.
    {
        var jar = CookieJar.init(gpa);
        defer jar.deinit();

        const api_https: http.Origin = .initNet(.https, "api.example.com", 443);
        const api_http: http.Origin = .initNet(.http, "api.example.com", 80);

        // `http://` cannot create a Secure cookie (RFC 6265bis §5.6)
        var http_hdrs: http.Headers = .empty;
        defer http_hdrs.deinit(gpa);
        try http_hdrs.append(gpa, "Set-Cookie", "sec=forged; Path=/; Secure=true; HttpOnly=1");
        try jar.storeFromHeadersAt(api_http, "/", &http_hdrs, now);
        try std.testing.expectEqual(@as(usize, 0), jar.countAt(now));

        // `https://` creates Secure cookie with `Secure=true`
        try jar.storeFromHeadersAt(api_https, "/", &http_hdrs, now);
        try std.testing.expectEqual(@as(usize, 1), jar.countAt(now));

        // `http://` cannot overwrite or delete existing Secure cookie
        var overwrite_hdrs: http.Headers = .empty;
        defer overwrite_hdrs.deinit(gpa);
        try overwrite_hdrs.append(gpa, "Set-Cookie", "sec=hijacked; Path=/");
        try jar.storeFromHeadersAt(api_http, "/", &overwrite_hdrs, now);
        const kept = (try jar.getValueAllocAt(gpa, ".api.example.com", "sec", now)).?;
        defer gpa.free(kept);
        try std.testing.expectEqualStrings("forged", kept);

        // Pre-1970 Expires deletes existing cookie over HTTPS
        var exp_hdrs: http.Headers = .empty;
        defer exp_hdrs.deinit(gpa);
        try exp_hdrs.append(gpa, "Set-Cookie", "sec=bye; Path=/; Expires=Thu, 01 Jan 1969 00:00:00 GMT");
        try jar.storeFromHeadersAt(api_https, "/", &exp_hdrs, now);
        try std.testing.expectEqual(@as(usize, 0), jar.countAt(now));

        // Max-Age edge cases: `+10` and `1_0` are invalid (ignored -> session), huge positive clamps, negative deletes
        var ma_hdrs: http.Headers = .empty;
        defer ma_hdrs.deinit(gpa);
        try ma_hdrs.append(gpa, "Set-Cookie", "plus=1; Path=/; Max-Age=+10");
        try ma_hdrs.append(gpa, "Set-Cookie", "under=1; Path=/; Max-Age=1_0");
        try ma_hdrs.append(gpa, "Set-Cookie", "huge=1; Path=/; Max-Age=99999999999999999999999");
        try ma_hdrs.append(gpa, "Set-Cookie", "neg=1; Path=/; Max-Age=-5");
        // Invalid subsequent Path resets to default path `/v1`
        try ma_hdrs.append(gpa, "Set-Cookie", "rst=1; Path=/; Path=relative");
        try jar.storeFromHeadersAt(api_https, "/v1/items", &ma_hdrs, now);
        try std.testing.expectEqual(@as(usize, 4), jar.countAt(now));
        try std.testing.expectEqual(@as(?[]u8, null), try jar.getValueAllocAt(gpa, "api.example.com", "neg", now));

        // `rst=1` must match `/v1/other` but NOT `/`
        const root_hdr = (try jar.cookieHeaderAllocAt(gpa, api_https, "/", now)).?;
        defer gpa.free(root_hdr);
        try std.testing.expect(std.mem.find(u8, root_hdr, "rst=1") == null);
        const v1_hdr = (try jar.cookieHeaderAllocAt(gpa, api_https, "/v1/other", now)).?;
        defer gpa.free(v1_hdr);
        try std.testing.expect(std.mem.find(u8, v1_hdr, "rst=1") != null);
    }

    // 3. Stateful PublicSuffixHook (receives lowercased domain), IPv4/IPv6 host-only enforcement, leading-dot remove
    {
        const HookCtx = struct {
            calls: usize = 0,
            fn check(ctx: ?*anyopaque, domain: []const u8) bool {
                const self: *@This() = @ptrCast(@alignCast(ctx.?));
                self.calls += 1;
                return std.mem.eql(u8, domain, "internal.corp");
            }
        };
        var hook_ctx: HookCtx = .{};
        var jar = CookieJar.initWithLimits(gpa, .{
            .public_suffix = .{ .ctx = &hook_ctx, .is_public_suffix = HookCtx.check },
        });
        defer jar.deinit();

        const corp_sub: http.Origin = .initNet(.https, "app.INTERNAL.CORP", 443);
        var hdrs: http.Headers = .empty;
        defer hdrs.deinit(gpa);
        try hdrs.append(gpa, "Set-Cookie", "x=1; Domain=INTERNAL.CORP");
        try jar.storeFromHeadersAt(corp_sub, "/", &hdrs, now);
        try std.testing.expect(hook_ctx.calls > 0);
        try std.testing.expectEqual(@as(usize, 0), jar.countAt(now));

        // IPv4 & IPv6 origins enforce host_only even if addAt sets host_only=false.
        try jar.addAt(.{ .name = "ip4", .value = "1", .domain = "127.0.0.1", .host_only = false }, now);
        try jar.addAt(.{ .name = "ip6", .value = "1", .domain = "::1", .host_only = false }, now);
        const exported = try jar.exportJsonAllocAt(gpa, now);
        defer gpa.free(exported);
        try std.testing.expect(std.mem.find(u8, exported, "\"host_only\":false") == null);
        try std.testing.expect(jar.remove(".127.0.0.1", "ip4", "/"));
        try std.testing.expect(jar.remove("::1", "ip6", "/"));
    }

    // 4. Atomic importJsonAt (invalid entry leaves existing jar untouched; unknown JSON fields ignored)
    {
        var jar = CookieJar.init(gpa);
        defer jar.deinit();
        try jar.addAt(.{ .name = "keep", .value = "yes", .domain = "example.com" }, now);

        // Second item is invalid -> first item MUST NOT be committed.
        try std.testing.expectError(error.InvalidCookie, jar.importJsonAt(
            "[{\"name\":\"good\",\"value\":\"1\",\"domain\":\"example.com\"},{\"name\":\"bad\\r\",\"value\":\"2\",\"domain\":\"example.com\"}]",
            now,
        ));
        try std.testing.expectEqual(@as(usize, 1), jar.countAt(now));
        try std.testing.expectEqual(@as(?[]u8, null), try jar.getValueAllocAt(gpa, "example.com", "good", now));

        // Unknown fields are ignored for forward compatibility
        try jar.importJsonAt(
            "[{\"name\":\"fwd\",\"value\":\"ok\",\"domain\":\"example.com\",\"same_site\":\"Lax\"}]",
            now,
        );
        const fwd = (try jar.getValueAllocAt(gpa, "example.com", "fwd", now)).?;
        defer gpa.free(fwd);
        try std.testing.expectEqualStrings("ok", fwd);
    }

    // 5. Concurrent coroutine read/write stress via zio.Group
    {
        const rt = try zio.Runtime.init(gpa, .{});
        defer rt.deinit();

        var jar = CookieJar.init(gpa);
        defer jar.deinit();

        const Worker = struct {
            errors: std.atomic.Value(u32) = .init(0),
            fn run(self: *@This(), j: *CookieJar, id: usize, alloc: Allocator) void {
                const origin: http.Origin = .initNet(.https, "conc.example.com", 443);
                var name_buf: [16]u8 = undefined;
                const name = std.fmt.bufPrint(&name_buf, "k{d}", .{id}) catch {
                    _ = self.errors.fetchAdd(1, .acq_rel);
                    return;
                };
                for (0..20) |step| {
                    var val_buf: [16]u8 = undefined;
                    const val = std.fmt.bufPrint(&val_buf, "v{d}", .{step}) catch {
                        _ = self.errors.fetchAdd(1, .acq_rel);
                        return;
                    };
                    j.addAt(.{ .name = name, .value = val, .domain = "conc.example.com" }, 1_700_000_000) catch {
                        _ = self.errors.fetchAdd(1, .acq_rel);
                        return;
                    };
                    if (j.cookieHeaderAllocAt(alloc, origin, "/", 1_700_000_000) catch {
                        _ = self.errors.fetchAdd(1, .acq_rel);
                        return;
                    }) |hdr| {
                        alloc.free(hdr);
                    }
                }
            }
        };

        var st: Worker = .{};
        var grp: zio.Group = .init;
        for (0..6) |i| try grp.spawn(Worker.run, .{ &st, &jar, i, gpa });
        try grp.wait();
        try std.testing.expectEqual(@as(u32, 0), st.errors.load(.acquire));
        try std.testing.expectEqual(@as(usize, 6), jar.countAt(now));

        // OOM during upsert on a new domain never triggers UAF or evicts existing cookies.
        var lim_jar = CookieJar.initWithLimits(gpa, .{ .max_cookies = 1, .max_cookies_per_domain = 1 });
        defer lim_jar.deinit();
        try lim_jar.addAt(.{ .name = "keep", .value = "ok", .domain = "a.example" }, now);
        var fail_idx: usize = 0;
        while (fail_idx < 8) : (fail_idx += 1) {
            var fa = std.testing.FailingAllocator.init(gpa, .{ .fail_index = fail_idx });
            lim_jar.gpa = fa.allocator();
            const res = lim_jar.addAt(.{ .name = "new", .value = "v", .domain = "b.example" }, now);
            lim_jar.gpa = gpa;
            if (res) |_| break else |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
                try std.testing.expectEqual(@as(usize, 1), lim_jar.countAt(now));
                const kept = (try lim_jar.getValueAllocAt(gpa, "a.example", "keep", now)).?;
                defer gpa.free(kept);
                try std.testing.expectEqualStrings("ok", kept);
            }
        }
    }
}

test "fuzz CookieJar.storeFromHeadersAt handles arbitrary Set-Cookie bytes without panic or leak" {
    const Fuzz = struct {
        fn run(_: void, smith: *std.testing.Smith) !void {
            var buf: [256]u8 = undefined;
            const n = smith.sliceWithHash(&buf, 0xc00c);
            const raw = buf[0..n];

            // Strip CR/LF/NUL/CTLs so we test CookieJar parsing on any valid HTTP header value.
            var clean: [256]u8 = undefined;
            var len: usize = 0;
            for (raw) |c| {
                if (c >= 0x20 and c <= 0x7E) {
                    clean[len] = c;
                    len += 1;
                }
            }

            const gpa = std.testing.allocator;
            var hdrs: http.Headers = .empty;
            defer hdrs.deinit(gpa);
            hdrs.append(gpa, "Set-Cookie", clean[0..len]) catch return;

            var jar = CookieJar.init(gpa);
            defer jar.deinit();
            const origin: http.Origin = .initNet(.https, "app.example.com", 443);
            try jar.storeFromHeadersAt(origin, "/v1/login", &hdrs, 1_700_000_000);
            if (try jar.cookieHeaderAllocAt(gpa, origin, "/v1/me", 1_700_000_000)) |h| {
                gpa.free(h);
            }
        }
    };

    try std.testing.fuzz({}, Fuzz.run, .{
        .corpus = &.{
            "sid=abc; Path=/; Secure; HttpOnly; Max-Age=60",
            "a=1; Domain=.example.com; Expires=Sun, 06-Nov-2099 08:49:37 GMT",
            "===;;;Domain=.;Path=;Max-Age=notanumber",
        },
    });
}
