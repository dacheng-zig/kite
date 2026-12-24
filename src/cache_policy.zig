//! Pure Sans-IO RFC 9111 HTTP cache policy helpers.
//!
//! Covers `Cache-Control` parsing (including quoted field-name arguments),
//! freshness lifetime calculation, canonical `Vary` capture/matching, and
//! hop-by-hop / `Set-Cookie` filtering without any socket or mutex state.

const std = @import("std");
const Allocator = std.mem.Allocator;

const http = @import("http.zig");

/// Parsed subset of RFC 9111 §5.2 `Cache-Control` directives relevant to a
/// private client cache.
pub const CacheControl = struct {
    no_store: bool = false,
    no_cache: bool = false,
    must_revalidate: bool = false,
    public: bool = false,
    max_age_s: ?u64 = null,
    only_if_cached: bool = false,

    pub fn parse(headers: []const http.Header) CacheControl {
        var cc: CacheControl = .{};
        for (headers) |h| {
            if (!std.ascii.eqlIgnoreCase(h.name, "Cache-Control")) continue;
            cc.parseValue(h.value);
        }
        return cc;
    }

    pub fn parseHeaders(headers: *const http.Headers) CacheControl {
        return parse(headers.items());
    }

    /// Parses one `Cache-Control` field-value, respecting quoted-string arguments
    /// (e.g. `no-cache="Set-Cookie, Authorization"`) so commas inside quotes do
    /// not split directives.
    pub fn parseValue(self: *CacheControl, raw: []const u8) void {
        var pos: usize = 0;
        while (pos < raw.len) {
            while (pos < raw.len and (raw[pos] == ',' or raw[pos] == ' ' or raw[pos] == '\t')) : (pos += 1) {}
            if (pos >= raw.len) break;

            // Read directive name up to `,`, `=`, or whitespace.
            const name_start = pos;
            while (pos < raw.len and raw[pos] != ',' and raw[pos] != '=' and raw[pos] != ' ' and raw[pos] != '\t') : (pos += 1) {}
            const name = raw[name_start..pos];

            while (pos < raw.len and (raw[pos] == ' ' or raw[pos] == '\t')) : (pos += 1) {}

            var value: ?[]const u8 = null;
            if (pos < raw.len and raw[pos] == '=') {
                pos += 1;
                while (pos < raw.len and (raw[pos] == ' ' or raw[pos] == '\t')) : (pos += 1) {}
                if (pos < raw.len and raw[pos] == '"') {
                    pos += 1; // opening quote
                    const val_start = pos;
                    while (pos < raw.len and raw[pos] != '"') {
                        if (raw[pos] == '\\' and pos + 1 < raw.len) {
                            pos += 2;
                        } else {
                            pos += 1;
                        }
                    }
                    value = raw[val_start..pos];
                    if (pos < raw.len and raw[pos] == '"') pos += 1;
                    // Skip trailing whitespace / junk until next comma.
                    while (pos < raw.len and raw[pos] != ',') : (pos += 1) {}
                } else {
                    const val_start = pos;
                    while (pos < raw.len and raw[pos] != ',') : (pos += 1) {}
                    value = http.trimOws(raw[val_start..pos]);
                }
            } else {
                while (pos < raw.len and raw[pos] != ',') : (pos += 1) {}
            }

            if (name.len == 0) continue;

            if (std.ascii.eqlIgnoreCase(name, "max-age")) {
                if (value) |v| {
                    if (http.parseDigits(u64, v)) |secs| {
                        self.max_age_s = secs;
                    }
                }
            } else if (std.ascii.eqlIgnoreCase(name, "no-store")) {
                self.no_store = true;
            } else if (std.ascii.eqlIgnoreCase(name, "no-cache")) {
                // Qualified `no-cache="field"` is conservatively treated as full
                // revalidation required (RFC 9111 §5.2.2.4 allows this).
                self.no_cache = true;
            } else if (std.ascii.eqlIgnoreCase(name, "must-revalidate")) {
                self.must_revalidate = true;
            } else if (std.ascii.eqlIgnoreCase(name, "public")) {
                self.public = true;
            } else if (std.ascii.eqlIgnoreCase(name, "only-if-cached")) {
                self.only_if_cached = true;
            }
        }
    }
};

pub const VaryPair = struct {
    name: []u8,
    value: []u8,

    pub fn freeSlice(gpa: Allocator, pairs: []VaryPair) void {
        for (pairs) |vp| {
            gpa.free(vp.name);
            gpa.free(vp.value);
        }
        if (pairs.len > 0) gpa.free(pairs);
    }
};

/// Status codes heuristically/explicitly cacheable by default in RFC 9111 §3
/// (excludes `206 Partial Content` because range combining is not implemented).
pub fn isStatusCacheable(status: http.Status) bool {
    return switch (http.statusCode(status)) {
        200, 203, 204, 300, 301, 404, 410 => true,
        else => false,
    };
}

/// Returns true if `name` is a standard hop-by-hop header or listed in any
/// `Connection` header of `headers` (RFC 9110 §7.6.1).
pub fn isHopByHopHeader(name: []const u8, headers: *const http.Headers) bool {
    const standard_hop_by_hop = [_][]const u8{
        "Connection",
        "Keep-Alive",
        "Proxy-Authenticate",
        "Proxy-Authorization",
        "TE",
        "Trailer",
        "Transfer-Encoding",
        "Upgrade",
    };
    for (standard_hop_by_hop) |h| {
        if (std.ascii.eqlIgnoreCase(name, h)) return true;
    }
    var conn_it = headers.valueIterator("Connection");
    while (conn_it.next()) |val| {
        if (http.headerValueHasToken(val, name)) return true;
    }
    return false;
}

/// Removes hop-by-hop headers (including those nominated by `Connection`) and
/// `Set-Cookie` from `headers` before storing a response in the cache.
pub fn stripUncacheableHeaders(headers: *http.Headers) void {
    // Remove non-Connection hop-by-hop and Set-Cookie entries first while `Connection`
    // tokens remain inspectable, then drop `Connection` itself (which compacts dead bytes).
    var i: usize = 0;
    while (i < headers.items().len) {
        const name = headers.items()[i].name;
        if (!std.ascii.eqlIgnoreCase(name, "Connection") and
            (std.ascii.eqlIgnoreCase(name, "Set-Cookie") or isHopByHopHeader(name, headers)))
        {
            headers.removeAt(i);
            continue;
        }
        i += 1;
    }
    _ = headers.removeAll("Connection");
}

pub const StoreDecision = struct {
    cc: CacheControl,
    freshness_ns: u64,
    /// True when the stored entry must always revalidate before serving (either `no-cache`,
    /// or RFC 9111 §3.5 `Authorization` + `must-revalidate` without `public`/`cache_authorized_requests`).
    force_revalidate: bool,
};

/// Single source of truth for deciding whether a response may enter the cache.
pub fn evaluateStoreability(
    status: http.Status,
    headers: *const http.Headers,
    has_auth: bool,
    cache_authorized_requests: bool,
    now_epoch_s: i64,
) ?StoreDecision {
    if (!isStatusCacheable(status)) return null;
    const cc = CacheControl.parseHeaders(headers);
    if (cc.no_store) return null;
    if (hasWildcardVary(headers)) return null;

    var force_revalidate = cc.no_cache;
    if (has_auth and !cache_authorized_requests and !cc.public) {
        if (!cc.must_revalidate) return null;
        // RFC 9111 §3.5: an authorized response stored only because of `must-revalidate`
        // must always revalidate with the origin so credentials are never cross-served fresh.
        force_revalidate = true;
    }

    const freshness_ns = computeFreshnessNs(cc, headers, now_epoch_s);
    const has_validator = headers.has("ETag") or headers.has("Last-Modified");
    if (freshness_ns == 0 and !has_validator) return null;

    return .{
        .cc = cc,
        .freshness_ns = freshness_ns,
        .force_revalidate = force_revalidate,
    };
}

pub const Merged304Headers = struct {
    /// Updated headers for the stored cache entry (hop-by-hop and `Set-Cookie` excluded).
    stored: http.Headers,
    /// Optional per-response header copy containing `304`'s `Set-Cookie` headers for this caller only.
    response_only: ?http.Headers,
};

/// Merges `304 Not Modified` response headers onto cached headers per RFC 9111 §3.2.
/// Pure function designed to run outside global cache locks.
pub fn merge304Headers(
    gpa: Allocator,
    cached_headers: *const http.Headers,
    not_modified_headers: *const http.Headers,
) Allocator.Error!Merged304Headers {
    var merged = try cached_headers.clone(gpa);
    errdefer merged.deinit(gpa);

    if (!not_modified_headers.has("Age")) {
        _ = merged.removeAll("Age");
    }

    var has_304_set_cookie = false;
    for (not_modified_headers.items()) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "Set-Cookie")) {
            has_304_set_cookie = true;
            continue;
        }
        if (isHopByHopHeader(h.name, not_modified_headers)) continue;
        _ = merged.removeAll(h.name);
    }
    for (not_modified_headers.items()) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "Set-Cookie")) continue;
        if (isHopByHopHeader(h.name, not_modified_headers)) continue;
        merged.append(gpa, h.name, h.value) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            // Headers were already validated when parsed by h1.
            error.InvalidHeaderName, error.InvalidHeaderValue => unreachable,
        };
    }

    var response_only: ?http.Headers = null;
    if (has_304_set_cookie) {
        var live = try merged.clone(gpa);
        errdefer live.deinit(gpa);
        for (not_modified_headers.items()) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "Set-Cookie")) {
                live.append(gpa, h.name, h.value) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidHeaderName, error.InvalidHeaderValue => unreachable,
                };
            }
        }
        response_only = live;
    }

    return .{
        .stored = merged,
        .response_only = response_only,
    };
}

/// Returns true if ANY `Vary` header field contains `*` (RFC 9111 §4.1).
pub fn hasWildcardVary(headers: *const http.Headers) bool {
    var it = headers.valueIterator("Vary");
    while (it.next()) |raw| {
        if (http.headerValueHasToken(raw, "*")) return true;
    }
    return false;
}

/// Parses RFC 9111 §5.1 `Age` header value in seconds (0 if absent or malformed).
pub fn parseAgeSeconds(headers: *const http.Headers) u64 {
    const raw = headers.get("Age") orelse return 0;
    return http.parseDigits(u64, http.trimOws(raw)) orelse 0;
}

/// Computes RFC 9111 §4.2 freshness lifetime in nanoseconds relative to `now_epoch_s`:
/// `Cache-Control: max-age` takes precedence over `Expires - Date` (or `now_epoch_s`),
/// adjusted by `Age`.
pub fn computeFreshnessNs(cc: CacheControl, headers: *const http.Headers, now_epoch_s: i64) u64 {
    if (cc.no_cache) return 0;

    const age_s = parseAgeSeconds(headers);

    if (cc.max_age_s) |secs| {
        if (secs <= age_s) return 0;
        return (secs - age_s) *| std.time.ns_per_s;
    }

    if (headers.get("Expires")) |exp_raw| {
        const exp_epoch = http.parseHttpDate(http.trimOws(exp_raw)) orelse return 0;
        const base_epoch: i64 = if (headers.get("Date")) |date_raw|
            http.parseHttpDate(http.trimOws(date_raw)) orelse now_epoch_s
        else
            now_epoch_s;

        if (exp_epoch <= base_epoch) return 0;
        const delta: i128 = @as(i128, exp_epoch) - @as(i128, base_epoch);
        const lifetime_s: u64 = std.math.cast(u64, delta) orelse std.math.maxInt(u64);
        if (lifetime_s <= age_s) return 0;
        return (lifetime_s - age_s) *| std.time.ns_per_s;
    }

    return 0;
}

/// Combines all request header fields matching `name` with `", "` (RFC 9110 §5.3)
/// without allocating during cache lookup comparison.
pub fn matchesCombinedHeaderValue(req_headers: []const http.Header, name: []const u8, expected: []const u8) bool {
    var pos: usize = 0;
    var seen_any = false;
    for (req_headers) |h| {
        if (!std.ascii.eqlIgnoreCase(h.name, name)) continue;
        const val = http.trimOws(h.value);
        if (seen_any) {
            if (pos + 2 > expected.len or !std.mem.eql(u8, expected[pos..][0..2], ", ")) return false;
            pos += 2;
        }
        if (pos + val.len > expected.len or !std.mem.eql(u8, expected[pos..][0..val.len], val)) return false;
        pos += val.len;
        seen_any = true;
    }
    return pos == expected.len;
}

pub fn formatCombinedHeaderValue(gpa: Allocator, req_headers: []const http.Header, name: []const u8) Allocator.Error![]u8 {
    var total_len: usize = 0;
    var count: usize = 0;
    for (req_headers) |h| {
        if (!std.ascii.eqlIgnoreCase(h.name, name)) continue;
        if (count > 0) total_len += 2;
        total_len += http.trimOws(h.value).len;
        count += 1;
    }
    const out = try gpa.alloc(u8, total_len);
    var pos: usize = 0;
    var seen: usize = 0;
    for (req_headers) |h| {
        if (!std.ascii.eqlIgnoreCase(h.name, name)) continue;
        const val = http.trimOws(h.value);
        if (seen > 0) {
            @memcpy(out[pos..][0..2], ", ");
            pos += 2;
        }
        @memcpy(out[pos..][0..val.len], val);
        pos += val.len;
        seen += 1;
    }
    return out;
}

/// Captures canonicalized (lowercased, deduplicated, sorted) `Vary` header pairs
/// so reordered or repeated `Vary` field names share the same variant signature.
pub fn captureVaryPairs(
    gpa: Allocator,
    resp_headers: *const http.Headers,
    req_headers: []const http.Header,
) Allocator.Error![]VaryPair {
    var list: std.ArrayList(VaryPair) = .empty;
    errdefer {
        for (list.items) |vp| {
            gpa.free(vp.name);
            gpa.free(vp.value);
        }
        list.deinit(gpa);
    }

    var it = resp_headers.valueIterator("Vary");
    while (it.next()) |raw_vary| {
        var toks = std.mem.splitScalar(u8, raw_vary, ',');
        while (toks.next()) |raw_tok| {
            const name = http.trimOws(raw_tok);
            if (name.len == 0) continue;

            // Deduplicate case-insensitively.
            var duplicate = false;
            for (list.items) |existing| {
                if (std.ascii.eqlIgnoreCase(existing.name, name)) {
                    duplicate = true;
                    break;
                }
            }
            if (duplicate) continue;

            const name_copy = try gpa.alloc(u8, name.len);
            errdefer gpa.free(name_copy);
            for (name, 0..) |c, i| name_copy[i] = std.ascii.toLower(c);

            const val_copy = try formatCombinedHeaderValue(gpa, req_headers, name_copy);
            errdefer gpa.free(val_copy);
            try list.append(gpa, .{ .name = name_copy, .value = val_copy });
        }
    }

    // Sort by lowercased header name so signature order is canonical.
    const Cmp = struct {
        fn lessThan(_: void, a: VaryPair, b: VaryPair) bool {
            return std.mem.order(u8, a.name, b.name) == .lt;
        }
    };
    std.mem.sort(VaryPair, list.items, {}, Cmp.lessThan);
    return list.toOwnedSlice(gpa);
}

// ===========================================================================
// Unit Tests
// ===========================================================================

test "CacheControl parses quoted no-cache, private, max-age, and ignores commas inside quotes" {
    var cc: CacheControl = .{};
    cc.parseValue("public, no-cache=\"Set-Cookie, max-age=999\", private, max-age=\"120\", only-if-cached");
    try std.testing.expect(cc.public);
    try std.testing.expect(cc.no_cache);
    try std.testing.expect(cc.only_if_cached);
    try std.testing.expect(!cc.no_store);
    try std.testing.expectEqual(@as(?u64, 120), cc.max_age_s);

    // Comma inside escaped quoted-string must not trigger no-store.
    var cc2: CacheControl = .{};
    cc2.parseValue("no-cache=\"x\\\", no-store\", max-age=30");
    try std.testing.expect(cc2.no_cache);
    try std.testing.expect(!cc2.no_store);
    try std.testing.expectEqual(@as(?u64, 30), cc2.max_age_s);
}

test "cache_policy freshness, wildcard Vary across multiple headers, canonical Vary sort/dedup, and header stripping" {
    const gpa = std.testing.allocator;

    try std.testing.expect(isStatusCacheable(.ok));
    try std.testing.expect(!isStatusCacheable(.partial_content));
    try std.testing.expect(!isStatusCacheable(.internal_server_error));

    // Multi-header Vary: * detection
    {
        var hdrs: http.Headers = .empty;
        defer hdrs.deinit(gpa);
        try hdrs.append(gpa, "Vary", "Accept-Encoding");
        try hdrs.append(gpa, "Vary", "User-Agent, *");
        try std.testing.expect(hasWildcardVary(&hdrs));
    }

    // Canonical Vary sorting & deduplication
    {
        var resp_a: http.Headers = .empty;
        defer resp_a.deinit(gpa);
        try resp_a.append(gpa, "Vary", "Accept-Language, Accept-Encoding, accept-language");

        var resp_b: http.Headers = .empty;
        defer resp_b.deinit(gpa);
        try resp_b.append(gpa, "Vary", "accept-encoding");
        try resp_b.append(gpa, "Vary", "Accept-Language");

        const req_hdrs = [_]http.Header{
            .{ .name = "Accept-Encoding", .value = "gzip" },
            .{ .name = "Accept-Language", .value = "en" },
        };

        const va = try captureVaryPairs(gpa, &resp_a, &req_hdrs);
        defer VaryPair.freeSlice(gpa, va);
        const vb = try captureVaryPairs(gpa, &resp_b, &req_hdrs);
        defer VaryPair.freeSlice(gpa, vb);

        try std.testing.expectEqual(@as(usize, 2), va.len);
        try std.testing.expectEqual(@as(usize, 2), vb.len);
        try std.testing.expectEqualStrings("accept-encoding", va[0].name);
        try std.testing.expectEqualStrings("gzip", va[0].value);
        try std.testing.expectEqualStrings("accept-language", va[1].name);
        try std.testing.expectEqualStrings("en", va[1].value);
        try std.testing.expectEqualStrings(va[0].name, vb[0].name);
        try std.testing.expectEqualStrings(va[1].name, vb[1].name);
    }

    // Freshness math with Age & Expires/Date
    {
        var hdrs: http.Headers = .empty;
        defer hdrs.deinit(gpa);
        try hdrs.append(gpa, "Cache-Control", "max-age=60");
        try hdrs.append(gpa, "Age", "15");
        const cc = CacheControl.parseHeaders(&hdrs);
        try std.testing.expectEqual(@as(u64, 45 * std.time.ns_per_s), computeFreshnessNs(cc, &hdrs, 1_700_000_000));

        var exp_hdrs: http.Headers = .empty;
        defer exp_hdrs.deinit(gpa);
        try exp_hdrs.append(gpa, "Date", "Sun, 06 Nov 1994 08:49:00 GMT");
        try exp_hdrs.append(gpa, "Expires", "Sun, 06 Nov 1994 08:50:00 GMT");
        try exp_hdrs.append(gpa, "Age", "10");
        const exp_cc = CacheControl.parseHeaders(&exp_hdrs);
        try std.testing.expectEqual(@as(u64, 50 * std.time.ns_per_s), computeFreshnessNs(exp_cc, &exp_hdrs, 1_700_000_000));
    }

    // Hop-by-hop + Connection-nominated + Set-Cookie stripping
    {
        var hdrs: http.Headers = .empty;
        defer hdrs.deinit(gpa);
        try hdrs.append(gpa, "Content-Type", "application/json");
        try hdrs.append(gpa, "Set-Cookie", "sid=secret");
        try hdrs.append(gpa, "Connection", "keep-alive, X-Hop");
        try hdrs.append(gpa, "Keep-Alive", "timeout=5");
        try hdrs.append(gpa, "X-Hop", "drop");
        stripUncacheableHeaders(&hdrs);

        try std.testing.expectEqualStrings("application/json", hdrs.get("Content-Type").?);
        try std.testing.expect(!hdrs.has("Set-Cookie"));
        try std.testing.expect(!hdrs.has("Connection"));
        try std.testing.expect(!hdrs.has("Keep-Alive"));
        try std.testing.expect(!hdrs.has("X-Hop"));
    }
}
