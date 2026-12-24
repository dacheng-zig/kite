//! Core HTTP/1.1 domain value types and RFC 9110/9112 invariants.
//!
//! Zero socket and zero zio dependencies: every type here is pure value/memory
//! logic that can be tested deterministically in isolation.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;

/// HTTP request method with RFC 9110 §9.2 semantics.
/// Supports all standard methods (`.GET`, `.POST`, `.QUERY`, ...) plus arbitrary
/// RFC 9110 extension methods via `.custom("PURGE")`.
pub const Method = struct {
    raw: []const u8,

    pub const GET: Method = .{ .raw = "GET" };
    pub const HEAD: Method = .{ .raw = "HEAD" };
    pub const POST: Method = .{ .raw = "POST" };
    pub const PUT: Method = .{ .raw = "PUT" };
    pub const DELETE: Method = .{ .raw = "DELETE" };
    pub const CONNECT: Method = .{ .raw = "CONNECT" };
    pub const OPTIONS: Method = .{ .raw = "OPTIONS" };
    pub const TRACE: Method = .{ .raw = "TRACE" };
    pub const PATCH: Method = .{ .raw = "PATCH" };
    pub const QUERY: Method = .{ .raw = "QUERY" };

    /// Constructs a custom HTTP method (e.g. `.custom("PURGE")`, `.custom("PROPFIND")`).
    /// Validated as an RFC 9110 token when serialized by `h1.writeRequestHead`.
    pub fn custom(raw_name: []const u8) Method {
        return .{ .raw = raw_name };
    }

    const parse_map = std.StaticStringMap(Method).initComptime(.{
        .{ "GET", GET },
        .{ "HEAD", HEAD },
        .{ "POST", POST },
        .{ "PUT", PUT },
        .{ "DELETE", DELETE },
        .{ "CONNECT", CONNECT },
        .{ "OPTIONS", OPTIONS },
        .{ "TRACE", TRACE },
        .{ "PATCH", PATCH },
        .{ "QUERY", QUERY },
    });

    pub fn name(self: Method) []const u8 {
        return self.raw;
    }

    pub fn parse(raw_name: []const u8) ?Method {
        return parse_map.get(raw_name);
    }

    /// Parses either a standard method or any valid RFC 9110 token as a custom method.
    pub fn parseAny(raw_name: []const u8) ?Method {
        if (parse_map.get(raw_name)) |m| return m;
        if (!isToken(raw_name)) return null;
        return .{ .raw = raw_name };
    }

    pub fn eql(self: Method, other: Method) bool {
        return std.mem.eql(u8, self.raw, other.raw);
    }

    /// RFC 9110 §9.2.1: Request methods are considered "safe" if their defined
    /// semantics are essentially read-only.
    pub fn isSafe(self: Method) bool {
        return self.eql(GET) or self.eql(HEAD) or self.eql(OPTIONS) or self.eql(TRACE) or self.eql(QUERY);
    }

    /// RFC 9110 §9.2.2: A request method is idempotent if multiple identical
    /// requests have the same intended effect on the server as a single request.
    /// Governs whether retrying on a stale pooled connection is allowed.
    pub fn isIdempotent(self: Method) bool {
        return self.isSafe() or self.eql(PUT) or self.eql(DELETE);
    }

    /// RFC 9112 §6.3: Any response to a HEAD request never has a message body.
    pub fn forbidsResponseBody(self: Method) bool {
        return self.eql(HEAD);
    }

    /// True for standard methods where HTTP/1.1 servers/proxies expect an explicit
    /// `Content-Length: 0` when the request carries an empty body.
    pub fn expectsContentLengthZero(self: Method) bool {
        return self.eql(POST) or self.eql(PUT) or self.eql(PATCH) or self.eql(QUERY);
    }
};

/// HTTP status code (RFC 9110 §15), re-exported directly from `std.http.Status`.
pub const Status = std.http.Status;

/// HTTP protocol version, re-exported directly from `std.http.Version`.
pub const Version = std.http.Version;

pub fn statusFromInt(raw: u16) error{InvalidStatusCode}!Status {
    // RFC 9112 §4: status-code is a 3-digit integer (100..=999).
    if (raw < 100 or raw > 999) return error.InvalidStatusCode;
    return @fromBackingInt(@as(u10, @intCast(raw)));
}

pub fn statusCode(status: Status) u16 {
    return @backingInt(status);
}

pub fn statusIsInformational(status: Status) bool {
    const c = statusCode(status);
    return c >= 100 and c <= 199;
}

pub fn statusIsSuccess(status: Status) bool {
    const c = statusCode(status);
    return c >= 200 and c <= 299;
}

/// True for status codes that instruct an automatic Location redirect
/// (distinct from 304 Not Modified or 300 Multiple Choices).
pub fn statusIsRedirect(status: Status) bool {
    return switch (status) {
        .moved_permanently,
        .found,
        .see_other,
        .temporary_redirect,
        .permanent_redirect,
        => true,
        else => false,
    };
}

/// RFC 9112 §6.3: 1xx, 204, and 304 responses must not contain a message body.
pub fn statusForbidsResponseBody(status: Status) bool {
    return statusIsInformational(status) or status == .no_content or status == .not_modified;
}

pub fn statusReasonPhrase(status: Status) []const u8 {
    return status.phrase() orelse "";
}

pub const NetScheme = enum {
    http,
    https,

    pub fn defaultPort(self: NetScheme) u16 {
        return switch (self) {
            .http => 80,
            .https => 443,
        };
    }

    pub fn toScheme(self: NetScheme) Scheme {
        return switch (self) {
            .http => .http,
            .https => .https,
        };
    }
};

pub const Scheme = enum {
    http,
    https,
    http_unix,

    pub fn parse(raw: []const u8) error{UnsupportedScheme}!Scheme {
        if (std.ascii.eqlIgnoreCase(raw, "http")) return .http;
        if (std.ascii.eqlIgnoreCase(raw, "https")) return .https;
        if (std.ascii.eqlIgnoreCase(raw, "http+unix")) return .http_unix;
        return error.UnsupportedScheme;
    }
};

/// Normalized communication & security boundary: either a TCP/TLS network origin
/// `(scheme, host, effective_port)` or a local Unix domain socket path.
///
/// Modeling network origins and Unix domain sockets as distinct union variants
/// prevents `CookieJar`, `ProxyConfig`, and `Connection` from mistaking filesystem
/// socket paths for DNS hostnames.
///
/// For `.net`, `host` is stored without brackets for IPv6 literals (e.g. `::1`)
/// and compared/hashed case-insensitively on ASCII. For `.unix`, socket paths are
/// compared/hashed case-sensitively.
pub const Origin = union(enum) {
    net: Net,
    unix: []const u8,

    pub const Net = struct {
        scheme: NetScheme,
        host: []const u8,
        port: u16,
    };

    /// Maximum host/socket-path length we accept into a stack/fixed decode buffer.
    pub const max_host_len = std.Io.net.HostName.max_len;

    pub const HashContext = struct {
        pub fn hash(_: HashContext, key: Origin) u64 {
            return key.hash();
        }

        pub fn eql(_: HashContext, a: Origin, b: Origin) bool {
            return a.eql(b);
        }
    };

    pub const ParseError = error{
        UnsupportedScheme,
        MissingHost,
        InvalidHost,
        InvalidPort,
        HostTooLong,
    };

    pub fn initNet(net_scheme: NetScheme, host: []const u8, port: u16) Origin {
        return .{ .net = .{ .scheme = net_scheme, .host = host, .port = port } };
    }

    pub fn initUnix(path: []const u8) Origin {
        return .{ .unix = path };
    }

    pub fn scheme(self: Origin) Scheme {
        return switch (self) {
            .net => |n| n.scheme.toScheme(),
            .unix => .http_unix,
        };
    }

    pub fn asNet(self: Origin) ?Net {
        return switch (self) {
            .net => |n| n,
            .unix => null,
        };
    }

    pub fn unixPath(self: Origin) ?[]const u8 {
        return switch (self) {
            .unix => |p| p,
            .net => null,
        };
    }

    pub fn hostOrPath(self: Origin) []const u8 {
        return switch (self) {
            .net => |n| n.host,
            .unix => |p| p,
        };
    }

    /// Extracts and validates an `Origin` from a parsed `std.Uri`.
    /// Returned host/path slices into either `uri` or `host_buf`.
    pub fn fromUri(uri: std.Uri, host_buf: *[max_host_len]u8) ParseError!Origin {
        const parsed_scheme = try Scheme.parse(uri.scheme);
        const component = uri.host orelse return error.MissingHost;
        const raw_host = component.toRaw(host_buf) catch |err| switch (err) {
            error.NoSpaceLeft => return error.HostTooLong,
        };
        if (raw_host.len == 0) return error.MissingHost;

        if (parsed_scheme == .http_unix) {
            if (uri.port != null) return error.InvalidHost;
            if (std.mem.findScalar(u8, raw_host, 0) != null) return error.InvalidHost;
            return .{ .unix = raw_host };
        }

        const has_brackets = raw_host.len >= 2 and raw_host[0] == '[' and raw_host[raw_host.len - 1] == ']';
        const host = if (has_brackets) raw_host[1 .. raw_host.len - 1] else raw_host;
        if (has_brackets) {
            _ = std.Io.net.IpAddress.parseIp6(host, 0) catch return error.InvalidHost;
        } else {
            // RFC 3986 §3.2.2: IPv6 literals inside URIs MUST be enclosed in brackets.
            if (std.mem.findScalar(u8, host, ':') != null) return error.InvalidHost;
            try validateHost(host);
        }

        const net_scheme: NetScheme = switch (parsed_scheme) {
            .http => .http,
            .https => .https,
            .http_unix => unreachable,
        };
        const port = uri.port orelse net_scheme.defaultPort();
        if (port == 0) return error.InvalidPort;

        return .{
            .net = .{
                .scheme = net_scheme,
                .host = host,
                .port = port,
            },
        };
    }

    /// Validates that a manually constructed `Origin` contains a legal host/path and port
    /// before serializing a `Host` header onto the wire.
    pub fn validate(self: Origin) ParseError!void {
        switch (self) {
            .unix => |path| {
                if (path.len == 0) return error.MissingHost;
                if (std.mem.findScalar(u8, path, 0) != null) return error.InvalidHost;
            },
            .net => |n| {
                if (n.port == 0) return error.InvalidPort;
                try validateHost(n.host);
            },
        }
    }

    /// Allocates an owned copy of `host` (ASCII-lowercased for `.net`) or socket path
    /// (case-preserving for `.unix`).
    pub fn dupeOwned(self: Origin, gpa: Allocator) Allocator.Error!Origin {
        return switch (self) {
            .unix => |path| .{ .unix = try gpa.dupe(u8, path) },
            .net => |n| blk: {
                const lowered = try gpa.alloc(u8, n.host.len);
                for (n.host, 0..) |c, i| {
                    lowered[i] = std.ascii.toLower(c);
                }
                break :blk .{
                    .net = .{
                        .scheme = n.scheme,
                        .host = lowered,
                        .port = n.port,
                    },
                };
            },
        };
    }

    pub fn deinitOwned(self: *Origin, gpa: Allocator) void {
        switch (self.*) {
            .net => |n| gpa.free(n.host),
            .unix => |path| gpa.free(path),
        }
        self.* = undefined;
    }

    pub fn isIpv6(self: Origin) bool {
        return switch (self) {
            .unix => false,
            .net => |n| std.mem.findScalar(u8, n.host, ':') != null,
        };
    }

    /// Two Origins are equal iff variant, scheme, effective port, and host/path match
    /// (case-insensitive for `.net` hostnames; case-sensitive for `.unix` socket paths).
    pub fn eql(a: Origin, b: Origin) bool {
        return switch (a) {
            .unix => |ap| switch (b) {
                .unix => |bp| std.mem.eql(u8, ap, bp),
                .net => false,
            },
            .net => |an| switch (b) {
                .net => |bn| an.scheme == bn.scheme and an.port == bn.port and std.ascii.eqlIgnoreCase(an.host, bn.host),
                .unix => false,
            },
        };
    }

    /// Hash consistent with `eql`, ready for HashMap keying.
    pub fn hash(self: Origin) u64 {
        var hasher = std.hash.Wyhash.init(0);
        const tag: u8 = @backingInt(self.scheme());
        hasher.update(&.{tag});
        switch (self) {
            .unix => |path| {
                hasher.update(path);
                return hasher.final();
            },
            .net => |n| {
                hasher.update(std.mem.asBytes(&n.port));
                var lower_buf: [64]u8 = undefined;
                var offset: usize = 0;
                while (offset < n.host.len) {
                    const chunk_len = @min(lower_buf.len, n.host.len - offset);
                    for (n.host[offset..][0..chunk_len], 0..) |c, i| {
                        lower_buf[i] = std.ascii.toLower(c);
                    }
                    hasher.update(lower_buf[0..chunk_len]);
                    offset += chunk_len;
                }
                return hasher.final();
            },
        }
    }

    /// Writes the canonical HTTP/1.1 `Host` header value (RFC 9110 §7.2):
    /// wraps IPv6 literals in `[...]`, omits default port (80 / 443), and uses
    /// `localhost` for `.unix` socket targets.
    pub fn writeHostHeader(self: Origin, w: *Writer) Writer.Error!void {
        switch (self) {
            .unix => {
                try w.writeAll("localhost");
            },
            .net => |n| {
                if (self.isIpv6()) {
                    try w.writeByte('[');
                    try w.writeAll(n.host);
                    try w.writeByte(']');
                } else {
                    try w.writeAll(n.host);
                }
                if (n.port != n.scheme.defaultPort()) {
                    try w.print(":{d}", .{n.port});
                }
            },
        }
    }

    fn validateHost(host: []const u8) ParseError!void {
        if (host.len == 0) return error.MissingHost;
        if (std.mem.findScalar(u8, host, ':') != null) {
            _ = std.Io.net.IpAddress.parseIp6(host, 0) catch return error.InvalidHost;
            return;
        }
        std.Io.net.HostName.validate(host) catch |err| switch (err) {
            error.NameTooLong => return error.HostTooLong,
            error.InvalidHostName => return error.InvalidHost,
        };
    }
};

/// A single HTTP header name/value pair, re-exported directly from `std.http.Header`.
pub const Header = std.http.Header;

pub const HeaderError = error{
    InvalidHeaderName,
    InvalidHeaderValue,
};

const tchar_table: [256]bool = blk: {
    var t: [256]bool = @splat(false);
    for ('a'..'z' + 1) |c| t[c] = true;
    for ('A'..'Z' + 1) |c| t[c] = true;
    for ('0'..'9' + 1) |c| t[c] = true;
    for ("!#$%&'*+-.^_`|~") |c| t[c] = true;
    break :blk t;
};

// RFC 9110 §5.5: field values permit HTAB (`\t`), VCHAR/SP (`0x20..0x7E`),
// and obs-text (`0x80..0xFF`), while rejecting CR/LF/NUL/CTLs to block CRLF injection.
const header_value_table: [256]bool = blk: {
    var t: [256]bool = @splat(false);
    t['\t'] = true;
    for (0x20..0x7F) |c| t[c] = true;
    for (0x80..0x100) |c| t[c] = true;
    break :blk t;
};

/// Returns true iff `c` is an RFC 9110 §5.6.2 token character (`tchar`).
pub fn isTchar(c: u8) bool {
    return tchar_table[c];
}

/// Returns true iff `c` is legal inside an HTTP header field-value (RFC 9110 §5.5).
pub fn isHeaderValueByte(c: u8) bool {
    return header_value_table[c];
}

/// Validates a host literal (bare IPv6, bracketed IPv6 if `allow_brackets`, or DNS/IPv4 name).
pub fn validateUriHost(raw_host: []const u8) Origin.ParseError!void {
    if (raw_host.len == 0) return error.MissingHost;
    if (raw_host.len >= 2 and raw_host[0] == '[' and raw_host[raw_host.len - 1] == ']') {
        _ = std.Io.net.IpAddress.parseIp6(raw_host[1 .. raw_host.len - 1], 0) catch return error.InvalidHost;
        return;
    }
    if (std.mem.findScalar(u8, raw_host, ':') != null) return error.InvalidHost;
    std.Io.net.HostName.validate(raw_host) catch |err| switch (err) {
        error.NameTooLong => return error.HostTooLong,
        error.InvalidHostName => return error.InvalidHost,
    };
}

/// Returns true iff `s` is a non-empty RFC 9110 §5.6.2 token (`1*tchar`).
pub fn isToken(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| {
        if (!tchar_table[c]) return false;
    }
    return true;
}

/// Validates an HTTP header field-name against RFC 9110 §5.6.2 (`1*tchar`).
pub fn validateHeaderName(name: []const u8) HeaderError!void {
    if (!isToken(name)) return error.InvalidHeaderName;
}

/// Validates an HTTP header field-value against RFC 9110 §5.5.
pub fn validateHeaderValue(value: []const u8) HeaderError!void {
    for (value) |c| {
        if (!header_value_table[c]) return error.InvalidHeaderValue;
    }
}

/// Strips origin-bound credentials and `Host` when redirecting across origins.
pub fn stripCrossOriginSensitiveHeaders(headers: *Headers) void {
    _ = headers.removeAll("Authorization");
    _ = headers.removeAll("Cookie");
    _ = headers.removeAll("Proxy-Authorization");
    _ = headers.removeAll("Host");
}

/// Blocks network origins (`http`/`https`) from redirecting onto local Unix domain sockets.
pub fn validateRedirectOrigin(from: Origin, to: Origin) error{UnixSocketRedirectBlocked}!void {
    if (from != .unix and to == .unix) {
        return error.UnixSocketRedirectBlocked;
    }
}

/// Trims RFC 9110 optional whitespace (`SP` / `HTAB`).
pub fn trimOws(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t");
}

/// Case-insensitive lookup on a borrowed header slice.
pub fn findHeaderValue(headers: []const Header, name: []const u8) ?[]const u8 {
    for (headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
    }
    return null;
}

/// Checks whether a comma-separated HTTP header value contains `needle` (ASCII case-insensitive).
pub fn headerValueHasToken(value: []const u8, needle: []const u8) bool {
    var it = std.mem.splitScalar(u8, value, ',');
    while (it.next()) |raw| {
        if (std.ascii.eqlIgnoreCase(trimOws(raw), needle)) return true;
    }
    return false;
}

/// Strict unsigned decimal digit parser (`1*DIGIT`, rejecting `+`, `_`, or whitespace).
pub fn parseDigits(comptime T: type, raw: []const u8) ?T {
    if (raw.len == 0) return null;
    for (raw) |c| {
        if (!std.ascii.isDigit(c)) return null;
    }
    return std.fmt.parseUnsigned(T, raw, 10) catch null;
}

/// Owned, order-preserving, multi-value HTTP header collection backed by a
/// contiguous byte buffer (2 backing allocations total: `list` + `buf`).
///
/// Contracts:
/// - Preserves duplicate field names (never naively comma-joins `Set-Cookie`).
/// - Lookups and removals are ASCII case-insensitive per RFC 9110 §5.1.
/// - Any mutating operation (`append`, `set`, `removeAll`, `removeAt`, `clear`)
///   may reallocate or compact `buf` in place, invalidating all previously returned
///   slices (`get`, `items`, `valueIterator`).
/// - Every `append`/`set` validates name & value upfront (CRLF injection defense) and
///   copies strings into `self.buf`, rebasing internal slice pointers on growth and
///   compacting dead bytes in place when mutated repeatedly.
pub const Headers = struct {
    list: std.ArrayList(Header) = .empty,
    buf: std.ArrayList(u8) = .empty,
    live_bytes: usize = 0,

    pub const empty: Headers = .{};

    /// Creates an owned `Headers` collection from a borrowed slice, validating all entries.
    pub fn initSlice(gpa: Allocator, slice: []const Header) (Allocator.Error || HeaderError)!Headers {
        var total_bytes: usize = 0;
        for (slice) |h| {
            try validateHeaderName(h.name);
            try validateHeaderValue(h.value);
            total_bytes += h.name.len + h.value.len;
        }

        var out: Headers = .empty;
        errdefer out.deinit(gpa);
        try out.list.ensureTotalCapacity(gpa, slice.len);
        try out.buf.ensureTotalCapacity(gpa, total_bytes);

        for (slice) |h| {
            out.appendAssumeCapacityUnchecked(h.name, h.value);
        }
        return out;
    }

    /// Deep-clones an already-validated `Headers` collection in 2 allocations without
    /// re-scanning characters or copying dead bytes.
    pub fn clone(self: *const Headers, gpa: Allocator) Allocator.Error!Headers {
        var out: Headers = .empty;
        errdefer out.deinit(gpa);
        try out.list.ensureTotalCapacity(gpa, self.list.items.len);
        try out.buf.ensureTotalCapacity(gpa, self.live_bytes);

        for (self.list.items) |h| {
            out.appendAssumeCapacityUnchecked(h.name, h.value);
        }
        return out;
    }

    pub fn deinit(self: *Headers, gpa: Allocator) void {
        self.list.deinit(gpa);
        self.buf.deinit(gpa);
        self.* = .empty;
    }

    pub fn items(self: *const Headers) []const Header {
        return self.list.items;
    }

    pub fn len(self: *const Headers) usize {
        return self.list.items.len;
    }

    /// Total live byte length of all stored header names and values.
    pub fn byteSize(self: *const Headers) usize {
        return self.live_bytes;
    }

    /// Appends a new header entry without removing existing entries of the same name.
    /// Precondition: `name` and `value` must not alias slices owned by `self`.
    pub fn append(self: *Headers, gpa: Allocator, name: []const u8, value: []const u8) (Allocator.Error || HeaderError)!void {
        self.assertNotAliased(name);
        self.assertNotAliased(value);
        try validateHeaderName(name);
        try validateHeaderValue(value);

        try self.list.ensureUnusedCapacity(gpa, 1);
        try self.reserveBuf(gpa, name.len + value.len);
        self.appendAssumeCapacityUnchecked(name, value);
    }

    /// Replaces all existing entries matching `name` (case-insensitive) with a single entry.
    /// Precondition: `name` and `value` must not alias slices owned by `self`.
    pub fn set(self: *Headers, gpa: Allocator, name: []const u8, value: []const u8) (Allocator.Error || HeaderError)!void {
        self.assertNotAliased(name);
        self.assertNotAliased(value);
        try validateHeaderName(name);
        try validateHeaderValue(value);

        // Allocate before mutating so OOM leaves existing headers untouched.
        try self.list.ensureUnusedCapacity(gpa, 1);
        try self.reserveBuf(gpa, name.len + value.len);

        _ = self.removeAll(name);
        self.appendAssumeCapacityUnchecked(name, value);
    }

    fn assertNotAliased(self: *const Headers, slice: []const u8) void {
        if (slice.len == 0 or self.buf.items.len == 0) return;
        const buf_start = @intFromPtr(self.buf.items.ptr);
        const buf_end = buf_start + self.buf.items.len;
        const s_start = @intFromPtr(slice.ptr);
        const s_end = s_start + slice.len;
        std.debug.assert(s_end <= buf_start or s_start >= buf_end);
    }

    /// Removes all entries matching `name` (case-insensitive). Returns count removed.
    pub fn removeAll(self: *Headers, name: []const u8) usize {
        var write_idx: usize = 0;
        var removed: usize = 0;
        for (self.list.items) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, name)) {
                self.live_bytes -= h.name.len + h.value.len;
                removed += 1;
            } else {
                self.list.items[write_idx] = h;
                write_idx += 1;
            }
        }
        self.list.items.len = write_idx;
        if (write_idx == 0) {
            self.buf.clearRetainingCapacity();
        } else if (removed > 0) {
            self.maybeCompactInPlace();
        }
        return removed;
    }

    /// Removes the single header entry at `index`, preserving remaining order.
    /// Precondition: `index < self.len()`. May compact `buf` in place, invalidating
    /// previously borrowed header slices.
    pub fn removeAt(self: *Headers, index: usize) void {
        const h = self.list.orderedRemove(index);
        self.live_bytes -= h.name.len + h.value.len;
        if (self.list.items.len == 0) {
            self.buf.clearRetainingCapacity();
        } else {
            self.maybeCompactInPlace();
        }
    }

    /// Returns the first value matching `name` (case-insensitive), or `null`.
    pub fn get(self: *const Headers, name: []const u8) ?[]const u8 {
        for (self.list.items) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
        }
        return null;
    }

    pub fn has(self: *const Headers, name: []const u8) bool {
        return self.get(name) != null;
    }

    /// Iterates over all values for a given header name (case-insensitive),
    /// preserving insertion order (essential for `Set-Cookie` and duplicate `Content-Length`).
    pub fn valueIterator(self: *const Headers, name: []const u8) ValueIterator {
        return .{
            .items = self.list.items,
            .name = name,
            .index = 0,
        };
    }

    pub const ValueIterator = struct {
        items: []const Header,
        name: []const u8,
        index: usize,

        pub fn next(self: *ValueIterator) ?[]const u8 {
            while (self.index < self.items.len) {
                const h = self.items[self.index];
                self.index += 1;
                if (std.ascii.eqlIgnoreCase(h.name, self.name)) {
                    return h.value;
                }
            }
            return null;
        }
    };

    fn reserveBuf(self: *Headers, gpa: Allocator, additional: usize) Allocator.Error!void {
        const old_ptr = self.buf.items.ptr;
        try self.buf.ensureUnusedCapacity(gpa, additional);
        // Every stored header has a non-empty name, so `list.items.len > 0` guarantees
        // `old_ptr` points to a real heap allocation whose offsets rebase cleanly.
        if (self.list.items.len > 0 and self.buf.items.ptr != old_ptr) {
            const new_base = self.buf.items.ptr;
            const old_addr = @intFromPtr(old_ptr);
            for (self.list.items) |*h| {
                const name_off = @intFromPtr(h.name.ptr) - old_addr;
                const val_off = @intFromPtr(h.value.ptr) - old_addr;
                h.name = new_base[name_off..][0..h.name.len];
                h.value = new_base[val_off..][0..h.value.len];
            }
        }
    }

    fn appendAssumeCapacityUnchecked(self: *Headers, name: []const u8, value: []const u8) void {
        const name_start = self.buf.items.len;
        self.buf.appendSliceAssumeCapacity(name);
        const val_start = self.buf.items.len;
        self.buf.appendSliceAssumeCapacity(value);
        self.list.appendAssumeCapacity(.{
            .name = self.buf.items[name_start..][0..name.len],
            .value = self.buf.items[val_start..][0..value.len],
        });
        self.live_bytes += name.len + value.len;
    }

    /// Reclaims dead bytes left by repeated `set()`/`removeAll()` mutations without
    /// allocating. Relies on live entries occupying monotonically non-decreasing offsets.
    fn maybeCompactInPlace(self: *Headers) void {
        if (self.buf.items.len <= 512 or self.buf.items.len / 2 <= self.live_bytes) return;
        const base = self.buf.items.ptr;
        var write_pos: usize = 0;
        for (self.list.items) |*h| {
            const nlen = h.name.len;
            const vlen = h.value.len;
            const name_dst = base[write_pos..][0..nlen];
            if (name_dst.ptr != h.name.ptr and nlen > 0) {
                std.mem.copyForwards(u8, name_dst, h.name);
            }
            h.name = name_dst;
            write_pos += nlen;

            const val_dst = base[write_pos..][0..vlen];
            if (val_dst.ptr != h.value.ptr and vlen > 0) {
                std.mem.copyForwards(u8, val_dst, h.value);
            }
            h.value = val_dst;
            write_pos += vlen;
        }
        self.buf.items.len = write_pos;
    }
};

/// Parses HTTP-date formats (RFC 9110 §5.6.7 & RFC 6265 §5.1.1) into Unix epoch seconds
/// (negative values represent pre-1970 timestamps down to year 1601; 2-digit years use
/// RFC 6265's fixed 70-year pivot: `>= 70 => 1900+yy`, `< 70 => 2000+yy`):
/// - IMF-fixdate: `"Sun, 06 Nov 1994 08:49:37 GMT"`
/// - Netscape / RFC 850 hyphenated: `"Sun, 06-Nov-1994 08:49:37 GMT"` / `"Sunday, 06-Nov-94 08:49:37 GMT"`
/// - ANSI C `asctime()`: `"Sun Nov  6 08:49:37 1994"`
pub fn parseHttpDate(raw: []const u8) ?i64 {
    const s = trimOws(raw);
    if (parseImfFixdate(s)) |ts| return ts;

    // Netscape / RFC 850: "<day-name>, DD-Mon-YYYY HH:MM:SS GMT" or "...-YY ..."
    if (std.mem.find(u8, s, ", ")) |comma| {
        const day_name = s[0..comma];
        if (!isValidShortDay(day_name) and !isValidLongDay(day_name)) return null;
        const rest = s[comma + 2 ..];
        if (rest.len == 24 and rest[2] == '-' and rest[6] == '-' and rest[11] == ' ' and
            rest[14] == ':' and rest[17] == ':' and rest[20] == ' ' and
            (std.ascii.eqlIgnoreCase(rest[21..24], "GMT") or std.ascii.eqlIgnoreCase(rest[21..24], "UTC")))
        {
            return buildEpoch(
                rest[0..2],
                rest[3..6],
                rest[7..11],
                rest[12..14],
                rest[15..17],
                rest[18..20],
            );
        }
        if (rest.len == 22 and rest[2] == '-' and rest[6] == '-' and rest[9] == ' ' and
            rest[12] == ':' and rest[15] == ':' and rest[18] == ' ' and
            (std.ascii.eqlIgnoreCase(rest[19..22], "GMT") or std.ascii.eqlIgnoreCase(rest[19..22], "UTC")))
        {
            const yy = parseDigits(u16, rest[7..9]) orelse return null;
            const full_year: u16 = if (yy >= 70) 1900 + yy else 2000 + yy;
            return buildEpochYear(
                rest[0..2],
                rest[3..6],
                full_year,
                rest[10..12],
                rest[13..15],
                rest[16..18],
            );
        }
    }

    // ANSI C asctime(): "Sun Nov  6 08:49:37 1994" (24 bytes)
    if (s.len == 24 and s[3] == ' ' and s[7] == ' ' and s[10] == ' ' and
        s[13] == ':' and s[16] == ':' and s[19] == ' ')
    {
        if (!isValidShortDay(s[0..3])) return null;
        const day_slice = std.mem.trimStart(u8, s[8..10], " ");
        return buildEpoch(
            day_slice,
            s[4..7],
            s[20..24],
            s[11..13],
            s[14..16],
            s[17..19],
        );
    }

    return null;
}

fn parseImfFixdate(s: []const u8) ?i64 {
    if (s.len != 29) return null;
    if (s[3] != ',' or s[4] != ' ' or s[7] != ' ' or s[11] != ' ' or
        s[16] != ' ' or s[19] != ':' or s[22] != ':' or s[25] != ' ')
    {
        return null;
    }
    if (!isValidShortDay(s[0..3])) return null;
    if (!std.mem.eql(u8, s[26..29], "GMT")) return null;
    return buildEpoch(s[5..7], s[8..11], s[12..16], s[17..19], s[20..22], s[23..25]);
}

/// Parses an RFC 9110 §10.2.3 `Retry-After` header value into delay seconds:
/// - Non-negative integer delay-seconds (e.g. `"2"`)
/// - HTTP-date (IMF-fixdate / RFC 850 / asctime) relative to `now_epoch_s`
pub fn parseRetryAfter(raw_opt: ?[]const u8, now_epoch_s: i64) ?u64 {
    const raw = raw_opt orelse return null;
    const trimmed = trimOws(raw);
    if (trimmed.len == 0) return null;

    if (parseDigits(u64, trimmed)) |secs| {
        return secs;
    }

    const target_epoch = parseHttpDate(trimmed) orelse return null;
    if (target_epoch <= now_epoch_s) return 0;
    const delta: i128 = @as(i128, target_epoch) - @as(i128, now_epoch_s);
    return std.math.cast(u64, delta) orelse std.math.maxInt(u64);
}

/// Parses `Retry-After` from `headers` using the response's `Date` header as reference
/// clock when present (tolerates client/server clock skew), falling back to `fallback_now_epoch_s`.
pub fn parseRetryAfterFromHeaders(headers: *const Headers, fallback_now_epoch_s: i64) ?u64 {
    const raw = headers.get("Retry-After") orelse return null;
    const ref_epoch: i64 = if (headers.get("Date")) |date_raw|
        parseHttpDate(date_raw) orelse fallback_now_epoch_s
    else
        fallback_now_epoch_s;
    return parseRetryAfter(raw, ref_epoch);
}

fn isValidShortDay(s: []const u8) bool {
    const days = std.StaticStringMap(void).initComptime(.{
        .{ "Mon", {} }, .{ "Tue", {} }, .{ "Wed", {} }, .{ "Thu", {} },
        .{ "Fri", {} }, .{ "Sat", {} }, .{ "Sun", {} },
    });
    return days.has(s);
}

fn isValidLongDay(s: []const u8) bool {
    const days = std.StaticStringMap(void).initComptime(.{
        .{ "Monday", {} }, .{ "Tuesday", {} },  .{ "Wednesday", {} }, .{ "Thursday", {} },
        .{ "Friday", {} }, .{ "Saturday", {} }, .{ "Sunday", {} },
    });
    return days.has(s);
}

fn buildEpoch(
    day_s: []const u8,
    mon_s: []const u8,
    year_s: []const u8,
    hour_s: []const u8,
    min_s: []const u8,
    sec_s: []const u8,
) ?i64 {
    const year = parseDigits(u16, year_s) orelse return null;
    return buildEpochYear(day_s, mon_s, year, hour_s, min_s, sec_s);
}

fn buildEpochYear(
    day_s: []const u8,
    mon_s: []const u8,
    year: u16,
    hour_s: []const u8,
    min_s: []const u8,
    sec_s: []const u8,
) ?i64 {
    const day = parseDigits(u8, day_s) orelse return null;
    const month = parseMonth(mon_s) orelse return null;
    const hour = parseDigits(u8, hour_s) orelse return null;
    const min = parseDigits(u8, min_s) orelse return null;
    const sec = parseDigits(u8, sec_s) orelse return null;

    if (year < 1601 or day < 1 or day > daysInMonth(year, month)) return null;
    if (hour > 23 or min > 59 or sec > 59) return null;

    // Howard Hinnant's civil-from-days inverse algorithm (days since 1970-01-01).
    const y: i64 = @as(i64, year) - @as(i64, @intFromBool(month <= 2));
    const era = @divFloor(y, 400);
    const yoe: u64 = @intCast(y - era * 400);
    const m: u64 = month;
    const doy = (153 * (if (m > 2) m - 3 else m + 9) + 2) / 5 + day - 1;
    const doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    const days = era * 146097 + @as(i64, @intCast(doe)) - 719468;

    return days * 86400 + @as(i64, hour) * 3600 + @as(i64, min) * 60 + @as(i64, sec);
}

fn parseMonth(mon: []const u8) ?u8 {
    const months = std.StaticStringMap(u8).initComptime(.{
        .{ "Jan", 1 }, .{ "Feb", 2 },  .{ "Mar", 3 },  .{ "Apr", 4 },
        .{ "May", 5 }, .{ "Jun", 6 },  .{ "Jul", 7 },  .{ "Aug", 8 },
        .{ "Sep", 9 }, .{ "Oct", 10 }, .{ "Nov", 11 }, .{ "Dec", 12 },
    });
    return months.get(mon);
}

fn daysInMonth(year: u16, month: u8) u8 {
    return switch (month) {
        1, 3, 5, 7, 8, 10, 12 => 31,
        4, 6, 9, 11 => 30,
        2 => if ((year % 4 == 0 and year % 100 != 0) or (year % 400 == 0)) 29 else 28,
        else => 0,
    };
}

/// Builds an owned `Basic <base64(username:password)>` credential string.
/// Rejects `:` in `username` per RFC 7617 §2 and zeroes intermediate plaintext buffers.
pub fn basicAuthValue(
    gpa: Allocator,
    username: []const u8,
    password: []const u8,
) (Allocator.Error || error{InvalidCredentials})![]u8 {
    if (std.mem.findScalar(u8, username, ':') != null) return error.InvalidCredentials;
    var stack_buf: [512]u8 = undefined;
    defer std.crypto.secureZero(u8, &stack_buf);
    var bfa: std.heap.BufferFirstAllocator = .init(&stack_buf, gpa);
    const temp_alloc = bfa.allocator();

    const raw = try temp_alloc.print("{s}:{s}", .{ username, password });
    defer {
        std.crypto.secureZero(u8, raw);
        temp_alloc.free(raw);
    }

    const enc_len = std.base64.standard.Encoder.calcSize(raw.len);
    const out = try gpa.alloc(u8, "Basic ".len + enc_len);
    @memcpy(out[0.."Basic ".len], "Basic ");
    _ = std.base64.standard.Encoder.encode(out["Basic ".len..], raw);
    return out;
}

/// Builds an owned `Bearer <token>` credential string (rejects empty or whitespace-containing tokens).
pub fn bearerAuthValue(gpa: Allocator, token: []const u8) (Allocator.Error || HeaderError)![]u8 {
    if (token.len == 0) return error.InvalidHeaderValue;
    for (token) |c| {
        if (c == ' ' or c == '\t' or !header_value_table[c]) return error.InvalidHeaderValue;
    }
    return gpa.print("Bearer {s}", .{token});
}

const normalized_uri_flags: std.Uri.Format.Flags = .{
    .scheme = true,
    .authority = true,
    .port = true,
    .path = true,
    .query = true,
};

/// Formats a parsed `std.Uri` into an owned canonical URL string (stripping `#fragment`
/// and `userinfo`, and normalizing an empty path to `/`).
pub fn formatNormalizedUri(gpa: Allocator, uri: std.Uri) Allocator.Error![]u8 {
    return gpa.print("{f}", .{uri.fmt(normalized_uri_flags)});
}

/// Normalizes `url` by stripping `#fragment` and `userinfo`, and ensuring an explicit `/` path before `?query`.
pub fn normalizeUrl(gpa: Allocator, url: []const u8) (Allocator.Error || error{InvalidUri})![]u8 {
    const uri = std.Uri.parse(url) catch return error.InvalidUri;
    if (uri.host == null) return error.InvalidUri;
    return formatNormalizedUri(gpa, uri);
}

const ScannedTarget = union(enum) {
    borrowed: []const u8,
    query_without_slash: []const u8,
};

fn scanRequestTarget(url: []const u8) error{InvalidUri}!ScannedTarget {
    const scheme_sep = std.mem.find(u8, url, "://") orelse return error.InvalidUri;
    // RFC 3986 §3.1: scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )
    if (scheme_sep == 0 or !std.ascii.isAlphabetic(url[0])) return error.InvalidUri;
    for (url[1..scheme_sep]) |c| {
        if (!(std.ascii.isAlphanumeric(c) or c == '+' or c == '-' or c == '.')) {
            return error.InvalidUri;
        }
    }
    const after_scheme = scheme_sep + 3;
    const end = std.mem.findScalarPos(u8, url, after_scheme, '#') orelse url.len;
    const no_frag = url[0..end];
    if (std.mem.findAnyPos(u8, no_frag, after_scheme, "/?")) |pos| {
        if (pos == after_scheme) return error.InvalidUri; // empty authority
        if (no_frag[pos] == '/') return .{ .borrowed = no_frag[pos..] };
        return .{ .query_without_slash = no_frag[pos..] };
    }
    if (after_scheme >= no_frag.len) return error.InvalidUri; // empty authority
    return .{ .borrowed = "/" };
}

/// Extracts the borrowed origin-form request-target (`/path?query`) from a normalized URL string.
/// Returns `error.InvalidUri` if `?query` appears before any `/` (use `extractRequestTargetAlloc`
/// or `normalizeUrl` for unnormalized URLs).
pub fn extractRequestTarget(url: []const u8) error{InvalidUri}![]const u8 {
    return switch (try scanRequestTarget(url)) {
        .borrowed => |s| s,
        .query_without_slash => error.InvalidUri,
    };
}

/// Extracts an owned origin-form request-target (`/path?query`) from any URL string,
/// prepending `/` when an unnormalized URL omits it before `?query`.
pub fn extractRequestTargetAlloc(gpa: Allocator, url: []const u8) (Allocator.Error || error{InvalidUri})![]u8 {
    return switch (try scanRequestTarget(url)) {
        .borrowed => |s| gpa.dupe(u8, s),
        .query_without_slash => |q| gpa.print("/{s}", .{q}),
    };
}

/// Resolves an absolute or relative `Location` header against `base` per RFC 3986 §5.2,
/// tolerating unescaped spaces by encoding them as `%20`.
pub fn resolveRedirectUrl(
    gpa: Allocator,
    base: std.Uri,
    location: []const u8,
) (Allocator.Error || error{ InvalidRedirectLocation, MissingHost })![]u8 {
    const trimmed = trimOws(location);
    if (trimmed.len == 0) return error.InvalidRedirectLocation;

    const space_count = std.mem.count(u8, trimmed, " ");
    const sanitized_len = trimmed.len + space_count * 2;
    const base_path_len = switch (base.path) {
        .raw, .percent_encoded => |s| s.len,
    };

    var stack_buf: [512]u8 = undefined;
    var bfa: std.heap.BufferFirstAllocator = .init(&stack_buf, gpa);
    const scratch_alloc = bfa.allocator();

    // `resolveInPlace` uses `[0..sanitized_len]` for the reference and the remainder of
    // `aux` to merge percent-encoded `base.path` (up to 3x raw len) + "/" + new path.
    const scratch = try scratch_alloc.alloc(u8, sanitized_len * 2 + base_path_len * 3 + 64);
    defer scratch_alloc.free(scratch);

    if (space_count == 0) {
        @memcpy(scratch[0..trimmed.len], trimmed);
    } else {
        var pos: usize = 0;
        for (trimmed) |c| {
            if (c == ' ') {
                @memcpy(scratch[pos..][0..3], "%20");
                pos += 3;
            } else {
                scratch[pos] = c;
                pos += 1;
            }
        }
    }

    var aux: []u8 = scratch;
    const resolved = base.resolveInPlace(sanitized_len, &aux) catch return error.InvalidRedirectLocation;
    if (resolved.host == null) return error.MissingHost;
    return formatNormalizedUri(gpa, resolved);
}

test "Method semantics and custom token validation" {
    const cases = [_]struct { m: Method, safe: bool, idem: bool, no_body: bool }{
        .{ .m = .GET, .safe = true, .idem = true, .no_body = false },
        .{ .m = .HEAD, .safe = true, .idem = true, .no_body = true },
        .{ .m = .PUT, .safe = false, .idem = true, .no_body = false },
        .{ .m = .DELETE, .safe = false, .idem = true, .no_body = false },
        .{ .m = .POST, .safe = false, .idem = false, .no_body = false },
        .{ .m = .PATCH, .safe = false, .idem = false, .no_body = false },
    };
    for (cases) |c| {
        try std.testing.expectEqual(c.safe, c.m.isSafe());
        try std.testing.expectEqual(c.idem, c.m.isIdempotent());
        try std.testing.expectEqual(c.no_body, c.m.forbidsResponseBody());
    }

    try std.testing.expect(Method.POST.eql(Method.parse("POST").?));
    try std.testing.expectEqual(@as(?Method, null), Method.parse("post"));

    const purge = Method.parseAny("PURGE").?;
    try std.testing.expect(purge.eql(.custom("PURGE")));
    try std.testing.expect(!purge.isSafe() and !purge.isIdempotent());
    try std.testing.expectEqual(@as(?Method, null), Method.parseAny("BAD METHOD"));
    try std.testing.expectEqual(@as(?Method, null), Method.parseAny("BAD\r\nX"));
}

test "parseHttpDate and parseRetryAfter handle formats, leap years, and invalid inputs" {
    const expected: i64 = 784_111_777; // 1994-11-06T08:49:37Z
    try std.testing.expectEqual(expected, parseHttpDate("Sun, 06 Nov 1994 08:49:37 GMT").?);
    try std.testing.expectEqual(expected, parseHttpDate("Sun, 06-Nov-1994 08:49:37 GMT").?);
    try std.testing.expectEqual(expected, parseHttpDate("Sunday, 06-Nov-94 08:49:37 GMT").?);
    try std.testing.expectEqual(expected, parseHttpDate("Sun Nov  6 08:49:37 1994").?);
    try std.testing.expectEqual(
        parseHttpDate("Fri, 01 Jan 2030 00:00:00 GMT").?,
        parseHttpDate("Tuesday, 01-Jan-30 00:00:00 GMT").?,
    );
    try std.testing.expect(parseHttpDate("Tue, 29 Feb 2000 00:00:00 GMT") != null);
    try std.testing.expectEqual(@as(?i64, null), parseHttpDate("Thu, 29 Feb 1900 00:00:00 GMT"));
    try std.testing.expect(parseHttpDate("Mon, 01 Jan 1601 00:00:00 GMT") != null);
    try std.testing.expectEqual(@as(?i64, null), parseHttpDate("Sat, 01 Jan 1600 00:00:00 GMT"));
    try std.testing.expect(parseHttpDate("Wed, 31 Dec 1969 23:59:59 GMT").? < 0);
    try std.testing.expectEqual(@as(?i64, null), parseHttpDate("Sun, +6 Nov 1994 08:49:37 GMT"));
    try std.testing.expectEqual(@as(?i64, null), parseHttpDate("Sun, 06 Nov 1_94 08:49:37 GMT"));
    try std.testing.expectEqual(@as(?i64, null), parseHttpDate("123, 06 Nov 1994 08:49:37 GMT"));
    try std.testing.expectEqual(@as(?i64, null), parseHttpDate("not-a-date"));

    try std.testing.expectEqual(@as(?u64, 120), parseRetryAfter(" 120 ", expected));
    try std.testing.expectEqual(@as(?u64, 0), parseRetryAfter("0", expected));
    try std.testing.expectEqual(@as(?u64, 120), parseRetryAfter("Sun, 06 Nov 1994 08:51:37 GMT", expected));
    try std.testing.expectEqual(@as(?u64, 0), parseRetryAfter("Sun, 06 Nov 1994 08:40:00 GMT", expected));
    try std.testing.expectEqual(@as(?u64, null), parseRetryAfter("-5", expected));
    try std.testing.expectEqual(@as(?u64, null), parseRetryAfter("+5", expected));
    try std.testing.expectEqual(@as(?u64, null), parseRetryAfter("garbage", expected));
}

test "Status validation, classes, and body-forbidding rules" {
    try std.testing.expectEqual(Status.ok, try statusFromInt(200));
    try std.testing.expectEqual(@as(u16, 200), statusCode(.ok));
    try std.testing.expect(statusIsSuccess(.ok) and !statusForbidsResponseBody(.ok));

    for ([_]u16{ 100, 103, 204, 304 }) |code| {
        try std.testing.expect(statusForbidsResponseBody(try statusFromInt(code)));
    }
    try std.testing.expect(!statusIsRedirect(.not_modified));
    for ([_]Status{ .moved_permanently, .found, .see_other, .temporary_redirect, .permanent_redirect }) |st| {
        try std.testing.expect(statusIsRedirect(st));
    }

    const custom = try statusFromInt(599);
    try std.testing.expectEqual(@as(u16, 599), statusCode(custom));
    try std.testing.expectEqualStrings("", statusReasonPhrase(custom));
    try std.testing.expectEqualStrings("OK", statusReasonPhrase(.ok));
    try std.testing.expectError(error.InvalidStatusCode, statusFromInt(99));
    try std.testing.expectError(error.InvalidStatusCode, statusFromInt(1000));
}

test "Origin normalization, equality, hashing, and Host formatting" {
    var buf1: [Origin.max_host_len]u8 = undefined;
    var buf2: [Origin.max_host_len]u8 = undefined;
    var buf3: [Origin.max_host_len]u8 = undefined;

    const uri1 = try std.Uri.parse("http://Example.COM:80/path");
    const uri2 = try std.Uri.parse("HTTP://example.com/other");
    const uri3 = try std.Uri.parse("https://example.com/path");

    const o1 = try Origin.fromUri(uri1, &buf1);
    const o2 = try Origin.fromUri(uri2, &buf2);
    const o3 = try Origin.fromUri(uri3, &buf3);

    // Same scheme, case-insensitive host, default port 80 => same Origin
    try std.testing.expect(o1.eql(o2));
    try std.testing.expectEqual(o1.hash(), o2.hash());

    // http vs https => different Origin (prevents pool mixup & triggers cross-origin credential strip)
    try std.testing.expect(!o1.eql(o3));

    // Host header formatting: omit default port, include non-default port
    var out_buf: [128]u8 = undefined;
    var w: Writer = .fixed(&out_buf);
    try o2.writeHostHeader(&w);
    try std.testing.expectEqualStrings("example.com", w.buffered());

    var buf4: [Origin.max_host_len]u8 = undefined;
    const o4 = try Origin.fromUri(try std.Uri.parse("http://example.com:8080/x"), &buf4);
    w = .fixed(&out_buf);
    try o4.writeHostHeader(&w);
    try std.testing.expectEqualStrings("example.com:8080", w.buffered());

    // IPv6 literal handling: stored without brackets, formatted with brackets
    var buf6: [Origin.max_host_len]u8 = undefined;
    const o6 = try Origin.fromUri(try std.Uri.parse("http://[::1]:8080/"), &buf6);
    try std.testing.expectEqualStrings("::1", o6.asNet().?.host);
    try std.testing.expect(o6.isIpv6());
    w = .fixed(&out_buf);
    try o6.writeHostHeader(&w);
    try std.testing.expectEqualStrings("[::1]:8080", w.buffered());

    // Owned copy lowercases host and frees cleanly
    var owned = try o1.dupeOwned(std.testing.allocator);
    defer owned.deinitOwned(std.testing.allocator);
    try std.testing.expectEqualStrings("example.com", owned.asNet().?.host);
    try std.testing.expect(owned.eql(o1));
}

test "Origin rejects unsupported schemes, missing hosts, and invalid hosts" {
    var buf: [Origin.max_host_len]u8 = undefined;

    try std.testing.expectError(
        error.UnsupportedScheme,
        Origin.fromUri(try std.Uri.parse("ftp://example.com/file"), &buf),
    );
    try std.testing.expectError(
        error.MissingHost,
        Origin.fromUri(try std.Uri.parse("http:///only-path"), &buf),
    );
    try std.testing.expectError(
        error.InvalidHost,
        Origin.fromUri(.{ .scheme = "http", .host = .{ .raw = "bad host" } }, &buf),
    );
    try std.testing.expectError(
        error.InvalidHost,
        Origin.fromUri(.{ .scheme = "http", .host = .{ .raw = "evil.com\r\nX: 1" } }, &buf),
    );
    try std.testing.expectError(
        error.InvalidHost,
        Origin.fromUri(.{ .scheme = "http", .host = .{ .raw = "::1" } }, &buf),
    );
    try std.testing.expectError(
        error.InvalidHost,
        Origin.fromUri(.{ .scheme = "http", .host = .{ .raw = "[example.com]" } }, &buf),
    );
    try std.testing.expectError(
        error.InvalidPort,
        Origin.fromUri(.{ .scheme = "http", .host = .{ .raw = "example.com" }, .port = 0 }, &buf),
    );
    try std.testing.expectError(
        error.InvalidHost,
        Origin.fromUri(.{ .scheme = "http+unix", .host = .{ .raw = "/tmp/a.sock" }, .port = 80 }, &buf),
    );
    try std.testing.expectError(
        error.InvalidHost,
        Origin.fromUri(.{ .scheme = "http+unix", .host = .{ .raw = "/tmp/a\x00b.sock" } }, &buf),
    );
}

test "Headers preserves multi-value order, matches case-insensitively, and blocks CRLF injection" {
    const gpa = std.testing.allocator;
    var headers: Headers = .empty;
    defer headers.deinit(gpa);

    try headers.append(gpa, "Set-Cookie", "a=1; Path=/");
    try headers.append(gpa, "Content-Type", "application/json");
    try headers.append(gpa, "set-cookie", "b=2; HttpOnly");

    // Case-insensitive first lookup
    try std.testing.expectEqualStrings("application/json", headers.get("content-type").?);
    try std.testing.expectEqualStrings("a=1; Path=/", headers.get("SET-COOKIE").?);
    try std.testing.expect(headers.has("Content-Type"));
    try std.testing.expect(!headers.has("Authorization"));

    // Multi-value iteration keeps every Set-Cookie separate and in order
    var it = headers.valueIterator("Set-Cookie");
    try std.testing.expectEqualStrings("a=1; Path=/", it.next().?);
    try std.testing.expectEqualStrings("b=2; HttpOnly", it.next().?);
    try std.testing.expectEqual(@as(?[]const u8, null), it.next());

    // set() replaces ALL existing occurrences of the same header name
    try headers.set(gpa, "Set-Cookie", "only=one");
    try std.testing.expectEqual(@as(usize, 2), headers.len());
    var it2 = headers.valueIterator("set-cookie");
    try std.testing.expectEqualStrings("only=one", it2.next().?);
    try std.testing.expectEqual(@as(?[]const u8, null), it2.next());

    // removeAll() strips all matching entries and preserves remaining order
    try std.testing.expectEqual(@as(usize, 1), headers.removeAll("CONTENT-TYPE"));
    try std.testing.expect(!headers.has("Content-Type"));
    try std.testing.expectEqual(@as(usize, 1), headers.len());

    // CRLF injection and illegal header names MUST be rejected upfront
    try std.testing.expectError(error.InvalidHeaderValue, headers.append(gpa, "X-Trace", "ok\r\nEvil: 1"));
    try std.testing.expectError(error.InvalidHeaderValue, headers.append(gpa, "X-Trace", "ok\nEvil: 1"));
    try std.testing.expectError(error.InvalidHeaderValue, headers.append(gpa, "X-Trace", "bad\x00null"));
    try std.testing.expectError(error.InvalidHeaderName, headers.append(gpa, "", "v"));
    try std.testing.expectError(error.InvalidHeaderName, headers.append(gpa, "Bad Name", "v"));
    try std.testing.expectError(error.InvalidHeaderName, headers.append(gpa, "Bad:Name", "v"));
    try std.testing.expectError(error.InvalidHeaderName, headers.append(gpa, "Bad\r\nName", "v"));
}

test "Origin http+unix decodes socket path case-sensitively and emits localhost Host" {
    var b1: [Origin.max_host_len]u8 = undefined;
    var b2: [Origin.max_host_len]u8 = undefined;

    const uri1 = try std.Uri.parse("http+unix://%2Ftmp%2FMyApp.sock/v1/ping");
    const uri2 = try std.Uri.parse("http+unix://%2Ftmp%2Fmyapp.sock/v1/ping");
    const o1 = try Origin.fromUri(uri1, &b1);
    const o2 = try Origin.fromUri(uri2, &b2);

    try std.testing.expectEqual(Scheme.http_unix, o1.scheme());
    try std.testing.expectEqualStrings("/tmp/MyApp.sock", o1.unixPath().?);
    try std.testing.expectEqual(@as(?Origin.Net, null), o1.asNet());
    try std.testing.expect(!o1.eql(o2));

    var owned = try o1.dupeOwned(std.testing.allocator);
    defer owned.deinitOwned(std.testing.allocator);
    try std.testing.expectEqualStrings("/tmp/MyApp.sock", owned.unixPath().?);
    try std.testing.expect(owned.eql(o1));
    try std.testing.expectEqual(o1.hash(), owned.hash());

    var hbuf: [32]u8 = undefined;
    var hw: Writer = .fixed(&hbuf);
    try o1.writeHostHeader(&hw);
    try std.testing.expectEqualStrings("localhost", hw.buffered());
}

test "Headers initSlice, clone, OOM-atomic set, and churn compaction" {
    const gpa = std.testing.allocator;

    // initSlice rejects mid-slice invalid headers without leaking earlier allocations.
    try std.testing.expectError(error.InvalidHeaderValue, Headers.initSlice(gpa, &.{
        .{ .name = "X-Ok", .value = "good" },
        .{ .name = "X-Bad", .value = "bad\r\nX: 1" },
    }));

    var hdrs = try Headers.initSlice(gpa, &.{
        .{ .name = "X-Keep", .value = "persistent-value" },
        .{ .name = "X-Empty", .value = "" },
    });
    defer hdrs.deinit(gpa);

    for (0..80) |_| {
        _ = hdrs.removeAll("X-Churn");
        try hdrs.append(gpa, "X-Churn", "0123456789abcdef0123456789abcdef");
    }
    // Compaction keeps backing byte buffer bounded near live_bytes instead of growing 80x.
    try std.testing.expect(hdrs.buf.items.len < 256);
    try std.testing.expectEqualStrings("persistent-value", hdrs.get("X-Keep").?);
    try std.testing.expectEqualStrings("", hdrs.get("X-Empty").?);
    try std.testing.expectEqualStrings("0123456789abcdef0123456789abcdef", hdrs.get("X-Churn").?);

    // removeAt preserves order and triggers compaction on repeated churn.
    for (0..40) |_| {
        try hdrs.append(gpa, "X-Idx", "0123456789abcdef0123456789abcdef");
        hdrs.removeAt(hdrs.len() - 1);
    }
    try std.testing.expect(hdrs.buf.items.len < 256);
    try std.testing.expectEqual(@as(usize, 3), hdrs.len());

    var cloned = try hdrs.clone(gpa);
    defer cloned.deinit(gpa);
    try std.testing.expectEqual(hdrs.len(), cloned.len());
    try std.testing.expectEqualStrings("persistent-value", cloned.get("X-Keep").?);
    try std.testing.expectEqualStrings("", cloned.get("X-Empty").?);

    // OOM during set() leaves existing entries untouched.
    var failing = std.testing.FailingAllocator.init(gpa, .{ .fail_index = 0, .resize_fail_index = 0 });
    var big_val: [8192]u8 = @splat('v');
    try std.testing.expectError(error.OutOfMemory, cloned.set(failing.allocator(), "X-Keep", &big_val));
    try std.testing.expectEqualStrings("persistent-value", cloned.get("X-Keep").?);
}

test "URL normalization, target extraction, and redirect security helpers" {
    const gpa = std.testing.allocator;

    const norm = try normalizeUrl(gpa, "http://user:pw@example.com?a=1#frag");
    defer gpa.free(norm);
    try std.testing.expectEqualStrings("http://example.com/?a=1", norm);
    try std.testing.expectError(error.InvalidUri, normalizeUrl(gpa, "not a url"));

    try std.testing.expectEqualStrings("/?a=1/b", try extractRequestTarget("http://example.com/?a=1/b"));
    try std.testing.expectEqualStrings("/", try extractRequestTarget("http://example.com"));
    try std.testing.expectError(error.InvalidUri, extractRequestTarget("http://example.com?a=1"));
    try std.testing.expectError(error.InvalidUri, extractRequestTarget("foo/bar?next=http://evil.com/p"));
    try std.testing.expectError(error.InvalidUri, extractRequestTarget("http://"));
    try std.testing.expectError(error.InvalidUri, extractRequestTarget("://"));

    const t1 = try extractRequestTargetAlloc(gpa, "http://example.com?a=1/b#frag");
    defer gpa.free(t1);
    try std.testing.expectEqualStrings("/?a=1/b", t1);

    const base_uri = try std.Uri.parse("https://example.com/v1/items");
    const proto_rel = try resolveRedirectUrl(gpa, base_uri, "//cdn.example.com/a/../b?q=1#frag");
    defer gpa.free(proto_rel);
    try std.testing.expectEqualStrings("https://cdn.example.com/b?q=1", proto_rel);

    const long_seg: [300]u8 = @splat('a');
    const long_rel = try gpa.print("sub/{s} end", .{&long_seg});
    defer gpa.free(long_rel);
    const resolved = try resolveRedirectUrl(gpa, base_uri, long_rel);
    defer gpa.free(resolved);
    try std.testing.expect(std.mem.startsWith(u8, resolved, "https://example.com/v1/sub/aaa"));
    try std.testing.expect(std.mem.endsWith(u8, resolved, "%20end"));

    try validateRedirectOrigin(.initNet(.https, "a.example", 443), .initNet(.https, "b.example", 443));
    try validateRedirectOrigin(.initUnix("/a.sock"), .initUnix("/b.sock"));
    try std.testing.expectError(
        error.UnixSocketRedirectBlocked,
        validateRedirectOrigin(.initNet(.http, "a.example", 80), .initUnix("/var/run/docker.sock")),
    );

    var hdrs = try Headers.initSlice(gpa, &.{
        .{ .name = "Authorization", .value = "Bearer tok" },
        .{ .name = "Cookie", .value = "sid=1" },
        .{ .name = "Proxy-Authorization", .value = "Basic abc" },
        .{ .name = "Host", .value = "a.example" },
        .{ .name = "Accept", .value = "application/json" },
    });
    defer hdrs.deinit(gpa);
    stripCrossOriginSensitiveHeaders(&hdrs);
    try std.testing.expectEqual(@as(usize, 1), hdrs.len());
    try std.testing.expectEqualStrings("application/json", hdrs.get("Accept").?);

    // Origin.validate rejects invalid manual origins.
    try (Origin.initNet(.http, "example.com", 80)).validate();
    try std.testing.expectError(error.InvalidPort, (Origin.initNet(.http, "example.com", 0)).validate());
    try std.testing.expectError(error.MissingHost, (Origin.initUnix("")).validate());
    try std.testing.expectError(error.InvalidHost, (Origin.initUnix("/tmp/a\x00b")).validate());
}

test "Auth helpers, HTTP-date edge cases, and parseRetryAfterFromHeaders" {
    const gpa = std.testing.allocator;

    const basic = try basicAuthValue(gpa, "aladdin", "opensesame");
    defer gpa.free(basic);
    try std.testing.expectEqualStrings("Basic YWxhZGRpbjpvcGVuc2VzYW1l", basic);

    const long_pw: [600]u8 = @splat('x');
    const long_basic = try basicAuthValue(gpa, "u", &long_pw);
    defer gpa.free(long_basic);
    try std.testing.expect(std.mem.startsWith(u8, long_basic, "Basic "));

    try std.testing.expectError(error.InvalidCredentials, basicAuthValue(gpa, "bad:user", "pw"));
    try std.testing.expectError(error.InvalidHeaderValue, bearerAuthValue(gpa, ""));
    try std.testing.expectError(error.InvalidHeaderValue, bearerAuthValue(gpa, "tok with space"));
    try std.testing.expectError(error.InvalidHeaderValue, bearerAuthValue(gpa, "tok\r\nEvil: 1"));

    // RFC 9110 §5.6.7 rejects second > 59; RFC 850 2-digit pivot splits at 69/70.
    try std.testing.expectEqual(@as(?i64, null), parseHttpDate("Sun, 06 Nov 1994 08:49:60 GMT"));
    try std.testing.expectEqual(@as(?i64, 0), parseHttpDate("Thursday, 01-Jan-70 00:00:00 GMT"));
    try std.testing.expect(parseHttpDate("Tuesday, 01-Jan-69 00:00:00 GMT").? > 3_000_000_000);

    var hdrs: Headers = .empty;
    defer hdrs.deinit(gpa);
    try hdrs.append(gpa, "Date", "Sun, 06 Nov 1994 08:49:30 GMT");
    try hdrs.append(gpa, "Retry-After", "Sun, 06 Nov 1994 08:49:37 GMT");
    try std.testing.expectEqual(@as(?u64, 7), parseRetryAfterFromHeaders(&hdrs, 9_999_999_999));
}
