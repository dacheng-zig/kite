//! Proxy configuration, environment parsing, `NO_PROXY` matching, and tunnel handshakes.
//!
//! Supports:
//! - HTTP forward / `CONNECT` proxies (`http://`)
//! - HTTPS TLS-to-proxy (`https://`, incl. double-TLS `CONNECT` tunnels)
//! - SOCKS5 / SOCKS5h (`socks5://` local DNS, `socks5h://` remote DNS, RFC 1928 + RFC 1929)

const std = @import("std");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

const zio = @import("zio");
const http = @import("http.zig");
const h1 = @import("h1.zig");
const tls_config = @import("tls_config.zig");

pub const TlsConfig = tls_config.TlsConfig;

/// Proxy configuration for HTTP/HTTPS forward & CONNECT proxies and SOCKS5/SOCKS5h tunnels.
pub const ProxyConfig = struct {
    pub const Socks5Auth = struct {
        username: []const u8,
        password: []const u8 = "",
    };

    pub const Protocol = union(enum) {
        /// Plain HTTP forward / `CONNECT` proxy (`http://`).
        http: struct {
            authorization: ?[]const u8 = null,
        },
        /// TLS-to-proxy HTTPS forward / `CONNECT` proxy (`https://`).
        https: struct {
            authorization: ?[]const u8 = null,
            /// Optional TLS configuration for the proxy itself (`null` reuses the request's TLS config).
            tls: ?TlsConfig = null,
        },
        /// RFC 1928 SOCKS5 proxy (`resolve_remote = true` corresponds to `socks5h://`).
        socks5: struct {
            resolve_remote: bool = true,
            auth: ?Socks5Auth = null,
        },

        pub fn defaultPort(self: Protocol) u16 {
            return switch (self) {
                .http => 80,
                .https => 443,
                .socks5 => 1080,
            };
        }

        pub fn isSocks5(self: Protocol) bool {
            return self == .socks5;
        }

        pub fn authorization(self: Protocol) ?[]const u8 {
            return switch (self) {
                .http => |h| h.authorization,
                .https => |h| h.authorization,
                .socks5 => null,
            };
        }
    };

    /// Proxy hostname or IP literal (IPv6 literals must omit `[` / `]`).
    host: []const u8,
    port: u16,
    protocol: Protocol = .{ .http = .{} },
    /// Bypass rules (see `matchesNoProxy` for supported formats).
    no_proxy: []const []const u8 = &.{},

    /// Heap-owned proxy configuration returned by `parse()` or `fromEnv()`.
    /// `deinit()` is idempotent.
    pub const Owned = struct {
        pub const OwnedSocks5Auth = struct {
            username: []u8,
            password: []u8,
        };

        pub const OwnedProtocol = union(enum) {
            http: struct {
                authorization: ?[]u8 = null,
            },
            https: struct {
                authorization: ?[]u8 = null,
                tls: ?TlsConfig = null,
            },
            socks5: struct {
                resolve_remote: bool = true,
                auth: ?OwnedSocks5Auth = null,
            },
        };

        host: []u8 = &.{},
        port: u16 = 0,
        protocol: OwnedProtocol = .{ .http = .{} },
        no_proxy_entries: [][]u8 = &.{},

        pub fn config(self: *const Owned) ProxyConfig {
            return .{
                .host = self.host,
                .port = self.port,
                .protocol = switch (self.protocol) {
                    .http => |h| .{ .http = .{ .authorization = h.authorization } },
                    .https => |h| .{ .https = .{ .authorization = h.authorization, .tls = h.tls } },
                    .socks5 => |s| .{ .socks5 = .{
                        .resolve_remote = s.resolve_remote,
                        .auth = if (s.auth) |a| .{ .username = a.username, .password = a.password } else null,
                    } },
                },
                .no_proxy = self.no_proxy_entries,
            };
        }

        pub fn deinit(self: *Owned, gpa: Allocator) void {
            if (self.host.len > 0) gpa.free(self.host);
            switch (self.protocol) {
                .http => |h| if (h.authorization) |a| {
                    std.crypto.secureZero(u8, a);
                    gpa.free(a);
                },
                .https => |h| if (h.authorization) |a| {
                    std.crypto.secureZero(u8, a);
                    gpa.free(a);
                },
                .socks5 => |s| if (s.auth) |a| {
                    std.crypto.secureZero(u8, a.username);
                    gpa.free(a.username);
                    std.crypto.secureZero(u8, a.password);
                    gpa.free(a.password);
                },
            }
            freeNoProxyList(gpa, self.no_proxy_entries);
            self.* = .{};
        }
    };

    /// Scheme-aware proxy routing table (`http_proxy`, `https_proxy`, fallback `proxy`, `no_proxy`).
    pub const Rules = struct {
        proxy: ?ProxyConfig = null,
        http_proxy: ?ProxyConfig = null,
        https_proxy: ?ProxyConfig = null,
        no_proxy: []const []const u8 = &.{},
    };

    /// Resolves the effective proxy for `target_origin`.
    /// Unix socket origins always return `null`.
    pub fn resolve(target_origin: http.Origin, rules: Rules) ?ProxyConfig {
        const net = target_origin.asNet() orelse return null;

        const chosen: ProxyConfig = switch (net.scheme) {
            .http => rules.http_proxy orelse rules.proxy orelse return null,
            .https => rules.https_proxy orelse rules.proxy orelse return null,
        };

        if (matchesNoProxy(rules.no_proxy, target_origin)) return null;
        if (chosen.bypasses(target_origin)) return null;
        return chosen;
    }

    const ParsedScheme = enum {
        http,
        https,
        socks5,
        socks5h,

        fn defaultPort(self: ParsedScheme) u16 {
            return switch (self) {
                .http => 80,
                .https => 443,
                .socks5, .socks5h => 1080,
            };
        }

        fn parse(raw: []const u8) error{UnsupportedProxyScheme}!ParsedScheme {
            if (std.ascii.eqlIgnoreCase(raw, "http")) return .http;
            if (std.ascii.eqlIgnoreCase(raw, "https")) return .https;
            if (std.ascii.eqlIgnoreCase(raw, "socks5")) return .socks5;
            if (std.ascii.eqlIgnoreCase(raw, "socks5h")) return .socks5h;
            return error.UnsupportedProxyScheme;
        }
    };

    /// Parses a proxy URL (`http://`, `https://`, `socks5://`, `socks5h://`, or bare `host:port`).
    /// Percent-decodes URL credentials into `Proxy-Authorization` (HTTP/HTTPS) or RFC 1929 auth (SOCKS5).
    pub fn parse(gpa: Allocator, raw_url: []const u8) !Owned {
        const trimmed = http.trimOws(raw_url);
        if (trimmed.len == 0) return error.MissingHost;

        var url_stack: [512]u8 = undefined;
        defer std.crypto.secureZero(u8, &url_stack);
        var url_bfa: std.heap.BufferFirstAllocator = .init(&url_stack, gpa);
        const url_alloc = url_bfa.allocator();
        var prefixed: ?[]u8 = null;
        defer if (prefixed) |p| {
            std.crypto.secureZero(u8, p);
            url_alloc.free(p);
        };

        const parse_str = if (std.mem.find(u8, trimmed, "://") == null) blk: {
            prefixed = try url_alloc.print("http://{s}", .{trimmed});
            break :blk prefixed.?;
        } else trimmed;

        const uri = try std.Uri.parse(parse_str);
        const proxy_scheme = try ParsedScheme.parse(uri.scheme);
        const host_comp = uri.host orelse return error.MissingHost;
        var hbuf: [http.Origin.max_host_len]u8 = undefined;
        const raw_host = host_comp.toRaw(&hbuf) catch return error.HostTooLong;
        const stripped_host = if (raw_host.len >= 2 and raw_host[0] == '[' and raw_host[raw_host.len - 1] == ']')
            raw_host[1 .. raw_host.len - 1]
        else
            raw_host;
        if (stripped_host.len == 0) return error.MissingHost;
        http.validateUriHost(raw_host) catch |err| switch (err) {
            error.MissingHost => return error.MissingHost,
            error.HostTooLong => return error.HostTooLong,
            error.InvalidHost => return error.InvalidHost,
            error.UnsupportedScheme, error.InvalidPort => return error.InvalidHost,
        };

        const proxy_port = uri.port orelse proxy_scheme.defaultPort();
        if (proxy_port == 0) return error.InvalidPort;

        const host_owned = try gpa.alloc(u8, stripped_host.len);
        errdefer gpa.free(host_owned);
        for (stripped_host, 0..) |c, i| host_owned[i] = std.ascii.toLower(c);

        const has_creds = uri.user != null or uri.password != null;
        var user_decoded: ?[]u8 = null;
        defer if (user_decoded) |u| {
            std.crypto.secureZero(u8, u);
            gpa.free(u);
        };
        var pass_decoded: ?[]u8 = null;
        defer if (pass_decoded) |p| {
            std.crypto.secureZero(u8, p);
            gpa.free(p);
        };

        const user: []const u8 = if (uri.user) |uc| blk: {
            const raw_len = componentLen(uc);
            const buf = try gpa.alloc(u8, raw_len);
            user_decoded = buf;
            break :blk try uc.toRaw(buf);
        } else "";
        const pass: []const u8 = if (uri.password) |pc| blk: {
            const raw_len = componentLen(pc);
            const buf = try gpa.alloc(u8, raw_len);
            pass_decoded = buf;
            break :blk try pc.toRaw(buf);
        } else "";

        const protocol: Owned.OwnedProtocol = switch (proxy_scheme) {
            .http => .{ .http = .{
                .authorization = if (has_creds) try http.basicAuthValue(gpa, user, pass) else null,
            } },
            .https => .{ .https = .{
                .authorization = if (has_creds) try http.basicAuthValue(gpa, user, pass) else null,
                .tls = null,
            } },
            .socks5, .socks5h => blk: {
                const auth: ?Owned.OwnedSocks5Auth = if (has_creds) auth_blk: {
                    if (user.len > 255 or pass.len > 255) return error.InvalidProxyCredentials;
                    const u_owned = try gpa.dupe(u8, user);
                    errdefer {
                        std.crypto.secureZero(u8, u_owned);
                        gpa.free(u_owned);
                    }
                    const p_owned = try gpa.dupe(u8, pass);
                    break :auth_blk .{ .username = u_owned, .password = p_owned };
                } else null;
                break :blk .{ .socks5 = .{
                    .resolve_remote = proxy_scheme == .socks5h,
                    .auth = auth,
                } };
            },
        };

        return .{
            .host = host_owned,
            .port = proxy_port,
            .protocol = protocol,
            .no_proxy_entries = &.{},
        };
    }

    fn componentLen(c: std.Uri.Component) usize {
        return switch (c) {
            .raw => |s| s.len,
            .percent_encoded => |s| s.len,
        };
    }

    /// Splits a comma-separated `NO_PROXY` string into heap-owned trimmed entries.
    pub fn parseNoProxyList(gpa: Allocator, raw: []const u8) Allocator.Error![][]u8 {
        var list: std.ArrayList([]u8) = .empty;
        errdefer {
            for (list.items) |e| gpa.free(e);
            list.deinit(gpa);
        }
        var it = std.mem.splitScalar(u8, raw, ',');
        while (it.next()) |raw_entry| {
            const entry = std.mem.trim(u8, raw_entry, " \t\r\n");
            if (entry.len == 0) continue;
            try list.append(gpa, try gpa.dupe(u8, entry));
        }
        return list.toOwnedSlice(gpa);
    }

    /// Frees a slice allocated by `parseNoProxyList()` or `noProxyFromEnv()`.
    pub fn freeNoProxyList(gpa: Allocator, list: [][]u8) void {
        for (list) |e| gpa.free(e);
        if (list.len > 0) gpa.free(list);
    }

    /// Parses `no_proxy` / `NO_PROXY` from `env_map` (prefers non-empty lowercase `no_proxy`).
    pub fn noProxyFromEnv(gpa: Allocator, env_map: *const std.process.Environ.Map) Allocator.Error![][]u8 {
        const raw = getNonEmptyEnv(env_map, &.{ "no_proxy", "NO_PROXY" }) orelse return &.{};
        return parseNoProxyList(gpa, raw);
    }

    /// Parses the scheme-specific proxy environment variable without attaching `no_proxy`.
    /// Prefers non-empty lowercase variables over uppercase; blank/whitespace-only values
    /// are treated as unset and fall through to uppercase or `all_proxy` / `ALL_PROXY`.
    pub fn fromEnvNoBypass(
        gpa: Allocator,
        env_map: *const std.process.Environ.Map,
        scheme: http.Scheme,
    ) !?Owned {
        const raw_url = switch (scheme) {
            .https => getNonEmptyEnv(env_map, &.{ "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY" }),
            .http => getNonEmptyEnv(env_map, &.{ "http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY" }),
            .http_unix => return null,
        } orelse return null;

        return try parse(gpa, raw_url);
    }

    /// Parses scheme-specific proxy + `no_proxy`/`NO_PROXY` environment variables from `env_map`.
    pub fn fromEnv(
        gpa: Allocator,
        env_map: *const std.process.Environ.Map,
        scheme: http.Scheme,
    ) !?Owned {
        var owned = (try fromEnvNoBypass(gpa, env_map, scheme)) orelse return null;
        errdefer owned.deinit(gpa);

        owned.no_proxy_entries = try noProxyFromEnv(gpa, env_map);
        return owned;
    }

    /// Returns true if `target_origin` matches any rule in `rules`.
    ///
    /// Supported rule formats (matching `curl` / Go `httpproxy` conventions):
    /// - `*` (matches all hosts)
    /// - `example.com` or `.example.com` (matches `example.com` AND all subdomains)
    /// - `*.example.com` (matches subdomains only, not apex `example.com`)
    /// - `host:port`, `[ipv6]:port`, canonical IPv4/IPv6 literals, and IPv4/IPv6 CIDRs
    /// - FQDN trailing dots are normalized; Unix socket origins always bypass proxies.
    pub fn matchesNoProxy(rules: []const []const u8, target_origin: http.Origin) bool {
        const net = target_origin.asNet() orelse return true;
        if (rules.len == 0) return false;

        const target_host = std.mem.trimEnd(u8, net.host, ".");
        if (target_host.len == 0) return false;

        const target_ip: ?zio.net.IpAddress = zio.net.IpAddress.parseIp(target_host, 0) catch null;

        for (rules) |raw_rule| {
            const rule = std.mem.trim(u8, raw_rule, " \t\r\n");
            if (rule.len == 0) continue;
            if (std.mem.eql(u8, rule, "*")) return true;

            var rule_host = rule;
            var rule_port: ?u16 = null;
            var cidr_prefix: ?u8 = null;
            var bracketed = false;

            if (rule[0] == '[') {
                const end_bracket = std.mem.findScalar(u8, rule, ']') orelse continue;
                rule_host = rule[1..end_bracket];
                bracketed = true;
                const rest = rule[end_bracket + 1 ..];
                if (rest.len > 0) {
                    if (rest[0] == ':') {
                        rule_port = http.parseDigits(u16, rest[1..]) orelse continue;
                    } else if (rest[0] == '/') {
                        cidr_prefix = http.parseDigits(u8, rest[1..]) orelse continue;
                    } else {
                        continue;
                    }
                }
            } else if (std.mem.findScalar(u8, rule, '/')) |slash| {
                rule_host = rule[0..slash];
                cidr_prefix = http.parseDigits(u8, rule[slash + 1 ..]) orelse continue;
            } else if (std.mem.findScalarLast(u8, rule, ':')) |colon| {
                if (std.mem.findScalar(u8, rule[0..colon], ':') == null) {
                    rule_host = rule[0..colon];
                    rule_port = http.parseDigits(u16, rule[colon + 1 ..]) orelse continue;
                }
            }

            if (rule_port) |p| {
                if (p != net.port) continue;
            }

            if (cidr_prefix) |prefix| {
                const t_ip = target_ip orelse continue;
                const net_ip = zio.net.IpAddress.parseIp(rule_host, 0) catch continue;
                if (ipMatchesCidr(t_ip, net_ip, prefix)) return true;
                continue;
            }

            if (zio.net.IpAddress.parseIp(rule_host, 0)) |rule_ip| {
                if (target_ip) |t_ip| {
                    if (ipEqual(t_ip, rule_ip)) return true;
                }
                continue;
            } else |_| {
                // Bracketed syntax is valid only for IP literals (`[ipv6]`).
                if (bracketed) continue;
            }

            // Never suffix-match literal IP targets against hostname rules.
            if (target_ip != null) continue;

            const normalized_rule = std.mem.trimEnd(u8, rule_host, ".");
            if (normalized_rule.len == 0) continue;

            if (std.mem.startsWith(u8, normalized_rule, "*.")) {
                const suffix = normalized_rule[2..];
                if (suffix.len > 0 and hasSubdomainSuffix(target_host, suffix)) return true;
                continue;
            }

            const suffix = if (normalized_rule[0] == '.') normalized_rule[1..] else normalized_rule;
            if (suffix.len == 0) continue;
            if (std.ascii.eqlIgnoreCase(target_host, suffix) or hasSubdomainSuffix(target_host, suffix)) {
                return true;
            }
        }
        return false;
    }

    pub fn bypasses(self: ProxyConfig, target_origin: http.Origin) bool {
        return matchesNoProxy(self.no_proxy, target_origin);
    }

    fn hasSubdomainSuffix(host_name: []const u8, suffix: []const u8) bool {
        if (host_name.len <= suffix.len) return false;
        const prefix_len = host_name.len - suffix.len;
        return host_name[prefix_len - 1] == '.' and
            std.ascii.eqlIgnoreCase(host_name[prefix_len..], suffix);
    }

    fn getNonEmptyEnv(env_map: *const std.process.Environ.Map, names: []const []const u8) ?[]const u8 {
        for (names) |name| {
            const raw = env_map.get(name) orelse continue;
            const trimmed = std.mem.trim(u8, raw, " \t\r\n");
            if (trimmed.len > 0) return trimmed;
        }
        return null;
    }

    fn ipEqual(a: zio.net.IpAddress, b: zio.net.IpAddress) bool {
        const fam = a.getFamily();
        if (fam != b.getFamily()) return false;
        return switch (fam) {
            .ipv4 => a.in.addr == b.in.addr,
            .ipv6 => std.mem.eql(u8, &a.in6.addr, &b.in6.addr),
        };
    }

    fn ipMatchesCidr(target: zio.net.IpAddress, net: zio.net.IpAddress, prefix: u8) bool {
        const fam = target.getFamily();
        if (fam != net.getFamily()) return false;
        return switch (fam) {
            .ipv4 => {
                if (prefix > 32) return false;
                if (prefix == 0) return true;
                const t_bytes: [4]u8 = @bitCast(target.in.addr);
                const n_bytes: [4]u8 = @bitCast(net.in.addr);
                const t = std.mem.readInt(u32, &t_bytes, .big);
                const n = std.mem.readInt(u32, &n_bytes, .big);
                const shift: u5 = @intCast(32 - prefix);
                const mask: u32 = (~@as(u32, 0)) << shift;
                return (t & mask) == (n & mask);
            },
            .ipv6 => {
                if (prefix > 128) return false;
                if (prefix == 0) return true;
                const t = std.mem.readInt(u128, &target.in6.addr, .big);
                const n = std.mem.readInt(u128, &net.in6.addr, .big);
                const shift: u7 = @intCast(128 - prefix);
                const mask: u128 = (~@as(u128, 0)) << shift;
                return (t & mask) == (n & mask);
            },
        };
    }
};

/// Sends RFC 9110 §9.3.6 `CONNECT host:port HTTP/1.1` over `r`/`w` and verifies a `2xx` response.
/// Leaves `error.ReadFailed`/`error.WriteFailed` for the caller to unwrap via the underlying transport.
pub fn establishConnectTunnel(
    gpa: Allocator,
    r: *Reader,
    w: *Writer,
    target_origin: http.Origin,
    proxy: ProxyConfig,
) !void {
    const net = target_origin.asNet() orelse return error.UnsupportedScheme;
    if (net.host.len > http.Origin.max_host_len) return error.HostTooLong;
    var authority_buf: [http.Origin.max_host_len + 16]u8 = undefined;
    var aw: Writer = .fixed(&authority_buf);
    if (target_origin.isIpv6()) {
        try aw.print("[{s}]:{d}", .{ net.host, net.port });
    } else {
        try aw.print("{s}:{d}", .{ net.host, net.port });
    }
    const authority = aw.buffered();

    var hdrs: [2]http.Header = undefined;
    var hdr_len: usize = 0;
    hdrs[hdr_len] = .{ .name = "Host", .value = authority };
    hdr_len += 1;
    if (proxy.protocol.authorization()) |auth| {
        hdrs[hdr_len] = .{ .name = "Proxy-Authorization", .value = auth };
        hdr_len += 1;
    }

    try h1.writeRequestHead(w, .{
        .method = .CONNECT,
        .origin = target_origin,
        .target = authority,
        .headers = hdrs[0..hdr_len],
    });
    try w.flush();

    var head = try h1.readResponseHead(gpa, r, .CONNECT, .{});
    defer head.deinit(gpa);

    if (head.status == .proxy_auth_required) return error.ProxyAuthRequired;
    if (!http.statusIsSuccess(head.status)) return error.ProxyConnectFailed;
}

/// Destination address payload for RFC 1928 SOCKS5 `CONNECT`.
pub const Socks5Destination = union(enum) {
    ip: zio.net.IpAddress,
    domain: []const u8,
};

/// Performs RFC 1928 SOCKS5 (and optional RFC 1929 username/password) handshake over `r`/`w`.
/// Leaves `error.ReadFailed`/`error.WriteFailed` for the caller to unwrap via the underlying transport.
pub fn establishSocks5Tunnel(
    r: *Reader,
    w: *Writer,
    dest: Socks5Destination,
    dest_port: u16,
    auth_opt: ?ProxyConfig.Socks5Auth,
) !void {
    if (auth_opt) |auth| {
        if (auth.username.len > 255 or auth.password.len > 255) return error.InvalidProxyCredentials;
        try w.writeAll(&.{ 0x05, 0x02, 0x00, 0x02 });
    } else {
        try w.writeAll(&.{ 0x05, 0x01, 0x00 });
    }
    try w.flush();

    var method_resp: [2]u8 = undefined;
    try readExactProxy(r, &method_resp);
    if (method_resp[0] != 0x05) return error.ProxyConnectFailed;

    switch (method_resp[1]) {
        0x00 => {},
        0x02 => {
            const auth = auth_opt orelse return error.ProxyAuthRequired;
            var auth_buf: [2 + 255 + 1 + 255]u8 = undefined;
            defer std.crypto.secureZero(u8, &auth_buf);
            auth_buf[0] = 0x01;
            auth_buf[1] = @intCast(auth.username.len);
            @memcpy(auth_buf[2..][0..auth.username.len], auth.username);
            const pass_off = 2 + auth.username.len;
            auth_buf[pass_off] = @intCast(auth.password.len);
            @memcpy(auth_buf[pass_off + 1 ..][0..auth.password.len], auth.password);
            const total_len = pass_off + 1 + auth.password.len;

            try w.writeAll(auth_buf[0..total_len]);
            try w.flush();

            var auth_resp: [2]u8 = undefined;
            try readExactProxy(r, &auth_resp);
            if (auth_resp[0] != 0x01 or auth_resp[1] != 0x00) {
                return error.ProxyAuthRequired;
            }
        },
        0xFF => return error.ProxyAuthRequired,
        else => return error.ProxyConnectFailed,
    }

    var req_buf: [4 + 1 + 255 + 2]u8 = undefined;
    req_buf[0] = 0x05;
    req_buf[1] = 0x01; // CONNECT
    req_buf[2] = 0x00; // RSV
    var req_len: usize = 3;

    switch (dest) {
        .ip => |ip_addr| {
            req_len = encodeSocks5Ip(&req_buf, req_len, ip_addr);
        },
        .domain => |domain| {
            if (domain.len == 0) return error.MissingHost;
            if (domain.len > 255) return error.HostTooLong;
            req_buf[req_len] = 0x03;
            req_buf[req_len + 1] = @intCast(domain.len);
            @memcpy(req_buf[req_len + 2 ..][0..domain.len], domain);
            req_len += 2 + domain.len;
        },
    }

    std.mem.writeInt(u16, req_buf[req_len..][0..2], dest_port, .big);
    req_len += 2;

    try w.writeAll(req_buf[0..req_len]);
    try w.flush();

    var rep_hdr: [4]u8 = undefined;
    try readExactProxy(r, &rep_hdr);
    if (rep_hdr[0] != 0x05 or rep_hdr[1] != 0x00) return error.ProxyConnectFailed;

    const skip_len: usize = switch (rep_hdr[3]) {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => blk: {
            var dlen: [1]u8 = undefined;
            try readExactProxy(r, &dlen);
            break :blk @as(usize, dlen[0]) + 2;
        },
        else => return error.ProxyConnectFailed,
    };
    var discard_buf: [258]u8 = undefined;
    try readExactProxy(r, discard_buf[0..skip_len]);
}

fn encodeSocks5Ip(buf: []u8, offset: usize, ip_addr: zio.net.IpAddress) usize {
    switch (ip_addr.getFamily()) {
        .ipv4 => {
            buf[offset] = 0x01;
            const bytes: [4]u8 = @bitCast(ip_addr.in.addr);
            @memcpy(buf[offset + 1 ..][0..4], &bytes);
            return offset + 5;
        },
        .ipv6 => {
            buf[offset] = 0x04;
            @memcpy(buf[offset + 1 ..][0..16], &ip_addr.in6.addr);
            return offset + 17;
        },
    }
}

fn readExactProxy(r: *Reader, dest: []u8) error{ ProxyConnectFailed, ReadFailed }!void {
    r.readSliceAll(dest) catch |err| switch (err) {
        error.EndOfStream => return error.ProxyConnectFailed,
        error.ReadFailed => return error.ReadFailed,
    };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "ProxyConfig.parse handles bare host, IPv6, long credentials, schemes, and invalid inputs" {
    const gpa = std.testing.allocator;

    var bare = try ProxyConfig.parse(gpa, " 127.0.0.1:9988 ");
    defer bare.deinit(gpa);
    try std.testing.expect(bare.config().protocol == .http);
    try std.testing.expectEqualStrings("127.0.0.1", bare.config().host);
    try std.testing.expectEqual(@as(u16, 9988), bare.config().port);

    // Idempotent deinit on Owned.
    bare.deinit(gpa);
    bare.deinit(gpa);

    var v6 = try ProxyConfig.parse(gpa, "[::1]:8080");
    defer v6.deinit(gpa);
    try std.testing.expectEqualStrings("::1", v6.config().host);
    try std.testing.expectEqual(@as(u16, 8080), v6.config().port);

    var cred = try ProxyConfig.parse(gpa, "http://user%40corp:p%3Ass@PROXY.LOCAL:3128/");
    defer cred.deinit(gpa);
    try std.testing.expectEqualStrings("proxy.local", cred.config().host);
    try std.testing.expectEqualStrings("Basic dXNlckBjb3JwOnA6c3M=", cred.config().protocol.authorization().?);

    // Long (>256 byte) HTTP proxy OAuth/JWT token succeeds without fixed-buffer failure.
    const long_pass: [320]u8 = @splat('t');
    const long_url = try gpa.print("http://jwt-user:{s}@proxy.local:3128", .{&long_pass});
    defer gpa.free(long_url);
    var long_cred = try ProxyConfig.parse(gpa, long_url);
    defer long_cred.deinit(gpa);
    try std.testing.expect(long_cred.config().protocol.authorization() != null);

    var pass_only = try ProxyConfig.parse(gpa, "http://:secret@proxy.local:3128");
    defer pass_only.deinit(gpa);
    try std.testing.expectEqualStrings("Basic OnNlY3JldA==", pass_only.config().protocol.authorization().?);

    var https_proxy = try ProxyConfig.parse(gpa, "https://bob:pw@secure-proxy.corp");
    defer https_proxy.deinit(gpa);
    https_proxy.protocol.https.tls = .no_verification;
    try std.testing.expect(https_proxy.config().protocol == .https);
    try std.testing.expectEqual(@as(u16, 443), https_proxy.config().port);
    try std.testing.expect(https_proxy.config().protocol.authorization() != null);
    try std.testing.expect(https_proxy.config().protocol.https.tls != null);

    var socks_proxy = try ProxyConfig.parse(gpa, "socks5h://alice:secret@socks.internal");
    defer socks_proxy.deinit(gpa);
    try std.testing.expect(socks_proxy.config().protocol == .socks5);
    try std.testing.expect(socks_proxy.config().protocol.socks5.resolve_remote);
    try std.testing.expectEqual(@as(u16, 1080), socks_proxy.config().port);
    try std.testing.expectEqual(@as(?[]const u8, null), socks_proxy.config().protocol.authorization());
    try std.testing.expectEqualStrings("alice", socks_proxy.config().protocol.socks5.auth.?.username);
    try std.testing.expectEqualStrings("secret", socks_proxy.config().protocol.socks5.auth.?.password);

    try std.testing.expectError(error.MissingHost, ProxyConfig.parse(gpa, "   "));
    try std.testing.expectError(error.InvalidPort, ProxyConfig.parse(gpa, "http://proxy.local:0"));
    try std.testing.expectError(error.UnsupportedProxyScheme, ProxyConfig.parse(gpa, "ftp://proxy.local:21"));
}

test "ProxyConfig.fromEnv precedence, NO_PROXY matching, and scheme-aware resolve" {
    const gpa = std.testing.allocator;

    {
        var env_map: std.process.Environ.Map = .init(gpa);
        defer env_map.deinit();
        try env_map.put("HTTP_PROXY", "http://upper-http:8080");
        try env_map.put("http_proxy", "http://lower-http:8081");
        try env_map.put("HTTPS_PROXY", "   ");
        try env_map.put("all_proxy", "socks5h://fallback-all:1080");
        try env_map.put("no_proxy", "   ");
        try env_map.put("NO_PROXY", "localhost, 127.0.0.0/8");

        var http_owned = (try ProxyConfig.fromEnv(gpa, &env_map, .http)).?;
        defer http_owned.deinit(gpa);
        try std.testing.expectEqualStrings("lower-http", http_owned.config().host);
        try std.testing.expectEqual(@as(u16, 8081), http_owned.config().port);
        try std.testing.expect(http_owned.config().bypasses(.initNet(.http, "127.0.0.42", 80)));

        var https_owned = (try ProxyConfig.fromEnv(gpa, &env_map, .https)).?;
        defer https_owned.deinit(gpa);
        try std.testing.expect(https_owned.config().protocol == .socks5);
        try std.testing.expect(https_owned.config().protocol.socks5.resolve_remote);
        try std.testing.expectEqualStrings("fallback-all", https_owned.config().host);
    }

    {
        var env_map: std.process.Environ.Map = .init(gpa);
        defer env_map.deinit();
        try env_map.put("HTTP_PROXY", "http://127.0.0.1:9988");

        try std.testing.expectEqual(@as(?ProxyConfig.Owned, null), try ProxyConfig.fromEnv(gpa, &env_map, .https));
        var http_owned = (try ProxyConfig.fromEnv(gpa, &env_map, .http)).?;
        defer http_owned.deinit(gpa);
        try std.testing.expectEqual(@as(u16, 9988), http_owned.config().port);
    }

    const rules = &[_][]const u8{
        "127.0.0.0/8",
        "192.168.1.0/24",
        "fe80::/10",
        "[::1]:8080",
        "10.0.0.1:9000",
        "::2",
        "*.corp.local",
        ".internal.corp",
        "example.com.",
        "10.0.0.0/33",
        "[not-an-ip]:80",
        "badport.local:+80",
    };

    try std.testing.expect(ProxyConfig.matchesNoProxy(rules, .initNet(.http, "127.0.0.1", 80)));
    try std.testing.expect(ProxyConfig.matchesNoProxy(rules, .initNet(.https, "127.255.255.1", 443)));
    try std.testing.expect(!ProxyConfig.matchesNoProxy(rules, .initNet(.http, "128.0.0.1", 80)));
    try std.testing.expect(ProxyConfig.matchesNoProxy(rules, .initNet(.http, "192.168.1.42", 80)));
    try std.testing.expect(!ProxyConfig.matchesNoProxy(rules, .initNet(.http, "192.168.2.42", 80)));

    try std.testing.expect(ProxyConfig.matchesNoProxy(rules, .initNet(.http, "fe80::1", 80)));
    try std.testing.expect(ProxyConfig.matchesNoProxy(rules, .initNet(.http, "febf::1234", 80)));
    try std.testing.expect(!ProxyConfig.matchesNoProxy(rules, .initNet(.http, "fec0::1", 80)));
    try std.testing.expect(ProxyConfig.matchesNoProxy(rules, .initNet(.http, "0:0:0:0:0:0:0:1", 8080)));
    try std.testing.expect(!ProxyConfig.matchesNoProxy(rules, .initNet(.http, "::1", 80)));
    try std.testing.expect(ProxyConfig.matchesNoProxy(rules, .initNet(.http, "0:0:0:0:0:0:0:2", 9999)));

    try std.testing.expect(ProxyConfig.matchesNoProxy(rules, .initNet(.https, "api.corp.local", 443)));
    try std.testing.expect(ProxyConfig.matchesNoProxy(rules, .initNet(.https, "a.b.corp.local.", 443)));
    try std.testing.expect(!ProxyConfig.matchesNoProxy(rules, .initNet(.https, "corp.local", 443)));
    try std.testing.expect(!ProxyConfig.matchesNoProxy(rules, .initNet(.https, "notcorp.local", 443)));
    try std.testing.expect(ProxyConfig.matchesNoProxy(rules, .initNet(.https, "api.internal.corp", 443)));
    try std.testing.expect(ProxyConfig.matchesNoProxy(rules, .initNet(.http, "internal.corp", 80)));
    try std.testing.expect(!ProxyConfig.matchesNoProxy(rules, .initNet(.http, "notinternal.corp", 80)));
    try std.testing.expect(ProxyConfig.matchesNoProxy(rules, .initNet(.http, "10.0.0.1", 9000)));
    try std.testing.expect(ProxyConfig.matchesNoProxy(rules, .initNet(.https, "example.com", 443)));
    try std.testing.expect(ProxyConfig.matchesNoProxy(rules, .initNet(.https, "sub.example.com.", 443)));
    try std.testing.expect(!ProxyConfig.matchesNoProxy(rules, .initNet(.http, "10.0.0.1", 80)));
    try std.testing.expect(!ProxyConfig.matchesNoProxy(rules, .initNet(.http, "not-an-ip", 80)));
    try std.testing.expect(!ProxyConfig.matchesNoProxy(rules, .initNet(.http, "badport.local", 80)));
    try std.testing.expect(ProxyConfig.matchesNoProxy(&.{"*"}, .initNet(.http, "anything.example", 80)));
    try std.testing.expect(ProxyConfig.matchesNoProxy(&.{"0.0.0.0/0"}, .initNet(.http, "8.8.8.8", 80)));
    try std.testing.expect(!ProxyConfig.matchesNoProxy(&.{"0.0.0.0/0"}, .initNet(.http, "2001:db8::1", 80)));
    try std.testing.expect(ProxyConfig.matchesNoProxy(&.{"::/0"}, .initNet(.http, "2001:db8::1", 80)));

    const p_http: ProxyConfig = .{ .host = "http-proxy", .port = 8080 };
    const p_https: ProxyConfig = .{ .host = "https-proxy", .port = 8443 };
    const p_all: ProxyConfig = .{
        .host = "all-proxy",
        .port = 1080,
        .protocol = .{ .socks5 = .{ .resolve_remote = true } },
    };

    try std.testing.expectEqualStrings("http-proxy", ProxyConfig.resolve(.initNet(.http, "example.com", 80), .{
        .proxy = p_all,
        .http_proxy = p_http,
        .https_proxy = p_https,
        .no_proxy = &.{"*.bypass.local"},
    }).?.host);
    try std.testing.expectEqualStrings("https-proxy", ProxyConfig.resolve(.initNet(.https, "example.com", 443), .{
        .proxy = p_all,
        .http_proxy = p_http,
        .https_proxy = p_https,
        .no_proxy = &.{"*.bypass.local"},
    }).?.host);
    try std.testing.expectEqualStrings("all-proxy", ProxyConfig.resolve(.initNet(.https, "example.com", 443), .{
        .proxy = p_all,
        .http_proxy = p_http,
    }).?.host);
    try std.testing.expectEqual(@as(?ProxyConfig, null), ProxyConfig.resolve(.initNet(.https, "svc.bypass.local", 443), .{
        .https_proxy = p_https,
        .no_proxy = &.{"*.bypass.local"},
    }));
}

test "establishConnectTunnel and establishSocks5Tunnel protocol handshakes (in-memory)" {
    const gpa = std.testing.allocator;

    // 1. HTTP CONNECT success (IPv6 authority-form + Proxy-Authorization) and 407 rejection.
    {
        var out_buf: [512]u8 = undefined;
        var w = Writer.fixed(&out_buf);
        var r = Reader.fixed("HTTP/1.1 200 Connection Established\r\n\r\n");
        try establishConnectTunnel(gpa, &r, &w, .initNet(.https, "::1", 443), .{
            .host = "proxy.local",
            .port = 8080,
            .protocol = .{ .http = .{ .authorization = "Basic dXNlcjpwdw==" } },
        });
        try std.testing.expect(std.mem.startsWith(u8, w.buffered(), "CONNECT [::1]:443 HTTP/1.1\r\n"));
        try std.testing.expect(std.mem.find(u8, w.buffered(), "Proxy-Authorization: Basic dXNlcjpwdw==\r\n") != null);

        var r407 = Reader.fixed("HTTP/1.1 407 Proxy Auth Required\r\n\r\n");
        var w2 = Writer.fixed(&out_buf);
        try std.testing.expectError(
            error.ProxyAuthRequired,
            establishConnectTunnel(gpa, &r407, &w2, .initNet(.https, "example.com", 443), .{
                .host = "proxy.local",
                .port = 8080,
            }),
        );

        const huge_host: [http.Origin.max_host_len + 1]u8 = @splat('a');
        var w3 = Writer.fixed(&out_buf);
        var r3 = Reader.fixed("");
        try std.testing.expectError(
            error.HostTooLong,
            establishConnectTunnel(gpa, &r3, &w3, .initNet(.https, &huge_host, 443), .{
                .host = "proxy.local",
                .port = 8080,
            }),
        );
    }

    // 2. SOCKS5 domain ATYP=0x03 reply parsing, auth failure, and empty domain rejection.
    {
        var out_buf: [512]u8 = undefined;
        var w = Writer.fixed(&out_buf);
        // Server accepts method 0x02, auth OK (01 00), CONNECT reply with ATYP=0x03 ("ok", port 80).
        const wire_ok = [_]u8{ 0x05, 0x02, 0x01, 0x00, 0x05, 0x00, 0x00, 0x03, 0x02, 'o', 'k', 0x00, 0x50 };
        var r = Reader.fixed(&wire_ok);
        try establishSocks5Tunnel(&r, &w, .{ .domain = "api.internal" }, 443, .{
            .username = "u",
            .password = "p",
        });

        var w_empty = Writer.fixed(&out_buf);
        var r_empty = Reader.fixed(&.{ 0x05, 0x00 });
        try std.testing.expectError(
            error.MissingHost,
            establishSocks5Tunnel(&r_empty, &w_empty, .{ .domain = "" }, 443, null),
        );

        var w_auth = Writer.fixed(&out_buf);
        var r_auth = Reader.fixed(&.{ 0x05, 0xFF });
        try std.testing.expectError(
            error.ProxyAuthRequired,
            establishSocks5Tunnel(&r_auth, &w_auth, .{ .domain = "a.test" }, 443, null),
        );
    }
}
