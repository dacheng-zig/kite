//! TLS configuration and coroutine-safe CA trust store backed by `dacheng-zig/tls`.

const std = @import("std");
const Allocator = std.mem.Allocator;
const tls = @import("tls");
const zio = @import("zio");

pub const CertKeyPair = tls.CertKeyPair;
pub const KeyLog = tls.KeyLog;
pub const Alert = tls.Alert;
pub const HandshakeInfo = tls.HandshakeInfo;

/// Coroutine-safe CA trust store shared across HTTPS connections in a `Client` or `Pool`.
///
/// Uses `zio.Mutex` so lazy system-root loading yields cleanly on the event loop.
/// Custom CAs added before the first `.system` handshake are preserved when OS roots
/// load lazily. Do not mutate (`loadSystem` / `addCerts*`) concurrently with active
/// TLS handshakes that hold a `trustStore()` pointer.
pub const CaStore = struct {
    mutex: zio.Mutex = .init,
    store: tls.TrustStore = .empty,
    system_loaded: bool = false,
    has_certs: bool = false,
    // Saved only while `!system_loaded` so calling `addCertsFromPem`/`addCertsFromFile`
    // before the first lazy `ensureSystemLoaded()` never silently wipes custom CAs.
    pending_pems: std.ArrayList([]u8) = .empty,

    pub const init: CaStore = .{};

    pub fn deinit(self: *CaStore, gpa: Allocator) void {
        self.clearPending(gpa);
        self.store.deinit(gpa);
        self.* = .init;
    }

    fn clearPending(self: *CaStore, gpa: Allocator) void {
        for (self.pending_pems.items) |b| gpa.free(b);
        self.pending_pems.deinit(gpa);
        self.pending_pems = .empty;
    }

    /// Loads OS root certificates once on first use, preserving any custom CAs added
    /// beforehand. No-op after `loadSystem()` or a previous `ensureSystemLoaded()` call.
    pub fn ensureSystemLoaded(self: *CaStore, gpa: Allocator, io: std.Io) !void {
        try self.mutex.lock();
        defer self.mutex.unlock();
        if (self.system_loaded) return;

        var fresh = try tls.TrustStore.fromSystem(gpa, io);
        errdefer fresh.deinit(gpa);

        if (self.pending_pems.items.len > 0) {
            const now = std.Io.Clock.real.now(io);
            for (self.pending_pems.items) |pem| {
                try fresh.addPem(gpa, pem, now);
            }
        }

        self.store.deinit(gpa);
        self.store = fresh;
        self.system_loaded = true;
        self.has_certs = true;
        self.clearPending(gpa);
    }

    /// Scans OS root certificates immediately, replacing any previously loaded certs.
    pub fn loadSystem(self: *CaStore, gpa: Allocator, io: std.Io) !void {
        try self.mutex.lock();
        defer self.mutex.unlock();

        var fresh = try tls.TrustStore.fromSystem(gpa, io);
        errdefer fresh.deinit(gpa);
        self.store.deinit(gpa);
        self.store = fresh;
        self.system_loaded = true;
        self.has_certs = true;
        self.clearPending(gpa);
    }

    /// Appends one or more PEM-encoded X.509 certificates from memory.
    /// Atomic on malformed input: if any certificate is invalid, the store is unmodified.
    pub fn addCertsFromPem(self: *CaStore, gpa: Allocator, io: std.Io, pem_bytes: []const u8) !void {
        const now = std.Io.Clock.real.now(io);

        // Validate the full PEM bundle before mutating `self.store` so a bad later
        // certificate never leaves earlier ones half-committed.
        var staging: tls.TrustStore = .empty;
        var staging_owned = true;
        errdefer if (staging_owned) staging.deinit(gpa);
        try staging.addPem(gpa, pem_bytes, now);

        try self.mutex.lock();
        defer self.mutex.unlock();

        var appended_pending = false;
        if (!self.system_loaded) {
            const pem_copy = try gpa.dupe(u8, pem_bytes);
            errdefer gpa.free(pem_copy);
            try self.pending_pems.append(gpa, pem_copy);
            appended_pending = true;
        }
        errdefer if (appended_pending) {
            gpa.free(self.pending_pems.pop().?);
        };

        if (!self.has_certs) {
            self.store = staging;
            staging_owned = false;
            self.has_certs = true;
            return;
        }
        staging.deinit(gpa);
        staging_owned = false;
        try self.store.addPem(gpa, pem_bytes, now);
    }

    /// Reads PEM-encoded CA certificates once from an absolute file path and appends them.
    /// Atomic on malformed input and immune to post-load file deletion/rotation.
    pub fn addCertsFromFile(self: *CaStore, gpa: Allocator, io: std.Io, abs_file_path: []const u8) !void {
        const pem_bytes = try std.Io.Dir.cwd().readFileAlloc(io, abs_file_path, gpa, .limited(16 * 1024 * 1024));
        defer gpa.free(pem_bytes);
        try self.addCertsFromPem(gpa, io, pem_bytes);
    }

    /// Returns a read-only pointer to the underlying `tls.TrustStore`.
    pub fn trustStore(self: *const CaStore) *const tls.TrustStore {
        return &self.store;
    }
};

/// Client TLS configuration passed to `Connection`, `Pool`, `Client`, and `ws`.
pub const TlsConfig = struct {
    pub const Verification = union(enum) {
        /// Verify certificate chain and hostname against lazily-loaded OS root CAs.
        system: *CaStore,
        /// Verify certificate chain and hostname against a caller-populated `CaStore`
        /// (never scans OS root certificates).
        custom_ca: *CaStore,
        /// Verify certificate chain against `CaStore` without hostname matching
        /// (useful for pinned private CAs or IP endpoints without IP SANs).
        verify_ca: *CaStore,
        /// Verify hostname and self-signature without a CA chain (dev/test only).
        self_signed,
        /// Disable all certificate and hostname verification (dev/test only).
        no_verification,
    };

    verification: Verification,
    /// Optional client certificate + ECDSA/Ed25519 private key for mTLS.
    auth: ?*const CertKeyPair = null,
    /// Optional ALPN protocol list in preference order (e.g. `&.{ "http/1.1" }`).
    alpn_protocols: []const []const u8 = &.{},
    /// Require peer `close_notify` before EOF. Defaults to `false` because many
    /// real-world HTTP/1.1 servers close TCP directly after framing ends.
    strict_close_notify: bool = false,
    /// Optional NSS Key Log writer (`SSLKEYLOGFILE`) for Wireshark decryption.
    key_log: ?KeyLog = null,
    /// Optional sink populated with the peer/local TLS alert on handshake failure.
    /// Avoid setting this on a shared `Pool.Config.tls` used by concurrent handshakes.
    alert_out: ?*Alert = null,

    pub fn system(store: *CaStore) TlsConfig {
        return .{ .verification = .{ .system = store } };
    }

    pub fn customCa(store: *CaStore) TlsConfig {
        return .{ .verification = .{ .custom_ca = store } };
    }

    pub fn verifyCa(store: *CaStore) TlsConfig {
        return .{ .verification = .{ .verify_ca = store } };
    }

    pub const self_signed: TlsConfig = .{ .verification = .self_signed };
    pub const no_verification: TlsConfig = .{ .verification = .no_verification };

    /// Resolves this `TlsConfig` into a `tls.ClientConfig` for `host`, lazily loading
    /// system root CAs if `.system` is selected.
    pub fn toClientConfig(self: TlsConfig, gpa: Allocator, io: std.Io, host: []const u8) !tls.ClientConfig {
        const verification: tls.Verification = switch (self.verification) {
            .system => |store| blk: {
                try store.ensureSystemLoaded(gpa, io);
                break :blk .{ .verify_identity = store.trustStore() };
            },
            .custom_ca => |store| .{ .verify_identity = store.trustStore() },
            .verify_ca => |store| .{ .verify_ca = store.trustStore() },
            .self_signed => .self_signed,
            .no_verification => .insecure_skip_verify,
        };

        return .{
            .host = host,
            .verification = verification,
            .auth = self.auth,
            .alpn_protocols = self.alpn_protocols,
            .io = io,
            .strict_close_notify = self.strict_close_notify,
            .key_log = self.key_log,
            .alert_out = self.alert_out,
        };
    }
};

const MockServer = @import("testing/MockServer.zig");
const tls_fixtures = @import("testing/tls_fixtures.zig");

test "CaStore.addCertsFromPem rolls back atomically on malformed input and OOM without double-free" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    var store: CaStore = .init;
    defer store.deinit(gpa);

    const bad_der = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    try std.testing.expect(std.meta.isError(store.addCertsFromPem(gpa, rt.io(), bad_der)));
    try std.testing.expect(!store.has_certs);

    const partial_bad = tls_fixtures.ca_crt ++ "\n" ++ bad_der;
    try std.testing.expect(std.meta.isError(store.addCertsFromPem(gpa, rt.io(), partial_bad)));
    try std.testing.expect(!store.has_certs);

    try store.addCertsFromPem(gpa, rt.io(), tls_fixtures.ca_crt);
    try std.testing.expect(store.has_certs);
    try std.testing.expect(!store.system_loaded);

    // Malformed append onto a non-empty store rolls back cleanly.
    try std.testing.expect(std.meta.isError(store.addCertsFromPem(gpa, rt.io(), partial_bad)));

    // OOM after staging deinit on a non-empty store must not double-free `staging`.
    var fail_idx: usize = 0;
    while (fail_idx < 12) : (fail_idx += 1) {
        var fa = std.testing.FailingAllocator.init(gpa, .{ .fail_index = fail_idx });
        _ = store.addCertsFromPem(fa.allocator(), rt.io(), tls_fixtures.ca_crt) catch |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            continue;
        };
        break;
    }
}

test "CaStore preserves custom CA across lazy ensureSystemLoaded (verified by real TLS handshake)" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const Handler = struct {
        fn run(_: ?*anyopaque, ts: *MockServer.TlsStream) void {
            var buf: [2]u8 = undefined;
            ts.reader().readSliceAll(&buf) catch return;
            ts.writer().writeAll("ok") catch return;
            ts.flush() catch return;
        }
    };

    var srv_cert = try CertKeyPair.fromPem(gpa, tls_fixtures.server_crt, tls_fixtures.server_key);
    defer srv_cert.deinit(gpa);

    var srv: MockServer = undefined;
    try srv.startTls(gpa, .{
        .identity = .{ .static = &srv_cert },
        .io = rt.io(),
    }, null, Handler.run);
    defer srv.stop();

    var store: CaStore = .init;
    defer store.deinit(gpa);
    try store.addCertsFromPem(gpa, rt.io(), tls_fixtures.ca_crt);
    try store.ensureSystemLoaded(gpa, rt.io());

    // Real TLS handshake proves the custom test CA survived `ensureSystemLoaded()`.
    const addr = try zio.net.IpAddress.parseIp4("127.0.0.1", srv.port());
    const stream = try addr.connect(.{});
    defer stream.close();
    var rbuf: [tls.input_buffer_len]u8 = undefined;
    var wbuf: [tls.output_buffer_len]u8 = undefined;
    var sr = stream.reader(&rbuf);
    var sw = stream.writer(&wbuf);

    const cfg = try TlsConfig.system(&store).toClientConfig(gpa, rt.io(), "localhost");
    var client_conn = try tls.client(&sr.interface, &sw.interface, cfg);
    defer client_conn.deinit();

    var app_rbuf: [64]u8 = undefined;
    var app_wbuf: [64]u8 = undefined;
    var tr = client_conn.reader(&app_rbuf);
    var tw = client_conn.writer(&app_wbuf);
    try tw.interface.writeAll("hi");
    try tw.interface.flush();
    try sw.interface.flush();

    var reply: [2]u8 = undefined;
    try tr.interface.readSliceAll(&reply);
    try std.testing.expectEqualStrings("ok", &reply);
}
