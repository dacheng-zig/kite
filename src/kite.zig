//! Kite — an async HTTP/1.1, SSE, and WebSocket client library for Zig 0.17 powered by zio and dacheng-zig/tls.

const std = @import("std");

pub const version = @import("kite_build_options").version;

// Core modules
pub const http = @import("http.zig");
pub const h1 = @import("h1.zig");
pub const tls_config = @import("tls_config.zig");
pub const proxy = @import("proxy.zig");
pub const Connection = @import("Connection.zig");
pub const Transport = @import("Transport.zig");
pub const Pool = @import("Pool.zig");
pub const Client = @import("Client.zig");
pub const CookieJar = @import("CookieJar.zig");
pub const multipart = @import("multipart.zig");
pub const sse = @import("sse.zig");
pub const ws = @import("ws.zig");

// Transport middlewares
pub const RetryTransport = @import("RetryTransport.zig");
pub const CacheTransport = @import("CacheTransport.zig");
pub const CircuitBreakerTransport = @import("CircuitBreakerTransport.zig");

// Common top-level aliases
pub const Method = http.Method;
pub const Status = http.Status;
pub const statusCode = http.statusCode;
pub const Version = http.Version;
pub const Scheme = http.Scheme;
pub const NetScheme = http.NetScheme;
pub const Origin = http.Origin;
pub const Header = http.Header;
pub const Headers = http.Headers;
pub const RequestBody = Transport.RequestBody;

pub const CaStore = tls_config.CaStore;
pub const TlsConfig = tls_config.TlsConfig;
pub const CertKeyPair = tls_config.CertKeyPair;
pub const KeyLog = tls_config.KeyLog;
pub const Alert = tls_config.Alert;
pub const HandshakeInfo = tls_config.HandshakeInfo;

pub const ProxyConfig = proxy.ProxyConfig;
pub const AddressFilter = Connection.AddressFilter;
pub const Trace = Transport.Trace;
pub const ExchangeMetrics = Transport.ExchangeMetrics;
pub const RetryBudget = RetryTransport.RetryBudget;
pub const CookieEntry = CookieJar.CookieEntry;
pub const PublicSuffixHook = CookieJar.PublicSuffixHook;

pub const CheckRedirect = Client.CheckRedirect;
pub const RedirectDecision = Client.RedirectDecision;
pub const RedirectInfo = Client.RedirectInfo;
pub const RequestOptions = Client.RequestOptions;
pub const Response = Client.Response;
pub const PendingRequest = Client.PendingRequest;
pub const StreamResponse = Client.StreamResponse;

// Test helpers
pub const testing = struct {
    pub const MockTransport = @import("testing/MockTransport.zig");
    pub const MockServer = @import("testing/MockServer.zig");
    pub const tls_fixtures = @import("testing/tls_fixtures.zig");
};

test {
    std.testing.refAllDecls(@This());
    std.testing.refAllDecls(testing);
    // Internal helper modules kept private from the public package root.
    _ = @import("Decompressor.zig");
    _ = @import("cache_policy.zig");
}
