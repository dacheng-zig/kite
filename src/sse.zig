//! Server-Sent Events (`text/event-stream`, WHATWG HTML Living Standard §9.2) client.
//!
//! Provides two composable layers:
//! - `sse.Reader`: pure Sans-IO incremental parser operating on any `*std.Io.Reader`
//!   with zero socket/zio dependencies, full BOM / CRLF / CR / LF / chunk-split
//!   support, and bounded `max_line_bytes` / `max_event_bytes` OOM caps.
//! - `sse.Stream`: high-level `kite.Client` session supporting GET and POST+body
//!   (e.g. LLM token streams & MCP Streamable HTTP), `Content-Type` validation,
//!   `204 No Content` termination, and optional `Last-Event-ID` / `retry:` auto-reconnect.

const std = @import("std");
const Allocator = std.mem.Allocator;
const IoReader = std.Io.Reader;
const IoWriter = std.Io.Writer;

const zio = @import("zio");
const http = @import("http.zig");
const Client = @import("Client.zig");

const utf8_bom = [3]u8{ 0xEF, 0xBB, 0xBF };
const transient_drain_limit: usize = 4 * 1024;

/// Read-only view of one dispatched SSE event.
///
/// Slices borrow internal buffers owned by `sse.Reader` / `sse.Stream` and remain
/// valid until the next `next()` call or `deinit()`. Call `dupe()` to retain an
/// event across iterations.
pub const Event = struct {
    /// Event type (`"message"` when the stream omitted an `event:` field).
    event: []const u8,
    /// Dispatched data payload (multi-line `data:` values joined with `'\n'`,
    /// trailing newline stripped per WHATWG §9.2.6).
    data: []const u8,
    /// Snapshot of the stream's committed `last_event_id` (empty if unset or cleared).
    id: []const u8,
    /// Server-supplied reconnection time in milliseconds if a valid `retry:` field
    /// was observed on or before this event.
    retry_ms: ?u64,

    pub fn dupe(self: Event, gpa: Allocator) Allocator.Error!OwnedEvent {
        const ev_copy = try gpa.dupe(u8, self.event);
        errdefer gpa.free(ev_copy);
        const data_copy = try gpa.dupe(u8, self.data);
        errdefer gpa.free(data_copy);
        const id_copy = try gpa.dupe(u8, self.id);
        return .{
            .gpa = gpa,
            .event = ev_copy,
            .data = data_copy,
            .id = id_copy,
            .retry_ms = self.retry_ms,
        };
    }
};

/// Heap-owned copy of an `Event` returned by `Event.dupe()`.
pub const OwnedEvent = struct {
    gpa: Allocator,
    event: []u8,
    data: []u8,
    id: []u8,
    retry_ms: ?u64,

    pub fn deinit(self: *OwnedEvent) void {
        self.gpa.free(self.event);
        self.gpa.free(self.data);
        self.gpa.free(self.id);
        self.* = undefined;
    }
};

/// Sans-IO incremental SSE parser implementing WHATWG HTML Living Standard §9.2.6.
///
/// Zero socket and zero zio dependencies; works over any `*std.Io.Reader`
/// including arbitrary 1-byte chunk splits.
pub const Reader = struct {
    pub const Options = struct {
        /// Hard cap on any single SSE line (guards against unbounded lines without EOL).
        max_line_bytes: usize = 256 * 1024,
        /// Hard cap on accumulated `data:` payload bytes for a single dispatched event.
        max_event_bytes: usize = 4 * 1024 * 1024,
        /// Initial committed `last_event_id` value (empty by default).
        initial_last_event_id: []const u8 = "",
        /// Initial reconnection delay in milliseconds before any server `retry:` field.
        default_retry_ms: u64 = 3000,
    };

    pub const Error = error{
        LineTooLong,
        EventTooLarge,
        ReadFailed,
        OutOfMemory,
    };

    gpa: Allocator,
    input: ?*IoReader,
    opts: Options,

    line_buf: std.ArrayList(u8) = .empty,
    data_buf: std.ArrayList(u8) = .empty,
    event_buf: std.ArrayList(u8) = .empty,
    /// Draft `id:` buffer staged during the current event block and committed to
    /// `last_event_id_buf` only upon blank-line dispatch (WHATWG §9.2.6).
    pending_id_buf: std.ArrayList(u8) = .empty,
    has_pending_id: bool = false,
    last_event_id_buf: std.ArrayList(u8) = .empty,

    has_data: bool = false,
    retry_ms: u64,
    has_server_retry: bool = false,

    /// Stream-start BOM state: 0..2 while matching leading `0xEF 0xBB 0xBF`, 3 once done.
    bom_state: u8 = 0,
    /// True if the previous byte ended a line with `'\r'` so an immediately following `'\n'`
    /// must be swallowed as part of the same CRLF line ending.
    pending_cr: bool = false,
    /// Set on returning an event so the next `next()` clears the previous event's buffers.
    needs_dispatch_clear: bool = false,

    pub fn init(gpa: Allocator, input: *IoReader, opts: Options) Allocator.Error!Reader {
        var r = try initDetached(gpa, opts);
        r.input = input;
        return r;
    }

    /// Initializes a parser without a bound input reader (feed via `nextFrom(input)`).
    pub fn initDetached(gpa: Allocator, opts: Options) Allocator.Error!Reader {
        var r: Reader = .{
            .gpa = gpa,
            .input = null,
            .opts = opts,
            .retry_ms = opts.default_retry_ms,
        };
        errdefer r.deinit();
        if (opts.initial_last_event_id.len > 0) {
            try r.last_event_id_buf.appendSlice(gpa, opts.initial_last_event_id);
        }
        return r;
    }

    pub fn deinit(self: *Reader) void {
        self.line_buf.deinit(self.gpa);
        self.data_buf.deinit(self.gpa);
        self.event_buf.deinit(self.gpa);
        self.pending_id_buf.deinit(self.gpa);
        self.last_event_id_buf.deinit(self.gpa);
        self.* = undefined;
    }

    /// Discards any partial line/event draft for a fresh stream connection while
    /// preserving committed `last_event_id` and `retry_ms`.
    pub fn resetStreamState(self: *Reader) void {
        self.line_buf.clearRetainingCapacity();
        self.data_buf.clearRetainingCapacity();
        self.event_buf.clearRetainingCapacity();
        self.pending_id_buf.clearRetainingCapacity();
        self.has_pending_id = false;
        self.has_data = false;
        self.bom_state = 0;
        self.pending_cr = false;
        self.needs_dispatch_clear = false;
    }

    /// Rebinds the parser to `new_input` and resets per-stream framing state.
    pub fn resetInput(self: *Reader, new_input: *IoReader) void {
        self.input = new_input;
        self.resetStreamState();
    }

    pub fn lastEventId(self: *const Reader) []const u8 {
        return self.last_event_id_buf.items;
    }

    pub fn retryMs(self: *const Reader) u64 {
        return self.retry_ms;
    }

    /// Reads and parses from the bound `input` reader until the next complete SSE event
    /// is dispatched by an empty line, or returns `null` at clean EOF.
    /// Precondition: initialized with `init()` or bound via `resetInput()` (not detached).
    pub fn next(self: *Reader) Error!?Event {
        return self.nextFrom(self.input.?);
    }

    /// Reads and parses from an explicit `input` reader until the next complete SSE event
    /// is dispatched by an empty line, or returns `null` at clean EOF.
    ///
    /// Per WHATWG §9.2.6, any trailing undispatched data or `id:` draft at EOF without
    /// a terminating blank line is discarded.
    pub fn nextFrom(self: *Reader, input: *IoReader) Error!?Event {
        if (self.needs_dispatch_clear) {
            self.data_buf.clearRetainingCapacity();
            self.event_buf.clearRetainingCapacity();
            self.has_data = false;
            self.needs_dispatch_clear = false;
        }

        while (true) {
            // Fast path: once BOM & any split-CRLF state are settled, scan the buffered
            // slice in bulk with `std.mem.findAny` instead of byte-by-byte reads.
            if (self.bom_state == utf8_bom.len and !self.pending_cr) {
                const avail = input.peekGreedy(1) catch |err| switch (err) {
                    error.EndOfStream => return self.finishAtEof(),
                    error.ReadFailed => return error.ReadFailed,
                };
                if (std.mem.findAny(u8, avail, "\r\n")) |idx| {
                    if (idx > 0) try self.appendLineSlice(avail[0..idx]);
                    const eol = avail[idx];
                    if (eol == '\r') {
                        if (idx + 1 < avail.len and avail[idx + 1] == '\n') {
                            input.toss(idx + 2);
                        } else {
                            input.toss(idx + 1);
                            self.pending_cr = true;
                        }
                    } else {
                        input.toss(idx + 1);
                    }
                    if (try self.processLine()) |ev| {
                        self.needs_dispatch_clear = true;
                        return ev;
                    }
                    continue;
                } else {
                    try self.appendLineSlice(avail);
                    input.toss(avail.len);
                    continue;
                }
            }

            const b = input.takeByte() catch |err| switch (err) {
                error.EndOfStream => return self.finishAtEof(),
                error.ReadFailed => return error.ReadFailed,
            };

            // Strip at most one leading UTF-8 BOM (0xEF 0xBB 0xBF) at stream start.
            if (self.bom_state < utf8_bom.len) {
                if (b == utf8_bom[self.bom_state]) {
                    self.bom_state += 1;
                    continue;
                }
                const matched = self.bom_state;
                self.bom_state = utf8_bom.len;
                if (matched > 0) {
                    try self.appendLineSlice(utf8_bom[0..matched]);
                }
            }

            if (self.pending_cr) {
                self.pending_cr = false;
                if (b == '\n') continue;
            }

            if (b == '\r' or b == '\n') {
                if (b == '\r') self.pending_cr = true;
                if (try self.processLine()) |ev| {
                    self.needs_dispatch_clear = true;
                    return ev;
                }
                continue;
            }

            try self.appendLineByte(b);
        }
    }

    fn finishAtEof(self: *Reader) ?Event {
        // Discard any partial line or undispatched event/id draft per WHATWG §9.2.6.
        self.line_buf.clearRetainingCapacity();
        self.data_buf.clearRetainingCapacity();
        self.event_buf.clearRetainingCapacity();
        self.pending_id_buf.clearRetainingCapacity();
        self.has_pending_id = false;
        self.has_data = false;
        return null;
    }

    fn appendLineByte(self: *Reader, b: u8) Error!void {
        if (self.line_buf.items.len >= self.opts.max_line_bytes) return error.LineTooLong;
        try self.line_buf.append(self.gpa, b);
    }

    fn appendLineSlice(self: *Reader, bytes: []const u8) Error!void {
        if (bytes.len > self.opts.max_line_bytes -| self.line_buf.items.len) return error.LineTooLong;
        try self.line_buf.appendSlice(self.gpa, bytes);
    }

    fn processLine(self: *Reader) Error!?Event {
        const line = self.line_buf.items;
        defer self.line_buf.clearRetainingCapacity();

        // Empty line: WHATWG §9.2.6 commits staged `id:` to `lastEventId` BEFORE checking
        // whether `data` is empty (allows id-only heartbeats to advance resume cursors).
        if (line.len == 0) {
            if (self.has_pending_id) {
                // Ensure capacity before clearing so OOM never wipes the committed `last_event_id`.
                try self.last_event_id_buf.ensureTotalCapacity(self.gpa, self.pending_id_buf.items.len);
                self.last_event_id_buf.clearRetainingCapacity();
                self.last_event_id_buf.appendSliceAssumeCapacity(self.pending_id_buf.items);
                self.pending_id_buf.clearRetainingCapacity();
                self.has_pending_id = false;
            }
            if (!self.has_data) {
                self.event_buf.clearRetainingCapacity();
                return null;
            }
            // Remove the single trailing '\n' appended by the last `data:` field.
            if (self.data_buf.items.len > 0 and self.data_buf.items[self.data_buf.items.len - 1] == '\n') {
                self.data_buf.items.len -= 1;
            }
            const ev_type = if (self.event_buf.items.len > 0) self.event_buf.items else "message";
            return .{
                .event = ev_type,
                .data = self.data_buf.items,
                .id = self.last_event_id_buf.items,
                .retry_ms = if (self.has_server_retry) self.retry_ms else null,
            };
        }

        if (line[0] == ':') return null;

        var field: []const u8 = line;
        var value: []const u8 = "";
        if (std.mem.findScalar(u8, line, ':')) |colon| {
            field = line[0..colon];
            value = line[colon + 1 ..];
            // Strip at most one leading U+0020 SPACE from field value.
            if (value.len > 0 and value[0] == ' ') {
                value = value[1..];
            }
        }

        if (std.mem.eql(u8, field, "data")) {
            // `data_buf` already holds preceding lines plus their '\n' separators, and the
            // trailing '\n' appended here is stripped on dispatch, so dispatched length equals
            // `data_buf.items.len + value.len` (guards against repeated empty `data:\n` OOM).
            if (self.data_buf.items.len > self.opts.max_event_bytes or
                value.len > self.opts.max_event_bytes - self.data_buf.items.len)
            {
                return error.EventTooLarge;
            }
            try self.data_buf.appendSlice(self.gpa, value);
            try self.data_buf.append(self.gpa, '\n');
            self.has_data = true;
        } else if (std.mem.eql(u8, field, "event")) {
            self.event_buf.clearRetainingCapacity();
            try self.event_buf.appendSlice(self.gpa, value);
        } else if (std.mem.eql(u8, field, "id")) {
            // WHATWG §9.2.6: ignore `id` if it contains U+0000 NULL; stage until dispatch.
            if (std.mem.findScalar(u8, value, 0) == null) {
                self.pending_id_buf.clearRetainingCapacity();
                try self.pending_id_buf.appendSlice(self.gpa, value);
                self.has_pending_id = true;
            }
        } else if (std.mem.eql(u8, field, "retry")) {
            if (http.parseDigits(u64, value)) |ms| {
                self.retry_ms = ms;
                self.has_server_retry = true;
            }
        }
        return null;
    }
};

/// Checks whether a `Content-Type` header value has media type `text/event-stream`
/// (case-insensitive, ignoring optional `; charset=...` parameters).
pub fn isEventStreamContentType(content_type: []const u8) bool {
    const semi = std.mem.findScalar(u8, content_type, ';') orelse content_type.len;
    return std.ascii.eqlIgnoreCase(http.trimOws(content_type[0..semi]), "text/event-stream");
}

/// High-level SSE session built on `kite.Client`.
pub const Stream = struct {
    pub const ConnectOptions = struct {
        method: http.Method = .GET,
        url: []const u8,
        headers: []const http.Header = &.{},
        /// Optional request body bytes (always rewindable across reconnects).
        body: ?[]const u8 = null,
        /// Per-attempt timeout covering connect, redirects, and response headers.
        /// Use `read_idle_timeout` to detect stalled stream reads.
        timeout: ?zio.Timeout = null,
        connect_timeout: ?zio.Timeout = null,
        response_header_timeout: ?zio.Timeout = null,
        /// Per-read idle timeout on the event stream body. When `auto_reconnect == true`,
        /// a read idle timeout triggers a clean reconnect instead of hanging forever.
        read_idle_timeout: ?zio.Timeout = null,
        max_redirects: ?u8 = null,
        check_redirect: ?Client.CheckRedirect = null,
        /// Defaults to `false` so intermediaries do not buffer compressed SSE chunks;
        /// set `true` to negotiate gzip/deflate/zstd decompression.
        auto_decompress: bool = false,
        /// Reject responses whose `Content-Type` is not `text/event-stream`.
        validate_content_type: bool = true,
        /// Automatically reconnect after unexpected stream EOF / transient read errors
        /// using `Last-Event-ID` and server `retry:` delay (stopped cleanly on `204`).
        auto_reconnect: bool = false,
        /// When `auto_reconnect == true`, also retry transient upstream statuses
        /// (`429`, `502`, `503`, `504`) honoring `Retry-After` (capped by `max_retry_ms`).
        reconnect_on_transient_status: bool = true,
        /// Maximum consecutive reconnect attempts without receiving an event
        /// (`null` = unlimited until canceled or `204`). Resets after an event is received.
        max_reconnects: ?u32 = null,
        /// Upper bound on server-supplied `retry:` / `Retry-After` sleep duration.
        max_retry_ms: u64 = 60_000,
        /// Parser limits, `initial_last_event_id`, and `default_retry_ms`.
        reader_options: Reader.Options = .{},
    };

    /// Full-control result returned by `Stream.open()`: either an established SSE `stream`
    /// (including `204 No Content` clean end) or the live HTTP `response` when the server
    /// replied with a non-200 status (e.g. `401`/`429` JSON error) or non-SSE `Content-Type`
    /// (e.g. MCP Streamable HTTP returning `200 application/json`).
    pub const OpenResult = union(enum) {
        stream: Stream,
        response: Client.StreamResponse,
    };

    client: *Client,
    gpa: Allocator,
    method: http.Method,
    owned_method_raw: []u8,
    url: []u8,
    owned_headers: http.Headers,
    owned_body: ?[]u8,
    timeout: ?zio.Timeout,
    connect_timeout: ?zio.Timeout,
    response_header_timeout: ?zio.Timeout,
    read_idle_timeout: ?zio.Timeout,
    max_redirects: ?u8,
    check_redirect: ?Client.CheckRedirect,
    auto_decompress: bool,
    validate_content_type: bool,
    auto_reconnect: bool,
    reconnect_on_transient_status: bool,
    max_reconnects: ?u32,
    max_retry_ms: u64,

    response: ?Client.StreamResponse = null,
    /// Full rejected HTTP response preserved when a mid-session `auto_reconnect` fails
    /// with a non-SSE status or `Content-Type`; retrieve via `takeRejectedResponse()`.
    rejected_response: ?Client.StreamResponse = null,
    parser: Reader,
    ended: bool = false,
    fatal_err: ?anyerror = null,
    reconnects: u32 = 0,
    last_status: http.Status = .ok,

    /// Full-control SSE open: returns `.stream` on a valid SSE handshake (or `204` clean end),
    /// or `.response` with the live `Client.StreamResponse` (full status, headers, and readable
    /// body) if the server returned a non-200 status or non-`text/event-stream` `Content-Type`.
    pub fn open(client: *Client, opts: ConnectOptions) !Stream.OpenResult {
        const gpa = client.gpa;

        var stream: Stream = blk: {
            const url_copy = try gpa.dupe(u8, opts.url);
            errdefer gpa.free(url_copy);

            const method_raw_copy = try gpa.dupe(u8, opts.method.raw);
            errdefer gpa.free(method_raw_copy);
            const owned_method: http.Method = .{ .raw = method_raw_copy };

            var hdrs_copy = try http.Headers.initSlice(gpa, opts.headers);
            errdefer hdrs_copy.deinit(gpa);

            // Seed parser's `last_event_id` from caller's `Last-Event-ID` header if not set
            // explicitly in `reader_options`, then strip it from `owned_headers` so `parser`
            // is the single source of truth (prevents resurrection if server clears `id:`).
            var r_opts = opts.reader_options;
            if (r_opts.initial_last_event_id.len == 0) {
                if (hdrs_copy.get("Last-Event-ID")) |caller_id| {
                    r_opts.initial_last_event_id = caller_id;
                }
            }
            const parser = try Reader.initDetached(gpa, r_opts);
            errdefer {
                var p = parser;
                p.deinit();
            }
            _ = hdrs_copy.removeAll("Last-Event-ID");

            const body_copy: ?[]u8 = if (opts.body) |b| try gpa.dupe(u8, b) else null;
            errdefer if (body_copy) |b| gpa.free(b);

            break :blk .{
                .client = client,
                .gpa = gpa,
                .method = owned_method,
                .owned_method_raw = method_raw_copy,
                .url = url_copy,
                .owned_headers = hdrs_copy,
                .owned_body = body_copy,
                .timeout = opts.timeout,
                .connect_timeout = opts.connect_timeout,
                .response_header_timeout = opts.response_header_timeout,
                .read_idle_timeout = opts.read_idle_timeout,
                .max_redirects = opts.max_redirects,
                .check_redirect = opts.check_redirect,
                .auto_decompress = opts.auto_decompress,
                .validate_content_type = opts.validate_content_type,
                .auto_reconnect = opts.auto_reconnect,
                .reconnect_on_transient_status = opts.reconnect_on_transient_status,
                .max_reconnects = opts.max_reconnects,
                .max_retry_ms = opts.max_retry_ms,
                .parser = parser,
            };
        };
        errdefer stream.deinit();

        if (try stream.openOnce()) |rejected_resp| {
            stream.deinit();
            return .{ .response = rejected_resp };
        }
        return .{ .stream = stream };
    }

    /// Connects to an SSE endpoint using `client`, discarding rejected responses and returning
    /// `error.UnexpectedStatus` or `error.InvalidContentType`. Use `open()` when you need full
    /// access to rejected headers/bodies or non-SSE responses (e.g. MCP JSON fallback).
    pub fn connect(client: *Client, opts: ConnectOptions) !Stream {
        return switch (try Stream.open(client, opts)) {
            .stream => |s| s,
            .response => |resp| {
                var r = resp;
                defer r.deinit();
                return if (r.status() != .ok) error.UnexpectedStatus else error.InvalidContentType;
            },
        };
    }

    pub fn deinit(self: *Stream) void {
        if (self.response) |*resp| {
            resp.deinit();
            self.response = null;
        }
        if (self.rejected_response) |*rej| {
            rej.deinit();
            self.rejected_response = null;
        }
        self.parser.deinit();
        if (self.owned_body) |b| self.gpa.free(b);
        self.owned_headers.deinit(self.gpa);
        self.gpa.free(self.owned_method_raw);
        self.gpa.free(self.url);
        self.* = undefined;
    }

    /// Transfers ownership of the live HTTP response that terminated a mid-session reconnect
    /// (with `error.UnexpectedStatus` / `error.InvalidContentType`), or `null` if none.
    /// Caller must `defer resp.deinit()` on the returned response.
    pub fn takeRejectedResponse(self: *Stream) ?Client.StreamResponse {
        const rej = self.rejected_response orelse return null;
        self.rejected_response = null;
        return rej;
    }

    pub fn status(self: *const Stream) http.Status {
        return self.last_status;
    }

    pub fn headers(self: *const Stream) ?*const http.Headers {
        if (self.response) |*resp| return resp.headers();
        return null;
    }

    pub fn lastEventId(self: *const Stream) []const u8 {
        return self.parser.lastEventId();
    }

    pub fn retryMs(self: *const Stream) u64 {
        return self.parser.retryMs();
    }

    /// Reads the next SSE event from the stream.
    ///
    /// Returns `null` on clean stream termination (EOF when `auto_reconnect == false`,
    /// or `204 No Content` from the server). Returned slices stay valid until the next
    /// `next()` call or `deinit()`.
    pub fn next(self: *Stream) !?Event {
        while (true) {
            if (self.fatal_err) |err| return err;
            if (self.ended) return null;
            if (self.response == null) return null;

            const maybe_ev = self.parser.nextFrom(self.response.?.reader()) catch |err| switch (err) {
                error.LineTooLong, error.EventTooLarge, error.OutOfMemory => {
                    self.fatal_err = err;
                    self.closeCurrentResponse();
                    return err;
                },
                error.ReadFailed => {
                    const real_err = self.response.?.unwrapReadError() orelse error.ReadFailed;
                    if (!isTransientSseNetworkError(real_err) or !self.canReconnect()) {
                        self.fatal_err = real_err;
                        self.closeCurrentResponse();
                        return real_err;
                    }
                    self.reconnect() catch |re_err| {
                        self.fatal_err = re_err;
                        return re_err;
                    };
                    continue;
                },
            };

            if (maybe_ev) |ev| {
                self.reconnects = 0;
                return ev;
            }

            // Underlying HTTP body reached clean EOF.
            if (!self.canReconnect()) {
                self.closeCurrentResponse();
                self.ended = true;
                return null;
            }
            self.reconnect() catch |re_err| {
                self.fatal_err = re_err;
                return re_err;
            };
        }
    }

    fn canReconnect(self: *const Stream) bool {
        if (!self.auto_reconnect or self.ended) return false;
        if (self.max_reconnects) |limit| {
            if (self.reconnects >= limit) return false;
        }
        return true;
    }

    fn closeCurrentResponse(self: *Stream) void {
        if (self.response) |*resp| {
            resp.deinit();
            self.response = null;
        }
    }

    fn reconnect(self: *Stream) !void {
        self.closeCurrentResponse();
        if (self.rejected_response) |*old| {
            old.deinit();
            self.rejected_response = null;
        }
        self.reconnects += 1;

        const delay_ms = @min(self.parser.retryMs(), self.max_retry_ms);
        if (delay_ms > 0) {
            try zio.sleep(.fromMilliseconds(delay_ms));
        }

        if (try self.openOnce()) |rej| {
            const st = rej.status();
            self.rejected_response = rej;
            return if (st != .ok) error.UnexpectedStatus else error.InvalidContentType;
        }
    }

    fn canRetryOpenError(self: *const Stream, err: anyerror) bool {
        if (!isTransientSseNetworkError(err) or !self.canReconnect()) return false;
        // Stop reconnecting if an absolute `.deadline` timeout has already expired.
        if (err == error.Timeout) {
            if (self.timeout) |t| switch (t) {
                .deadline => |dl| if (zio.Timestamp.now(.awake).toNanoseconds() >= dl.toNanoseconds()) return false,
                .none, .duration => {},
            };
        }
        return true;
    }

    /// Attempts to open an SSE stream (retrying transient errors/statuses when enabled).
    /// Returns `null` when an SSE stream is established (or `204` ended cleanly), or returns
    /// the live `Client.StreamResponse` on a final non-200 status or non-SSE `Content-Type`.
    fn openOnce(self: *Stream) !?Client.StreamResponse {
        while (true) {
            var hdr_stack: [16 * @sizeOf(http.Header)]u8 = undefined;
            var hdr_bfa: std.heap.BufferFirstAllocator = .init(&hdr_stack, self.gpa);
            const hdr_alloc = hdr_bfa.allocator();

            var req_headers: std.ArrayList(http.Header) = .empty;
            defer req_headers.deinit(hdr_alloc);

            var has_accept = false;
            var has_cache_control = false;
            const last_id = self.parser.lastEventId();

            for (self.owned_headers.items()) |h| {
                if (std.ascii.eqlIgnoreCase(h.name, "Accept")) has_accept = true;
                if (std.ascii.eqlIgnoreCase(h.name, "Cache-Control")) has_cache_control = true;
                try req_headers.append(hdr_alloc, h);
            }

            if (!has_accept) {
                try req_headers.append(hdr_alloc, .{ .name = "Accept", .value = "text/event-stream" });
            }
            if (!has_cache_control) {
                try req_headers.append(hdr_alloc, .{ .name = "Cache-Control", .value = "no-cache" });
            }
            // Only emit `Last-Event-ID` if it is a valid HTTP header field-value (no CTLs).
            if (last_id.len > 0) {
                if (http.validateHeaderValue(last_id)) {
                    try req_headers.append(hdr_alloc, .{ .name = "Last-Event-ID", .value = last_id });
                } else |_| {}
            }

            var pending = self.client.open(.{
                .method = self.method,
                .url = self.url,
                .headers = req_headers.items,
                .body = if (self.owned_body) |b| .{ .bytes = b } else .none,
                .timeout = self.timeout,
                .connect_timeout = self.connect_timeout,
                .response_header_timeout = self.response_header_timeout,
                .read_idle_timeout = self.read_idle_timeout,
                .max_redirects = self.max_redirects,
                .check_redirect = self.check_redirect,
                .auto_decompress = self.auto_decompress,
            }) catch |err| {
                if (self.canRetryOpenError(err)) {
                    const delay_ms = @min(self.parser.retryMs(), self.max_retry_ms);
                    self.reconnects += 1;
                    if (delay_ms > 0) try zio.sleep(.fromMilliseconds(delay_ms));
                    continue;
                }
                return err;
            };
            defer pending.deinit();

            var resp = pending.receiveHead() catch |err| {
                if (self.canRetryOpenError(err)) {
                    const delay_ms = @min(self.parser.retryMs(), self.max_retry_ms);
                    self.reconnects += 1;
                    if (delay_ms > 0) try zio.sleep(.fromMilliseconds(delay_ms));
                    continue;
                }
                return err;
            };
            var resp_owned = true;
            errdefer if (resp_owned) resp.deinit();

            self.last_status = resp.status();

            // WHATWG §9.2: `204 No Content` instructs the client to stop permanently (no reconnect).
            if (resp.status() == .no_content) {
                resp.deinit();
                resp_owned = false;
                self.response = null;
                self.ended = true;
                return null;
            }

            if (resp.status() != .ok) {
                if (self.reconnect_on_transient_status and
                    isTransientSseStatus(resp.status()) and
                    self.canReconnect())
                {
                    const now_epoch: i64 = @intCast(zio.Timestamp.now(.real).toSeconds());
                    const delay_ms = if (http.parseRetryAfterFromHeaders(resp.headers(), now_epoch)) |secs|
                        @min(secs *| 1000, self.max_retry_ms)
                    else
                        @min(self.parser.retryMs(), self.max_retry_ms);
                    // Drain small error body so pooled keep-alive connection can be reused.
                    _ = resp.reader().discard(.limited(transient_drain_limit)) catch {};
                    resp.deinit();
                    resp_owned = false;
                    self.reconnects += 1;
                    if (delay_ms > 0) try zio.sleep(.fromMilliseconds(delay_ms));
                    continue;
                }
                resp_owned = false;
                return resp;
            }

            if (self.validate_content_type) {
                const ct = resp.headers().get("Content-Type") orelse {
                    resp_owned = false;
                    return resp;
                };
                if (!isEventStreamContentType(ct)) {
                    resp_owned = false;
                    return resp;
                }
            }

            self.response = resp;
            resp_owned = false;
            self.parser.resetStreamState();
            return null;
        }
    }
};

fn isTransientSseStatus(status: http.Status) bool {
    return switch (status) {
        .too_many_requests, .bad_gateway, .service_unavailable, .gateway_timeout => true,
        else => false,
    };
}

fn isTransientSseNetworkError(err: anyerror) bool {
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
        else => false,
    };
}

pub const OpenResult = Stream.OpenResult;

pub fn open(client: *Client, opts: Stream.ConnectOptions) !OpenResult {
    return Stream.open(client, opts);
}

pub fn connect(client: *Client, opts: Stream.ConnectOptions) !Stream {
    return Stream.connect(client, opts);
}

const MockServer = @import("testing/MockServer.zig");
const flate = std.compress.flate;

/// Deterministic N-byte-at-a-time reader to verify split-boundary safety (BOM, CRLF).
const DripReader = struct {
    data: []const u8,
    pos: usize = 0,
    step: usize = 1,
    interface: IoReader,

    fn init(data: []const u8, buf: []u8, step: usize) DripReader {
        return .{
            .data = data,
            .step = step,
            .interface = .{
                .vtable = &.{ .stream = streamImpl },
                .buffer = buf,
                .seek = 0,
                .end = 0,
            },
        };
    }

    fn streamImpl(r: *IoReader, w: *IoWriter, limit: std.Io.Limit) IoReader.StreamError!usize {
        const self: *DripReader = @fieldParentPtr("interface", r);
        if (self.pos >= self.data.len) return error.EndOfStream;
        const avail = @min(self.step, self.data.len - self.pos);
        const max_n = @min(avail, limit.minInt(avail));
        if (max_n == 0) return 0;
        try w.writeAll(self.data[self.pos..][0..max_n]);
        self.pos += max_n;
        return max_n;
    }
};

test "sse.Reader handles UTF-8 BOM, partial BOM, 1-byte split CRLF/CR/LF, comments, id commit-on-dispatch, and multi-line data" {
    const gpa = std.testing.allocator;
    const raw =
        "\xEF\xBB\xBF" ++
        ": heartbeat comment\r\n" ++
        "event: token\r\n" ++
        "id: 101\r" ++
        "retry: 2500\n" ++
        "data: hello\r\n" ++
        "data:  world\r" ++
        "\r\n" ++
        "event: orphan_no_data\n" ++
        "id: cursor_102\n" ++
        "\n" ++
        "data:\n" ++
        "id: bad\x00nul\n" ++
        "retry: 12abc\n" ++
        "unknown: ignored\n" ++
        "\n" ++
        "id: eof_uncommitted\n" ++
        "data: trailing_without_blank_line";

    var buf: [1]u8 = undefined;
    var drip = DripReader.init(raw, &buf, 1);
    var reader = try Reader.init(gpa, &drip.interface, .{});
    defer reader.deinit();

    // Event 1: BOM stripped, CRLF/CR/LF normalized, single leading space stripped.
    const ev1 = (try reader.next()).?;
    try std.testing.expectEqualStrings("token", ev1.event);
    try std.testing.expectEqualStrings("hello\n world", ev1.data);
    try std.testing.expectEqualStrings("101", ev1.id);
    try std.testing.expectEqual(@as(?u64, 2500), ev1.retry_ms);

    var owned = try ev1.dupe(gpa);
    defer owned.deinit();

    // Event 2: WHATWG §9.2.6 commits `id: cursor_102` from the empty-data block;
    // empty `data:` dispatches empty string; NUL id & non-numeric retry ignored.
    const ev2 = (try reader.next()).?;
    try std.testing.expectEqualStrings("message", ev2.event);
    try std.testing.expectEqualStrings("", ev2.data);
    try std.testing.expectEqualStrings("cursor_102", ev2.id);
    try std.testing.expectEqual(@as(u64, 2500), reader.retryMs());

    // Owned copy from ev1 remains intact after ev2 overwrote buffers.
    try std.testing.expectEqualStrings("hello\n world", owned.data);

    // Trailing data & `id:` without terminating blank line are discarded at EOF.
    try std.testing.expectEqual(@as(?Event, null), try reader.next());
    try std.testing.expectEqualStrings("cursor_102", reader.lastEventId());

    // Partial BOM (`0xEF 0xBB` followed by non-BOM byte) is preserved as line bytes.
    {
        var fixed: IoReader = .fixed("\xEF\xBBignored\ndata: ok\n\n");
        var r2 = try Reader.init(gpa, &fixed, .{});
        defer r2.deinit();
        const ev = (try r2.next()).?;
        try std.testing.expectEqualStrings("ok", ev.data);
    }

    // Fast-path split `\r` | `\n` across 5-byte chunks (does not dispatch extra empty line).
    {
        var chunk_buf: [5]u8 = undefined;
        var chunked = DripReader.init("data: a\r\ndata: b\r\n\r\n", &chunk_buf, 5);
        var r3 = try Reader.init(gpa, &chunked.interface, .{});
        defer r3.deinit();
        const ev = (try r3.next()).?;
        try std.testing.expectEqualStrings("a\nb", ev.data);
        try std.testing.expectEqual(@as(?Event, null), try r3.next());
    }
}

test "sse.Reader enforces exact max_line_bytes and max_event_bytes caps" {
    const gpa = std.testing.allocator;

    {
        var fixed: IoReader = .fixed("data: 0123456789abcdef0123456789abcdef\n\n");
        var reader = try Reader.init(gpa, &fixed, .{ .max_line_bytes = 16 });
        defer reader.deinit();
        try std.testing.expectError(error.LineTooLong, reader.next());
    }

    // Exact `max_event_bytes` payload succeeds (trailing '\n' is stripped on dispatch).
    {
        var fixed: IoReader = .fixed("data: 1234567890\n\n");
        var reader = try Reader.init(gpa, &fixed, .{ .max_event_bytes = 10 });
        defer reader.deinit();
        const ev = (try reader.next()).?;
        try std.testing.expectEqualStrings("1234567890", ev.data);
    }

    // Exceeding `max_event_bytes` by 1 fails with EventTooLarge.
    {
        var fixed: IoReader = .fixed("data: 1234567890\ndata: 1234567890\n\n");
        var reader = try Reader.init(gpa, &fixed, .{ .max_event_bytes = 15 });
        defer reader.deinit();
        try std.testing.expectError(error.EventTooLarge, reader.next());
    }

    // Repeated empty `data:\n` lines must not bypass `max_event_bytes`.
    {
        var fixed: IoReader = .fixed("data:\ndata:\ndata:\ndata:\n\n");
        var reader = try Reader.init(gpa, &fixed, .{ .max_event_bytes = 2 });
        defer reader.deinit();
        try std.testing.expectError(error.EventTooLarge, reader.next());
    }
}

fn readHttpRequestForTest(sr: *IoReader, out: []u8) ![]const u8 {
    var total: usize = 0;
    var header_end: ?usize = null;
    while (total < out.len) {
        const b = try sr.takeByte();
        out[total] = b;
        total += 1;
        if (total >= 4 and std.mem.eql(u8, out[total - 4 .. total], "\r\n\r\n")) {
            header_end = total;
            break;
        }
    }
    const hdr_end = header_end orelse return error.HeaderTooLarge;
    var content_len: usize = 0;
    var lines = std.mem.splitSequence(u8, out[0..hdr_end], "\r\n");
    while (lines.next()) |line| {
        if (std.mem.findScalar(u8, line, ':')) |colon| {
            const name = std.mem.trim(u8, line[0..colon], " \t");
            if (std.ascii.eqlIgnoreCase(name, "Content-Length")) {
                const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
                content_len = std.fmt.parseInt(usize, val, 10) catch 0;
            }
        }
    }
    var i: usize = 0;
    while (i < content_len and total < out.len) : (i += 1) {
        out[total] = try sr.takeByte();
        total += 1;
    }
    return out[0..total];
}

test "sse.Stream end-to-end POST streaming, Last-Event-ID reconnect & clear, gzip auto_decompress, and 204 termination" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const State = struct {
        attempts: std.atomic.Value(u32) = .init(0),
        saw_post_body: std.atomic.Value(bool) = .init(false),
        saw_last_event_id_42: std.atomic.Value(bool) = .init(false),
        saw_stale_header_after_clear: std.atomic.Value(bool) = .init(false),

        fn handle(ctx: ?*anyopaque, stream: zio.net.Stream) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            var rbuf: [2048]u8 = undefined;
            var wbuf: [2048]u8 = undefined;
            var sr = stream.reader(&rbuf);
            var sw = stream.writer(&wbuf);

            var req_bytes: [2048]u8 = undefined;
            const req = readHttpRequestForTest(&sr.interface, &req_bytes) catch return;

            if (std.mem.startsWith(u8, req, "GET /gzip ")) {
                var gz_storage: [512]u8 = undefined;
                var gz_out: IoWriter = .fixed(&gz_storage);
                var cbuf: [256]u8 = undefined;
                var raw = flate.Compress.Raw.init(&gz_out, &cbuf, .gzip) catch return;
                raw.writer.writeAll("event: gz\ndata: compressed-sse\n\n") catch return;
                raw.finish() catch return;
                const gz = gz_out.buffered();
                sw.interface.print(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Encoding: gzip\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
                    .{gz.len},
                ) catch return;
                sw.interface.writeAll(gz) catch return;
                sw.interface.flush() catch return;
                return;
            }

            if (std.mem.find(u8, req, "{\"prompt\":\"hi\"}") != null) {
                self.saw_post_body.store(true, .release);
            }
            if (std.mem.find(u8, req, "Last-Event-ID: 42\r\n") != null) {
                self.saw_last_event_id_42.store(true, .release);
            }

            const attempt = self.attempts.fetchAdd(1, .acq_rel);
            switch (attempt) {
                0 => {
                    sw.interface.writeAll(
                        "HTTP/1.1 200 OK\r\n" ++
                            "Content-Type: text/event-stream; charset=utf-8\r\n" ++
                            "Transfer-Encoding: chunked\r\n" ++
                            "Connection: close\r\n\r\n" ++
                            "1e\r\n" ++
                            "id: 42\nretry: 10\ndata: part1\n\n" ++
                            "\r\n0\r\n\r\n",
                    ) catch return;
                    sw.interface.flush() catch return;
                },
                1 => {
                    // Server clears `id:` to empty string -> next reconnect MUST NOT send stale caller Last-Event-ID!
                    sw.interface.writeAll(
                        "HTTP/1.1 200 OK\r\n" ++
                            "Content-Type: text/event-stream\r\n" ++
                            "Connection: close\r\n\r\n" ++
                            "id:\nevent: delta\ndata: part2\n\n",
                    ) catch return;
                    sw.interface.flush() catch return;
                },
                else => {
                    if (std.mem.find(u8, req, "Last-Event-ID:") != null) {
                        self.saw_stale_header_after_clear.store(true, .release);
                    }
                    sw.interface.writeAll(
                        "HTTP/1.1 204 No Content\r\n" ++
                            "Connection: close\r\n\r\n",
                    ) catch return;
                    sw.interface.flush() catch return;
                },
            }
        }
    };

    var state: State = .{};
    var srv: MockServer = undefined;
    try srv.start(&state, State.handle);
    defer srv.stop();

    var client = Client.init(gpa, rt.io(), .{});
    defer client.deinit();

    // 1. POST streaming + Last-Event-ID tracking + server clearing `id:` + 204 termination
    {
        const url = try gpa.print("http://127.0.0.1:{d}/v1/chat/stream", .{srv.port()});
        defer gpa.free(url);

        var stream = try connect(&client, .{
            .method = .POST,
            .url = url,
            .headers = &.{
                .{ .name = "Content-Type", .value = "application/json" },
                .{ .name = "Last-Event-ID", .value = "seed-0" },
            },
            .body = "{\"prompt\":\"hi\"}",
            .auto_reconnect = true,
            .max_reconnects = 5,
        });
        defer stream.deinit();

        const e1 = (try stream.next()).?;
        try std.testing.expectEqualStrings("message", e1.event);
        try std.testing.expectEqualStrings("part1", e1.data);
        try std.testing.expectEqualStrings("42", e1.id);

        const e2 = (try stream.next()).?;
        try std.testing.expectEqualStrings("delta", e2.event);
        try std.testing.expectEqualStrings("part2", e2.data);
        try std.testing.expectEqualStrings("", e2.id);

        try std.testing.expectEqual(@as(?Event, null), try stream.next());
        try std.testing.expectEqual(http.Status.no_content, stream.status());
        try std.testing.expect(state.saw_post_body.load(.acquire));
        try std.testing.expect(state.saw_last_event_id_42.load(.acquire));
        try std.testing.expect(!state.saw_stale_header_after_clear.load(.acquire));
        try std.testing.expectEqual(@as(u32, 3), state.attempts.load(.acquire));
    }

    // 2. Gzip-compressed SSE stream with `auto_decompress = true`
    {
        const gz_url = try gpa.print("http://127.0.0.1:{d}/gzip", .{srv.port()});
        defer gpa.free(gz_url);

        var stream = try connect(&client, .{
            .url = gz_url,
            .auto_decompress = true,
        });
        defer stream.deinit();

        const ev = (try stream.next()).?;
        try std.testing.expectEqualStrings("gz", ev.event);
        try std.testing.expectEqualStrings("compressed-sse", ev.data);
        try std.testing.expectEqual(@as(?Event, null), try stream.next());
    }
}

test "sse.Stream rejects invalid Content-Type/401, retries 503 with Retry-After, and reconnects on read_idle_timeout" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const State = struct {
        flaky_calls: std.atomic.Value(u32) = .init(0),
        stall_calls: std.atomic.Value(u32) = .init(0),

        fn handle(ctx: ?*anyopaque, stream: zio.net.Stream) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            var rbuf: [1024]u8 = undefined;
            var wbuf: [1024]u8 = undefined;
            var sr = stream.reader(&rbuf);
            var sw = stream.writer(&wbuf);

            var line_buf: [128]u8 = undefined;
            const req_line = MockServer.readRequestHead(&sr.interface, &line_buf) catch return;

            if (std.mem.startsWith(u8, req_line, "GET /bad-ct ")) {
                sw.interface.writeAll(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
                ) catch return;
            } else if (std.mem.startsWith(u8, req_line, "GET /auth ")) {
                sw.interface.writeAll(
                    "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nContent-Length: 2\r\n\r\nno",
                ) catch return;
            } else if (std.mem.startsWith(u8, req_line, "GET /stall ")) {
                if (self.stall_calls.fetchAdd(1, .acq_rel) == 0) {
                    sw.interface.writeAll(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                    ) catch return;
                    sw.interface.flush() catch return;
                    zio.sleep(.fromMilliseconds(200)) catch return;
                    return;
                }
                sw.interface.writeAll(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n" ++
                        "data: after-stall\n\n",
                ) catch return;
            } else if (self.flaky_calls.fetchAdd(1, .acq_rel) == 0) {
                sw.interface.writeAll(
                    "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 999\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy",
                ) catch return;
            } else {
                sw.interface.writeAll(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n" ++
                        "data: recovered\n\n",
                ) catch return;
            }
            sw.interface.flush() catch return;
        }
    };

    var st: State = .{};
    var srv: MockServer = undefined;
    try srv.start(&st, State.handle);
    defer srv.stop();

    var client = Client.init(gpa, rt.io(), .{});
    defer client.deinit();

    // Full-control `open()` preserves non-SSE response (e.g. MCP JSON) AND 401 error body/headers.
    const bad_ct_url = try gpa.print("http://127.0.0.1:{d}/bad-ct", .{srv.port()});
    defer gpa.free(bad_ct_url);
    try std.testing.expectError(error.InvalidContentType, connect(&client, .{ .url = bad_ct_url }));
    {
        var res = try open(&client, .{ .url = bad_ct_url });
        switch (res) {
            .stream => |*s| {
                s.deinit();
                return error.TestUnexpectedResult;
            },
            .response => |*r| {
                defer r.deinit();
                try std.testing.expectEqual(http.Status.ok, r.status());
                try std.testing.expectEqualStrings("application/json", r.headers().get("Content-Type").?);
                const body = try r.readAll(gpa, 1024);
                defer gpa.free(body);
                try std.testing.expectEqualStrings("{}", body);
            },
        }
    }

    const unauth_url = try gpa.print("http://127.0.0.1:{d}/auth", .{srv.port()});
    defer gpa.free(unauth_url);
    try std.testing.expectError(error.UnexpectedStatus, connect(&client, .{
        .url = unauth_url,
        .auto_reconnect = true,
    }));
    {
        var res = try open(&client, .{ .url = unauth_url, .auto_reconnect = true });
        switch (res) {
            .stream => |*s| {
                s.deinit();
                return error.TestUnexpectedResult;
            },
            .response => |*r| {
                defer r.deinit();
                try std.testing.expectEqual(http.Status.unauthorized, r.status());
                try std.testing.expectEqualStrings("Bearer", r.headers().get("WWW-Authenticate").?);
                const body = try r.readAll(gpa, 1024);
                defer gpa.free(body);
                try std.testing.expectEqualStrings("no", body);
            },
        }
    }

    const flaky_url = try gpa.print("http://127.0.0.1:{d}/stream", .{srv.port()});
    defer gpa.free(flaky_url);
    {
        var stream = try connect(&client, .{
            .url = flaky_url,
            .auto_reconnect = true,
            .max_reconnects = 2,
            .max_retry_ms = 10,
        });
        defer stream.deinit();

        const ev = (try stream.next()).?;
        try std.testing.expectEqualStrings("recovered", ev.data);
        try std.testing.expectEqual(@as(u32, 2), st.flaky_calls.load(.acquire));
    }

    // Stalled stream hitting read_idle_timeout triggers clean auto-reconnect!
    const stall_url = try gpa.print("http://127.0.0.1:{d}/stall", .{srv.port()});
    defer gpa.free(stall_url);
    {
        var stream = try connect(&client, .{
            .url = stall_url,
            .auto_reconnect = true,
            .max_reconnects = 2,
            .read_idle_timeout = .fromMilliseconds(25),
            .reader_options = .{ .default_retry_ms = 5 },
        });
        defer stream.deinit();

        const ev = (try stream.next()).?;
        try std.testing.expectEqualStrings("after-stall", ev.data);
        try std.testing.expectEqual(@as(u32, 2), st.stall_calls.load(.acquire));
    }
}

test "sse.Stream retries transient network drop during openOnce when auto_reconnect is enabled" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const DropOnceState = struct {
        attempts: std.atomic.Value(u32) = .init(0),

        fn handle(ctx: ?*anyopaque, stream: zio.net.Stream) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            var rbuf: [512]u8 = undefined;
            var wbuf: [512]u8 = undefined;
            var sr = stream.reader(&rbuf);
            var sw = stream.writer(&wbuf);
            MockServer.drainHeaders(&sr.interface) catch return;

            if (self.attempts.fetchAdd(1, .acq_rel) == 0) {
                return;
            }
            sw.interface.writeAll(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n" ++
                    "data: after-drop\n\n",
            ) catch return;
            sw.interface.flush() catch return;
        }
    };

    var st: DropOnceState = .{};
    var srv: MockServer = undefined;
    try srv.start(&st, DropOnceState.handle);
    defer srv.stop();

    var client = Client.init(gpa, rt.io(), .{});
    defer client.deinit();

    const url = try gpa.print("http://127.0.0.1:{d}/events", .{srv.port()});
    defer gpa.free(url);

    var stream = try connect(&client, .{
        .url = url,
        .auto_reconnect = true,
        .max_reconnects = 2,
        .reader_options = .{ .default_retry_ms = 5 },
    });
    defer stream.deinit();

    const ev = (try stream.next()).?;
    try std.testing.expectEqualStrings("after-drop", ev.data);
    try std.testing.expectEqual(@as(u32, 2), st.attempts.load(.acquire));
}

test "sse.Stream mid-session reconnect rejection exposes full response and omits CTL Last-Event-ID" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const State = struct {
        calls: std.atomic.Value(u32) = .init(0),
        saw_last_id_on_second: std.atomic.Value(bool) = .init(false),

        fn handle(ctx: ?*anyopaque, stream: zio.net.Stream) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            var rbuf: [1024]u8 = undefined;
            var wbuf: [1024]u8 = undefined;
            var sr = stream.reader(&rbuf);
            var sw = stream.writer(&wbuf);

            var has_last_id = false;
            var first = true;
            while (true) {
                const raw = sr.interface.takeDelimiter('\n') catch return orelse return;
                const line = std.mem.trimEnd(u8, raw, "\r");
                if (line.len == 0) break;
                if (!first and std.ascii.startsWithIgnoreCase(line, "last-event-id:")) {
                    has_last_id = true;
                }
                first = false;
            }

            const n = self.calls.fetchAdd(1, .acq_rel);
            if (n == 0) {
                // Emit an id containing an ASCII CTL byte (0x01) which is invalid in HTTP headers.
                sw.interface.writeAll(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n" ++
                        "id: bad\x01id\ndata: first\n\n",
                ) catch return;
            } else {
                self.saw_last_id_on_second.store(has_last_id, .release);
                sw.interface.writeAll(
                    "HTTP/1.1 401 Unauthorized\r\nX-Reason: revoked\r\nContent-Length: 7\r\nConnection: close\r\n\r\nexpired",
                ) catch return;
            }
            sw.interface.flush() catch return;
        }
    };

    var st: State = .{};
    var srv: MockServer = undefined;
    try srv.start(&st, State.handle);
    defer srv.stop();

    var client = Client.init(gpa, rt.io(), .{});
    defer client.deinit();

    const url = try gpa.print("http://127.0.0.1:{d}/events", .{srv.port()});
    defer gpa.free(url);

    var stream = try connect(&client, .{
        .url = url,
        .auto_reconnect = true,
        .max_reconnects = 2,
        .reader_options = .{ .default_retry_ms = 5 },
    });
    defer stream.deinit();

    const ev1 = (try stream.next()).?;
    try std.testing.expectEqualStrings("first", ev1.data);
    try std.testing.expectEqualStrings("bad\x01id", stream.lastEventId());

    // Reconnect omits the CTL Last-Event-ID and surfaces the 401 rejection via takeRejectedResponse.
    try std.testing.expectError(error.UnexpectedStatus, stream.next());
    try std.testing.expect(!st.saw_last_id_on_second.load(.acquire));

    var rej = stream.takeRejectedResponse().?;
    defer rej.deinit();
    try std.testing.expectEqual(http.Status.unauthorized, rej.status());
    try std.testing.expectEqualStrings("revoked", rej.headers().get("X-Reason").?);
    const body = try rej.readAll(gpa, 1024);
    defer gpa.free(body);
    try std.testing.expectEqualStrings("expired", body);
    try std.testing.expect(stream.takeRejectedResponse() == null);
}

test "sse.connect stops reconnecting once an absolute .deadline timeout expires" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const HangServer = struct {
        fn handle(_: ?*anyopaque, stream: zio.net.Stream) void {
            var rbuf: [256]u8 = undefined;
            var r = stream.reader(&rbuf);
            MockServer.drainHeaders(&r.interface) catch return;
            zio.sleep(.fromSeconds(5)) catch {};
        }
    };

    var srv: MockServer = .empty;
    try srv.start(null, HangServer.handle);
    defer srv.stop();

    var client = Client.init(gpa, rt.io(), .{});
    defer client.deinit();

    const url = try gpa.print("http://127.0.0.1:{d}/slow", .{srv.port()});
    defer gpa.free(url);

    const deadline = zio.Timestamp.now(.awake).addDuration(.fromMilliseconds(25));
    try std.testing.expectError(error.Timeout, connect(&client, .{
        .url = url,
        .timeout = .{ .deadline = deadline },
        .auto_reconnect = true,
        .max_reconnects = null,
        .reader_options = .{ .default_retry_ms = 5 },
    }));
}
