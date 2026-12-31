//! Connections that `fetch` keeps open between calls.
//!
//! A new HTTPS connection costs a TCP and a TLS handshake: at least two round
//! trips and the public-key work. Pass one `IdleConnections` to many calls of
//! `fetch` and later calls to the same server skip both.
//!
//! Only a `GET`, `HEAD` or `OPTIONS` without a body takes a connection from here
//! or leaves one. A server can answer without reading the request body. It would
//! then take the rest of that body for the start of the next request, so one
//! caller's data would steer another caller's request.

const std = @import("std");
const builtin = @import("builtin");
const windows_socket = @import("windows_socket.zig");
const core_io = @import("core_io");
const fetch = @import("fetch.zig");
const Connection = @import("connection.zig").Connection;
const MinTlsVersion = @import("connection.zig").MinTlsVersion;

const Io = std.Io;

/// Keep at a stable address while in use, and use one `Io` for all its calls.
/// Calls on several threads may share one value; each connection serves one call
/// at a time.
pub const IdleConnections = struct {
    /// Holds the connections, about 90 KiB each. Used by the exchange tasks, so
    /// it must be thread-safe when calls run at the same time.
    gpa: std.mem.Allocator,
    /// A connection that was idle for longer is closed instead of used again.
    idle_ms: u32 = 60_000,
    mutex: Io.Mutex = .init,
    /// The longest idle ones first.
    items: [capacity]*Idle = undefined,
    len: usize = 0,

    /// Most connections kept. One more closes the one that was idle for longest.
    pub const capacity = 32;

    const Idle = struct {
        conn: Connection,
        key: Key,
        since: i96,
        host_buf: [Io.net.HostName.max_len + 2]u8,
    };

    /// Two calls can share a connection when all of this is equal: it decides
    /// which server was authenticated and how.
    pub const Key = struct {
        scheme: fetch.Scheme,
        host: []const u8,
        port: u16,
        /// `Roots.identity`, or null for the system's anchors.
        trust: ?u64,
        min_tls_version: MinTlsVersion,

        fn eql(a: Key, b: Key) bool {
            return a.scheme == b.scheme and a.port == b.port and a.trust == b.trust and
                a.min_tls_version == b.min_tls_version and std.ascii.eqlIgnoreCase(a.host, b.host);
        }
    };

    /// Closes every idle connection. No call may use this value any more.
    pub fn deinit(self: *IdleConnections, io: Io) void {
        // The connections hold their own `Io`; only the lock needs this one.
        self.mutex.lockUncancelable(io);
        for (self.items[0..self.len]) |idle| {
            idle.conn.close();
            self.free(&idle.conn);
        }
        self.* = undefined;
    }

    pub fn create(self: *IdleConnections) std.mem.Allocator.Error!*Connection {
        return &(try self.gpa.create(Idle)).conn;
    }

    /// Frees a connection that is closed or was never open.
    pub fn free(self: *IdleConnections, conn: *Connection) void {
        const idle: *Idle = @alignCast(@fieldParentPtr("conn", conn));
        std.crypto.secureZero(u8, std.mem.asBytes(idle));
        self.gpa.destroy(idle);
    }

    /// The connection for `key` that was used last, or null. The caller owns it.
    pub fn take(self: *IdleConnections, io: Io, key: Key) ?*Connection {
        while (self.remove(io, key)) |idle| {
            const fresh = nanoseconds(io) - idle.since <= @as(i96, self.idle_ms) * std.time.ns_per_ms;
            // A server says nothing between two responses. Input means that it
            // closed the connection or broke the protocol.
            const stream: core_io.os_driver.TcpStream = .{
                .stream = idle.conn.stream,
                .peer_addr = .fromPeer(idle.conn.peer),
            };
            if (fresh and isQuiet(io, stream)) return &idle.conn;
            idle.conn.close();
            self.free(&idle.conn);
        }
        return null;
    }

    /// Only a socket with no pending input is safe to reuse. Close on error.
    pub fn isQuiet(io: Io, stream: core_io.os_driver.TcpStream) bool {
        if (comptime builtin.os.tag != .windows) return core_io.poller.peekNonBlocking(stream.handle()) == .would_block;
        // std.Io uses AFD handles that WSAPoll cannot inspect. Any byte
        // consumed here belongs to a connection we are about to close.
        var byte: [1]u8 = undefined;
        const got = windows_socket.readAvailable(io, stream.handle(), &byte, null) catch |err| {
            if (err == error.Canceled) io.recancel();
            return false;
        };
        return got == null;
    }

    /// Keeps the open connection of an exchange that left nothing behind.
    pub fn keep(self: *IdleConnections, io: Io, key: Key, clean: fetch.Outcome.Clean) void {
        const conn = clean.conn;
        const idle: *Idle = @alignCast(@fieldParentPtr("conn", conn));
        conn.wipe();
        idle.key = key;
        idle.key.host = idle.host_buf[0..key.host.len];
        @memcpy(idle.host_buf[0..key.host.len], key.host);
        idle.since = nanoseconds(io);
        const oldest = blk: {
            self.mutex.lockUncancelable(io);
            defer self.mutex.unlock(io);
            const oldest = if (self.len == capacity) self.removeAt(0) else null;
            self.items[self.len] = idle;
            self.len += 1;
            break :blk oldest;
        };
        if (oldest) |old| {
            old.conn.close();
            self.free(&old.conn);
        }
    }

    fn remove(self: *IdleConnections, io: Io, key: Key) ?*Idle {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        var i = self.len;
        while (i != 0) {
            i -= 1;
            if (self.items[i].key.eql(key)) return self.removeAt(i);
        }
        return null;
    }

    fn removeAt(self: *IdleConnections, index: usize) *Idle {
        const idle = self.items[index];
        self.len -= 1;
        @memmove(self.items[index..self.len], self.items[index + 1 .. self.len + 1]);
        return idle;
    }

    fn nanoseconds(io: Io) i96 {
        return Io.Clock.awake.now(io).nanoseconds;
    }
};
