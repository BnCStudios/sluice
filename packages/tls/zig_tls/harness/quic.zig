//! The stand-in for a QUIC transport that the protocol test runner speaks:
//! each record carries its level, cipher suite and secret in the clear, so
//! that both sides can check what the library handed over.

const std = @import("std");
const c = @import("harness_c");

const gpa = std.heap.c_allocator;

const Level = c.enum_ssl_encryption_level_t;

const Keys = struct {
    suite: u16 = 0,
    secret: [48]u8 = undefined,
    length: u8 = 0,

    fn set(keys: *Keys, cipher: ?*const c.SSL_CIPHER, secret: [*c]const u8, length: usize) c_int {
        if (length > keys.secret.len) return 0;
        @memcpy(keys.secret[0..length], secret[0..length]);
        keys.length = @intCast(length);
        keys.suite = c.SSL_CIPHER_get_protocol_id(cipher);
        return 1;
    }

    fn bytes(keys: *const Keys) []const u8 {
        return keys.secret[0..keys.length];
    }
};

pub const Transport = struct {
    ssl: *c.SSL,
    bio: *c.BIO,
    read_keys: [4]Keys = @splat(.{}),
    write_keys: [4]Keys = @splat(.{}),
    /// Application data that the last read had no room for.
    left: []u8 = &.{},
    record: []u8 = &.{},

    /// The one connection under test.
    pub var current: ?*Transport = null;

    pub const method: c.SSL_QUIC_METHOD = .{
        .set_read_secret = setRead,
        .set_write_secret = setWrite,
        .add_handshake_data = addData,
        .flush_flight = flush,
        .send_alert = sendAlert,
    };

    fn setRead(_: ?*c.SSL, level: Level, cipher: ?*const c.SSL_CIPHER, secret: [*c]const u8, length: usize) callconv(.c) c_int {
        return current.?.read_keys[level].set(cipher, secret, length);
    }

    fn setWrite(_: ?*c.SSL, level: Level, cipher: ?*const c.SSL_CIPHER, secret: [*c]const u8, length: usize) callconv(.c) c_int {
        return current.?.write_keys[level].set(cipher, secret, length);
    }

    fn addData(_: ?*c.SSL, level: Level, data: [*c]const u8, length: usize) callconv(.c) c_int {
        return @intFromBool(current.?.send(level, c.SSL3_RT_HANDSHAKE, data[0..length]));
    }

    fn flush(_: ?*c.SSL) callconv(.c) c_int {
        return 1;
    }

    fn sendAlert(_: ?*c.SSL, level: Level, alert: u8) callconv(.c) c_int {
        return @intFromBool(current.?.send(level, c.SSL3_RT_ALERT, &.{ 2, alert }));
    }

    fn send(t: *Transport, level: Level, kind: u8, data: []const u8) bool {
        const keys = &t.write_keys[level];
        var header: [8]u8 = undefined;
        header[0] = kind;
        header[1] = @intCast(level);
        std.mem.writeInt(u16, header[2..4], keys.suite, .big);
        std.mem.writeInt(u32, header[4..8], @intCast(keys.length + data.len), .big);
        for ([_][]const u8{ &header, keys.bytes(), data }) |part| {
            if (part.len != 0 and c.BIO_write_all(t.bio, part.ptr, part.len) != 1) return false;
        }
        return true;
    }

    fn receive(t: *Transport, out: []u8) bool {
        var rest = out;
        while (rest.len != 0) {
            const count = c.BIO_read(t.bio, rest.ptr, @intCast(rest.len));
            if (count <= 0) return false;
            rest = rest[@intCast(count)..];
        }
        return true;
    }

    const Record = struct { kind: u8, level: Level, data: []u8 };

    /// Null at the end of the stream and for records that make no sense; the
    /// message says which. The data is good until the next call.
    fn next(t: *Transport) ?Record {
        while (true) {
            var header: [8]u8 = undefined;
            if (!t.receive(&header)) return null;
            const level = header[1];
            const length = std.mem.readInt(u32, header[4..8], .big);
            if (level >= t.read_keys.len or length > 1 << 24) {
                std.debug.print("bad record header\n", .{});
                return null;
            }
            t.record = gpa.realloc(t.record, length) catch return null;
            if (!t.receive(t.record)) return null;
            const keys = &t.read_keys[level];
            if (keys.suite == 0 and level == c.ssl_encryption_early_data) continue; // refused early data
            const suite = std.mem.readInt(u16, header[2..4], .big);
            if (suite != keys.suite or length < keys.length or !std.mem.eql(u8, t.record[0..keys.length], keys.bytes()) or
                (keys.suite == 0 and level != c.ssl_encryption_initial))
            {
                std.debug.print("record at level {d} does not match the keys\n", .{level});
                return null;
            }
            return .{ .kind = header[0], .level = level, .data = t.record[keys.length..] };
        }
    }

    pub fn deinit(t: *Transport) void {
        gpa.free(t.record);
        gpa.free(t.left);
    }

    /// Feeds the library after it asked for more.
    pub fn readHandshake(t: *Transport) bool {
        const record = t.next() orelse return false;
        return record.kind == c.SSL3_RT_HANDSHAKE and c.SSL_provide_quic_data(t.ssl, record.level, record.data.ptr, record.data.len) == 1;
    }

    pub fn write(t: *Transport, data: []const u8) c_int {
        return if (t.send(c.ssl_encryption_application, c.SSL3_RT_APPLICATION_DATA, data)) @intCast(data.len) else -1;
    }

    /// Returns what SSL_read would, and 0 at the end of the stream.
    pub fn read(t: *Transport, out: []u8) c_int {
        while (t.left.len == 0) {
            const record = t.next() orelse return 0;
            if (record.kind == c.SSL3_RT_APPLICATION_DATA) {
                t.left = gpa.dupe(u8, record.data) catch return -1;
                break;
            }
            if (record.kind != c.SSL3_RT_HANDSHAKE) return -1;
            if (c.SSL_provide_quic_data(t.ssl, record.level, record.data.ptr, record.data.len) != 1) return -1;
            if (c.SSL_in_init(t.ssl) != 0) {
                const result = c.SSL_do_handshake(t.ssl);
                if (result < 0 and c.SSL_get_error(t.ssl, result) != c.SSL_ERROR_WANT_READ) return -1;
            } else if (c.SSL_process_quic_post_handshake(t.ssl) != 1) return -1;
        }
        const count = @min(out.len, t.left.len);
        @memcpy(out[0..count], t.left[0..count]);
        const rest = gpa.dupe(u8, t.left[count..]) catch return -1;
        gpa.free(t.left);
        t.left = rest;
        return @intCast(count);
    }
};
