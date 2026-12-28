//! Calls in a random order over a transport that moves a few bytes at a time,
//! blocks, ends and breaks.

const std = @import("std");
const c = @import("harness_c");
const oracle = @import("oracle.zig");

const Outcome = oracle.Outcome;
const Pair = oracle.Pair;
const Role = oracle.Role;
const Trace = oracle.Trace;
const Version = oracle.Version;
const unlimited = oracle.unlimited;

const scripts = 40;
const steps = 70;
const longest = 40_000;

const Mode = enum(u32) {
    plain = 0,
    partial = c.SSL_MODE_ENABLE_PARTIAL_WRITE,
    moving = c.SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER,
    partial_moving = c.SSL_MODE_ENABLE_PARTIAL_WRITE | c.SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER,
};

/// What may happen besides reading and writing.
const Theme = enum { close, rekey, damage };

pub fn run(trace: *Trace, files: *const oracle.Files) void {
    const client_ctx = files.clientContext("ca-one.pem");
    defer c.SSL_CTX_free(client_ctx);
    // An RSA signature has the same length every time.
    const server_ctx = oracle.serverContext();
    defer c.SSL_CTX_free(server_ctx);
    if (!files.server_rsa.use(server_ctx)) oracle.fatal("no server certificate", .{});
    // The mode is set for each connection.
    _ = c.SSL_CTX_clear_mode(client_ctx, @backingInt(Mode.partial_moving));

    for (std.enums.values(Version)) |version| for (std.enums.values(Role)) |role| {
        for (std.enums.values(Theme)) |theme| {
            if (theme == .rekey and version != .tls13) continue;
            for (std.enums.values(Mode)) |mode| for (0..scripts) |number| {
                if (!trace.begin("io/{t}/{t}/{t}/{t}/{d}", .{ version, role, theme, mode, number })) continue;
                var talk: Talk = undefined;
                talk.init(trace, client_ctx, server_ctx, version, role, mode);
                defer talk.pair.deinit();
                var hash = std.hash.Wyhash.init(trace.seed);
                hash.update(std.mem.asBytes(&[_]u32{ @backingInt(version), @backingInt(role), @backingInt(theme), @backingInt(mode), @intCast(number) }));
                talk.random = .init(hash.final());
                talk.script(theme);
            };
        }
        fixed(trace, client_ctx, server_ctx, version, role);
        for ([_]Via{ .handshake, .read, .write }) |via| for ([_]usize{ 1, 7, 100, 1000 }) |piece| {
            if (!trace.begin("io/{t}/{t}/handshake/{t}/{d}", .{ version, role, via, piece })) continue;
            slowHandshake(trace, client_ctx, server_ctx, version, role, via, piece);
        };
        for ([_]usize{ 0, 1, 4, 5, 6, 40, 90 }) |count| {
            if (!trace.begin("io/{t}/{t}/handshake-end/{d}", .{ version, role, count })) continue;
            cutHandshake(trace, client_ctx, server_ctx, version, role, count);
        }
    };
    for (std.enums.values(Role)) |role| for (noises) |noise| {
        if (!trace.begin("io/noise/{t}/{s}", .{ role, noise.name })) continue;
        var pair: Pair = undefined;
        pair.init(client_ctx, server_ctx, null);
        defer pair.deinit();
        const subject = pair.side(role);
        subject.step();
        subject.wire.in.put(noise.bytes);
        subject.wire.in.ended = true;
        for (0..2) |_| trace.line("{f}", .{Outcome.of(subject.ssl, c.SSL_do_handshake(subject.ssl))});
        trace.line("shutdown {f}", .{Outcome.of(subject.ssl, c.SSL_shutdown(subject.ssl))});
    };
}

const noises = [_]struct { name: []const u8, bytes: []const u8 }{
    .{ .name = "http", .bytes = "GET / HTTP/1.1\r\nHost: one.test\r\n\r\n" },
    .{ .name = "http-proxy", .bytes = "CONNECT one.test:443 HTTP/1.1\r\n\r\n" },
    .{ .name = "text", .bytes = "220 ready for commands\r\n" },
    .{ .name = "zeros", .bytes = &@as([64]u8, @splat(0)) },
    .{ .name = "sslv2", .bytes = "\x80\x2e\x01\x03\x01\x00\x15\x00\x00\x00\x10" ++ @as([37]u8, @splat(0x2f)) },
    .{ .name = "application-data", .bytes = "\x17\x03\x03\x00\x05hello" },
    .{ .name = "empty-record", .bytes = "\x16\x03\x01\x00\x00" },
    .{ .name = "long-record", .bytes = "\x16\x03\x01\xff\xff" ++ @as([64]u8, @splat(1)) },
    .{ .name = "alert", .bytes = "\x15\x03\x01\x00\x02\x02\x28" },
    .{ .name = "alert-warning", .bytes = "\x15\x03\x01\x00\x02\x01\x5a" },
    .{ .name = "alert-close", .bytes = "\x15\x03\x01\x00\x02\x01\x00" },
    .{ .name = "alert-short", .bytes = "\x15\x03\x01\x00\x01\x02" },
    .{ .name = "wrong-message", .bytes = "\x16\x03\x03\x00\x04\x14\x00\x00\x00" },
    .{ .name = "long-message", .bytes = "\x16\x03\x03\x00\x04\x01\xff\xff\xff" },
};

/// Byte number `at` of everything one side ever sends.
fn streamByte(at: usize) u8 {
    return @truncate(at *% 31 +% (at >> 8));
}

fn fill(out: []u8, start: usize) void {
    for (out, start..) |*byte, at| byte.* = streamByte(at);
}

const Amount = struct {
    count: usize,

    pub fn format(amount: Amount, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        if (amount.count == unlimited) return writer.writeAll("all");
        try writer.print("{d}", .{amount.count});
    }
};

/// The end under test and its peer, whose transport never blocks.
const Talk = struct {
    trace: *Trace,
    pair: Pair,
    subject: *oracle.End,
    peer: *oracle.End,
    random: std.Random.DefaultPrng = .init(0),
    number: usize = 0,
    /// Bytes that SSL_write said it took.
    sent: usize = 0,
    /// Length of a write that has to be repeated.
    unfinished: ?usize = null,
    /// Which of two copies of the same bytes that write used.
    copy: u1 = 0,
    received: usize = 0,
    peer_sent: usize = 0,
    peer_received: usize = 0,
    theme: Theme = .close,
    /// One side has ended the connection with an alert. What it may still do
    /// differs between the backends, which `fixed` shows case by case.
    over: bool = false,
    /// The same for the peer.
    gave_up: bool = false,

    var copies: [2][longest * 2]u8 = undefined;
    var input: [longest]u8 = undefined;

    fn init(talk: *Talk, trace: *Trace, client_ctx: *c.SSL_CTX, server_ctx: *c.SSL_CTX, version: Version, role: Role, mode: Mode) void {
        talk.* = .{ .trace = trace, .pair = undefined, .subject = undefined, .peer = undefined };
        talk.pair.init(client_ctx, server_ctx, version);
        talk.subject = talk.pair.side(role);
        talk.peer = talk.pair.side(role.other());
        _ = c.SSL_set_mode(talk.subject.ssl, @backingInt(mode));
        oracle.setName(talk.pair.client.ssl, "one.test");
        talk.pair.handshake();
        const first = talk.pair.exchange();
        if (first.client == null or first.server == null) oracle.fatal("no connection to test", .{});
    }

    fn below(talk: *Talk, limit: usize) usize {
        return talk.random.random().uintLessThan(usize, limit);
    }

    fn budget(talk: *Talk) usize {
        return switch (talk.below(9)) {
            0 => 0,
            1 => 1 + talk.below(5),
            2 => 6 + talk.below(24),
            3 => talk.below(400),
            4 => talk.below(8000),
            5 => talk.below(30_000),
            else => unlimited,
        };
    }

    fn length(talk: *Talk) usize {
        return switch (talk.below(8)) {
            // Without data, only a KeyUpdate decides what a write returns.
            0 => if (talk.theme == .rekey) 1 else talk.below(3),
            1, 2, 3 => 1 + talk.below(200),
            4, 5 => 1 + talk.below(5000),
            6 => 16_384 - 2 + talk.below(5),
            else => 1 + talk.below(longest),
        };
    }

    fn throttle(talk: *Talk) void {
        talk.subject.wire.readable = talk.budget();
        talk.subject.wire.writable = talk.budget();
        talk.subject.wire.piece = switch (talk.below(4)) {
            0 => 1 + talk.below(9),
            1 => 1 + talk.below(2000),
            else => unlimited,
        };
        // Backends may send a KeyUpdate with one record or with the next, so
        // a limit in between would not stop both at the same place.
        if (talk.theme == .rekey) {
            const wire = &talk.subject.wire;
            if (wire.writable != 0) wire.writable = unlimited;
            if (wire.readable != 0) wire.readable = unlimited;
        }
    }

    fn free(talk: *Talk) void {
        talk.subject.wire.readable = unlimited;
        talk.subject.wire.writable = unlimited;
        talk.subject.wire.piece = unlimited;
    }

    /// Writes down a call and everything a caller can ask afterwards.
    fn note(talk: *Talk, comptime format: []const u8, arguments: anytype, outcome: Outcome) void {
        const ssl = talk.subject.ssl;
        talk.trace.print("  {d} ", .{talk.number});
        talk.trace.print(format, arguments);
        // Reading ends for good only with an alert, sent or received.
        if (talk.theme == .damage and outcome.code == c.SSL_ERROR_SSL and c.SSL_get_shutdown(ssl) & c.SSL_RECEIVED_SHUTDOWN != 0) talk.over = true;
        talk.trace.print(" -> {f} pending={d} more={d} shutdown={d}\n", .{ outcome, c.SSL_pending(ssl), c.SSL_has_pending(ssl), c.SSL_get_shutdown(ssl) });
    }

    fn script(talk: *Talk, theme: Theme) void {
        talk.theme = theme;
        for (0..steps) |number| {
            talk.number = number;
            talk.throttle();
            const wire = &talk.subject.wire;
            const late = number > steps / 2;
            switch (if (talk.over) talk.below(8) else talk.below(20)) {
                0...5 => talk.read(talk.length(), .{ .count = wire.readable }),
                6, 7 => talk.peek(talk.length()),
                8...12 => talk.write(talk.length()),
                13...15 => talk.peerWrite(talk.length()),
                16 => talk.peerRead(),
                17 => switch (theme) {
                    .close => if (late and talk.unfinished == null) talk.shutdown(),
                    .rekey => talk.peerRekey(),
                    .damage => if (late) talk.damage(),
                },
                18 => switch (theme) {
                    .close => if (late) talk.peerShutdown(),
                    .rekey => talk.rekey(),
                    .damage => if (late) talk.peerAlert(),
                },
                else => if (late and talk.below(3) == 0) switch (theme) {
                    .close => talk.peerEnd(),
                    .rekey => talk.peerRead(),
                    .damage => talk.breakWire(),
                },
            }
        }
        talk.finish();
    }

    fn finish(talk: *Talk) void {
        talk.number = steps;
        talk.free();
        if (talk.unfinished) |left| if (!talk.over) talk.writeCopy(left, talk.copy);
        for (0..200) |_| {
            const outcome = talk.subject.read(&input);
            if (outcome.result <= 0) {
                talk.note("last read", .{}, outcome);
                break;
            }
            talk.take(input[0..@intCast(outcome.result)]);
        }
        if (!talk.over) talk.peerRead();
        talk.trace.line("sent {d} received {d} of {d}, peer received {d}", .{ talk.sent, talk.received, talk.peer_sent, talk.peer_received });
    }

    fn take(talk: *Talk, bytes: []const u8) void {
        for (bytes, talk.received..) |byte, at| {
            if (byte != streamByte(at)) return talk.trace.line("WRONG BYTE {d}", .{at});
        }
        talk.received += bytes.len;
    }

    fn read(talk: *Talk, count: usize, readable: Amount) void {
        const outcome = talk.subject.read(input[0..count]);
        talk.note("read {d}, {f} arrive", .{ count, readable }, outcome);
        if (outcome.result > 0) talk.take(input[0..@intCast(outcome.result)]);
    }

    fn peek(talk: *Talk, count: usize) void {
        const outcome: Outcome = .of(talk.subject.ssl, c.SSL_peek(talk.subject.ssl, &input, @intCast(count)));
        talk.note("peek {d}", .{count}, outcome);
        if (outcome.result <= 0) return;
        const before = talk.received;
        talk.take(input[0..@intCast(outcome.result)]);
        talk.received = before;
    }

    fn write(talk: *Talk, wanted: usize) void {
        const before = talk.unfinished orelse return talk.writeCopy(wanted, talk.copy);
        // Mostly the same call again, as callers must.
        switch (if (talk.theme == .rekey) 9 else talk.below(10)) {
            0 => talk.writeCopy(before, talk.copy ^ 1),
            1 => talk.writeCopy(talk.below(before + 1), talk.copy),
            2 => talk.writeCopy(before + 1 + talk.below(1000), talk.copy),
            else => talk.writeCopy(before, talk.copy),
        }
    }

    fn writeCopy(talk: *Talk, count: usize, copy: u1) void {
        const bytes = copies[copy][0..count];
        fill(bytes, talk.sent);
        const writable: Amount = .{ .count = talk.subject.wire.writable };
        const outcome = talk.subject.write(bytes);
        talk.note("write {d}{s}, {f} leave", .{ count, if (copy == talk.copy) "" else " moved", writable }, outcome);
        if (outcome.result > 0) {
            talk.sent += @intCast(outcome.result);
            talk.unfinished = null;
        } else if (outcome.code == c.SSL_ERROR_WANT_WRITE) {
            talk.unfinished = count;
            talk.copy = copy;
        }
    }

    fn shutdown(talk: *Talk) void {
        const writable: Amount = .{ .count = talk.subject.wire.writable };
        const outcome: Outcome = .of(talk.subject.ssl, c.SSL_shutdown(talk.subject.ssl));
        talk.note("shutdown, {f} leave", .{writable}, outcome);
    }

    fn rekey(talk: *Talk) void {
        const kind: c_int = if (talk.below(2) == 0) c.SSL_KEY_UPDATE_REQUESTED else c.SSL_KEY_UPDATE_NOT_REQUESTED;
        talk.note("rekey {d}", .{kind}, .of(talk.subject.ssl, c.SSL_key_update(talk.subject.ssl, kind)));
    }

    fn peerRekey(talk: *Talk) void {
        const kind: c_int = if (talk.below(3) != 0) c.SSL_KEY_UPDATE_REQUESTED else c.SSL_KEY_UPDATE_NOT_REQUESTED;
        _ = c.SSL_key_update(talk.peer.ssl, kind);
        c.ERR_clear_error();
        talk.trace.line("{d} peer rekeys {d}", .{ talk.number, kind });
        // It leaves with the next record.
        talk.peerWrite(1 + talk.below(50));
    }

    fn peerWrite(talk: *Talk, wanted: usize) void {
        const count = @max(wanted, 1);
        if (talk.subject.wire.in.ended) return;
        var bytes: [longest]u8 = undefined;
        fill(bytes[0..count], talk.peer_sent);
        const outcome = talk.peer.write(bytes[0..count]);
        talk.trace.line("{d} peer writes {d} -> {f}", .{ talk.number, count, outcome });
        if (outcome.result > 0) talk.peer_sent += @intCast(outcome.result);
    }

    fn peerRead(talk: *Talk) void {
        if (talk.gave_up) return;
        while (true) {
            var bytes: [longest]u8 = undefined;
            const outcome = talk.peer.read(&bytes);
            if (outcome.result <= 0) {
                talk.trace.line("{d} peer read {d} -> {f}", .{ talk.number, talk.peer_received, outcome });
                return;
            }
            for (bytes[0..@intCast(outcome.result)]) |byte| {
                if (byte != streamByte(talk.peer_received)) talk.trace.line("WRONG BYTE {d} AT THE PEER", .{talk.peer_received});
                talk.peer_received += 1;
            }
        }
    }

    fn peerShutdown(talk: *Talk) void {
        talk.trace.line("{d} peer shuts down -> {f}", .{ talk.number, Outcome.of(talk.peer.ssl, c.SSL_shutdown(talk.peer.ssl)) });
    }

    fn peerAlert(talk: *Talk) void {
        talk.gave_up = true;
        talk.trace.line("{d} peer gives up -> {f}", .{ talk.number, Outcome.of(talk.peer.ssl, c.SSL_send_fatal_alert(talk.peer.ssl, c.SSL_AD_ACCESS_DENIED)) });
    }

    fn peerEnd(talk: *Talk) void {
        talk.subject.wire.in.ended = true;
        talk.trace.line("{d} end of input", .{talk.number});
    }

    fn breakWire(talk: *Talk) void {
        talk.subject.wire.broken = true;
        talk.trace.line("{d} output breaks", .{talk.number});
    }

    /// Changes the last byte that has not been read, if any.
    fn damage(talk: *Talk) void {
        const waiting = talk.subject.wire.in.waiting();
        if (waiting.len == 0) return;
        waiting[waiting.len - 1] ^= 1;
        talk.trace.line("{d} damage", .{talk.number});
    }
};

/// Orders of calls that a random script reaches rarely or must avoid.
fn fixed(trace: *Trace, client_ctx: *c.SSL_CTX, server_ctx: *c.SSL_CTX, version: Version, role: Role) void {
    const Case = enum {
        shutdown_twice,
        shutdown_blocked,
        shutdown_during_write,
        shutdown_after_peer,
        shutdown_with_data_waiting,
        shutdown_after_end,
        write_after_shutdown,
        write_after_peer_shutdown,
        write_after_end,
        read_after_shutdown,
        read_after_damage,
        write_after_damage,
        shutdown_after_damage,
        alert_then_calls,
        alert_blocked,
        alert_from_peer,
        empty_write,
        empty_read,
        broken_write,
        broken_shutdown,
        end_inside_record,
        quiet_shutdown,
        rekey_blocked_then_other_write,
        rekey_arrives_slowly,
        shutdown_before_handshake,
        read_before_handshake,
    };
    for (std.enums.values(Case)) |case| {
        if ((case == .rekey_blocked_then_other_write or case == .rekey_arrives_slowly) and version != .tls13) continue;
        if (!trace.begin("io/{t}/{t}/fixed/{t}", .{ version, role, case })) continue;
        var talk: Talk = undefined;
        if (case == .shutdown_before_handshake or case == .read_before_handshake) {
            var pair: Pair = undefined;
            pair.init(client_ctx, server_ctx, version);
            defer pair.deinit();
            const end = pair.side(role);
            var byte: [1]u8 = undefined;
            for (0..2) |_| {
                const outcome = if (case == .read_before_handshake) end.read(&byte) else Outcome.of(end.ssl, c.SSL_shutdown(end.ssl));
                trace.line("{f} shutdown={d}", .{ outcome, c.SSL_get_shutdown(end.ssl) });
            }
            continue;
        }
        talk.init(trace, client_ctx, server_ctx, version, role, .plain);
        defer talk.pair.deinit();
        const wire = &talk.subject.wire;
        switch (case) {
            .shutdown_twice => for (0..2) |_| talk.shutdown(),
            .shutdown_blocked => {
                wire.writable = 3;
                talk.shutdown();
                talk.shutdown();
                talk.free();
                talk.shutdown();
                talk.shutdown();
            },
            .shutdown_during_write => {
                wire.writable = 10;
                talk.writeCopy(1000, 0);
                talk.shutdown();
                talk.free();
                talk.shutdown();
                talk.writeCopy(1000, 0);
                talk.shutdown();
            },
            .shutdown_after_peer => {
                talk.peerShutdown();
                talk.read(1, .{ .count = unlimited });
                talk.shutdown();
                talk.peerShutdown();
            },
            .shutdown_with_data_waiting => {
                talk.peerWrite(10);
                talk.peerShutdown();
                for (0..3) |_| talk.shutdown();
                talk.read(10, .{ .count = unlimited });
            },
            .shutdown_after_end => {
                talk.peerEnd();
                for (0..3) |_| talk.shutdown();
            },
            .write_after_shutdown => {
                talk.shutdown();
                for (0..2) |_| talk.writeCopy(10, 0);
            },
            .write_after_peer_shutdown => {
                talk.peerShutdown();
                talk.read(1, .{ .count = unlimited });
                talk.writeCopy(10, 0);
            },
            .write_after_end => {
                talk.peerEnd();
                for (0..2) |_| talk.read(1, .{ .count = unlimited });
                talk.writeCopy(10, 0);
            },
            .read_after_shutdown => {
                talk.peerWrite(10);
                talk.shutdown();
                talk.read(5, .{ .count = unlimited });
                talk.shutdown();
                talk.read(10, .{ .count = unlimited });
                talk.peerShutdown();
                talk.read(10, .{ .count = unlimited });
                talk.shutdown();
            },
            .read_after_damage, .write_after_damage, .shutdown_after_damage => {
                talk.peerWrite(10);
                talk.damage();
                talk.read(10, .{ .count = unlimited });
                switch (case) {
                    .read_after_damage => talk.read(10, .{ .count = unlimited }),
                    .write_after_damage => talk.writeCopy(10, 0),
                    else => for (0..2) |_| talk.shutdown(),
                }
            },
            .alert_then_calls, .alert_blocked => {
                if (case == .alert_blocked) wire.writable = 3;
                for (0..2) |_| {
                    talk.note("alert", .{}, .of(talk.subject.ssl, c.SSL_send_fatal_alert(talk.subject.ssl, c.SSL_AD_ACCESS_DENIED)));
                    talk.free();
                }
                talk.peerWrite(3);
                talk.read(1, .{ .count = unlimited });
                talk.writeCopy(10, 0);
                talk.shutdown();
            },
            .alert_from_peer => {
                talk.peerWrite(3);
                talk.peerAlert();
                for (0..3) |_| talk.read(3, .{ .count = unlimited });
                talk.writeCopy(10, 0);
                talk.shutdown();
            },
            .empty_write => for (0..2) |_| {
                talk.writeCopy(0, 0);
                talk.writeCopy(5, 0);
            },
            .empty_read => {
                talk.read(0, .{ .count = unlimited });
                talk.peek(0);
                talk.peerWrite(3);
                talk.read(0, .{ .count = unlimited });
                talk.peek(0);
                talk.read(3, .{ .count = unlimited });
            },
            .broken_write => {
                talk.breakWire();
                for (0..2) |_| talk.writeCopy(10, 0);
                talk.shutdown();
                talk.read(1, .{ .count = unlimited });
            },
            .broken_shutdown => {
                talk.breakWire();
                for (0..2) |_| talk.shutdown();
            },
            .end_inside_record => {
                talk.peerWrite(100);
                wire.in.bytes.items.len -= 5;
                talk.peerEnd();
                for (0..2) |_| talk.read(100, .{ .count = unlimited });
                talk.writeCopy(10, 0);
            },
            .quiet_shutdown => {
                c.SSL_set_quiet_shutdown(talk.subject.ssl, 1);
                talk.shutdown();
                talk.peerWrite(3);
                talk.read(3, .{ .count = unlimited });
                talk.writeCopy(10, 0);
            },
            .rekey_blocked_then_other_write => {
                talk.rekey();
                wire.writable = 0;
                talk.writeCopy(100, 0);
                talk.free();
                talk.writeCopy(50, 0);
                talk.writeCopy(100, 0);
            },
            .rekey_arrives_slowly => {
                talk.peerRekey();
                // Every byte of both records blocks once.
                const last = for (0..1000) |_| {
                    wire.readable = 1;
                    const outcome = talk.subject.read(Talk.input[0..100]);
                    if (outcome.code != c.SSL_ERROR_WANT_READ) break outcome;
                } else oracle.fatal("the data never arrives", .{});
                talk.note("read 100", .{}, last);
                if (last.result > 0) talk.take(Talk.input[0..@intCast(last.result)]);
                talk.free();
                talk.writeCopy(10, 0);
            },
            .shutdown_before_handshake, .read_before_handshake => unreachable,
        }
        talk.peerRead();
    }
}

const Via = enum { handshake, read, write };

/// Every call moves at most `piece` bytes each way. How often it has to wait
/// is not compared, since the backends' messages differ in length.
fn slowHandshake(trace: *Trace, client_ctx: *c.SSL_CTX, server_ctx: *c.SSL_CTX, version: Version, role: Role, via: Via, piece: usize) void {
    var pair: Pair = undefined;
    pair.init(client_ctx, server_ctx, version);
    defer pair.deinit();
    oracle.setName(pair.client.ssl, "one.test");
    const subject = pair.side(role);
    const peer = pair.side(role.other());
    var waits: struct { read: bool = false, write: bool = false, read_after: bool = false } = .{};
    var byte: [1]u8 = undefined;
    for (0..20_000) |_| {
        subject.wire.readable = piece;
        subject.wire.writable = piece;
        const outcome = switch (via) {
            .handshake => Outcome.of(subject.ssl, c.SSL_do_handshake(subject.ssl)),
            .read => subject.read(&byte),
            .write => subject.write("s"),
        };
        switch (outcome.code) {
            c.SSL_ERROR_WANT_WRITE => waits.write = true,
            c.SSL_ERROR_WANT_READ => if (c.SSL_in_init(subject.ssl) != 0) {
                waits.read = true;
            } else {
                waits.read_after = true;
            },
            else => {
                trace.line("{f} init={d}", .{ outcome, c.SSL_in_init(subject.ssl) });
                break;
            },
        }
        if (peer.done()) {
            if (via == .read) _ = peer.write("p");
        } else peer.step();
    } else trace.line("no end", .{});
    // A flight of one backend may just fit where the other's does not.
    if (piece < 1000) trace.line("waited to read {}, to write {}, after the handshake {}", .{ waits.read, waits.write, waits.read_after });
    trace.line("peer done={}", .{peer.done()});
}

/// The input ends after `count` bytes of the peer's first flight.
fn cutHandshake(trace: *Trace, client_ctx: *c.SSL_CTX, server_ctx: *c.SSL_CTX, version: Version, role: Role, count: usize) void {
    var pair: Pair = undefined;
    pair.init(client_ctx, server_ctx, version);
    defer pair.deinit();
    oracle.setName(pair.client.ssl, "one.test");
    pair.client.step();
    if (role == .client) pair.server.step();
    const subject = pair.side(role);
    subject.wire.in.bytes.items.len = count;
    subject.wire.in.ended = true;
    for (0..2) |_| trace.line("{f}", .{Outcome.of(subject.ssl, c.SSL_do_handshake(subject.ssl))});
    var byte: [1]u8 = undefined;
    trace.line("read {f}", .{subject.read(&byte)});
    trace.line("shutdown {f} {d}", .{ Outcome.of(subject.ssl, c.SSL_shutdown(subject.ssl)), c.SSL_get_shutdown(subject.ssl) });
}
