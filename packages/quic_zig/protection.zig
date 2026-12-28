//! Packet protection (RFC 9001 Sections 5 and 6): Initial secrets, key
//! derivation, AEAD and header protection, the Retry integrity tag and key
//! updates.
//!
//! A packet that does not authenticate is dropped and changes nothing here but
//! the count of failures. Reserved bits are looked at only after the packet
//! has authenticated.

const std = @import("std");
const assert = std.debug.assert;
const crypto = @import("crypto.zig");
const packet = @import("packet.zig");
const types = @import("types.zig");
const varint = @import("varint.zig");

const Suite = crypto.Suite;
const Hash = crypto.Hash;
const Provider = crypto.Provider;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const HkdfSha384 = std.crypto.kdf.hkdf.Hkdf(std.crypto.auth.hmac.sha2.HmacSha384);
const secureZero = std.crypto.secureZero;

pub const secret_length_max = 48;

/// The encryption levels, in the order in which their keys become available.
/// `early_data` is 0-RTT. Its packets share the application space.
pub const Level = enum(u2) {
    initial,
    early_data,
    handshake,
    application,

    pub fn space(level: Level) types.Space {
        return switch (level) {
            .initial => .initial,
            .handshake => .handshake,
            .early_data, .application => .application,
        };
    }

    pub fn packetType(level: Level) packet.Type {
        return switch (level) {
            .initial => .initial,
            .early_data => .zero_rtt,
            .handshake => .handshake,
            .application => .one_rtt,
        };
    }
};

/// HKDF-Expand-Label (RFC 8446 Section 7.1) with an empty context.
pub fn expandLabel(hash: Hash, secret: []const u8, comptime label: []const u8, out: []u8) void {
    const full = "tls13 " ++ label;
    var info: [2 + 1 + full.len + 1]u8 = undefined;
    std.mem.writeInt(u16, info[0..2], @intCast(out.len), .big);
    info[2] = full.len;
    info[3..][0..full.len].* = full.*;
    info[3 + full.len] = 0;
    switch (hash) {
        .sha256 => HkdfSha256.expand(out, &info, secret[0..32].*),
        .sha384 => HkdfSha384.expand(out, &info, secret[0..48].*),
    }
}

const initial_salt = [20]u8{
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
};

pub const InitialSecrets = struct { client: [32]u8, server: [32]u8 };

/// `dcid` is the Destination Connection ID of the client's first Initial, or
/// of its first Initial after a Retry.
pub fn initialSecrets(dcid: []const u8) InitialSecrets {
    const common = HkdfSha256.extract(&initial_salt, dcid);
    var secrets: InitialSecrets = undefined;
    expandLabel(.sha256, &common, "client in", &secrets.client);
    expandLabel(.sha256, &common, "server in", &secrets.server);
    return secrets;
}

/// AEAD key and IV of one direction and key phase.
const PacketKey = struct {
    aead: crypto.Aead,
    iv: [crypto.nonce_length]u8,
    /// Packets protected with this key.
    used: u64 = 0,

    fn init(provider: ?Provider, suite: Suite, secret: []const u8) crypto.Error!PacketKey {
        var key: [crypto.key_length_max]u8 = undefined;
        defer secureZero(u8, &key);
        const used_key = key[0..suite.keyLength()];
        expandLabel(suite.hash(), secret, "quic key", used_key);
        var k: PacketKey = .{ .aead = try .init(provider, suite, used_key), .iv = undefined };
        expandLabel(suite.hash(), secret, "quic iv", &k.iv);
        return k;
    }

    fn deinit(k: *PacketKey) void {
        k.aead.deinit();
        secureZero(u8, &k.iv);
        k.* = undefined;
    }

    fn nonce(k: *const PacketKey, pn: u64) [crypto.nonce_length]u8 {
        var n = k.iv;
        for (n[4..], std.mem.toBytes(std.mem.nativeToBig(u64, pn))) |*b, p| b.* ^= p;
        return n;
    }
};

fn headerCipher(provider: ?Provider, suite: Suite, secret: []const u8) crypto.Error!crypto.HeaderCipher {
    var key: [crypto.key_length_max]u8 = undefined;
    defer secureZero(u8, &key);
    const used_key = key[0..suite.keyLength()];
    expandLabel(suite.hash(), secret, "quic hp", used_key);
    return .init(provider, suite, used_key);
}

pub const SealError = error{
    /// The key has protected as many packets as it may.
    AeadLimitReached,
    /// The provider failed.
    InternalError,
};

/// Protects `bytes`, a header, a payload and room for the tag. The packet
/// number and payload together must have at least four octets.
fn sealPacket(key: *PacketKey, header: *const crypto.HeaderCipher, limit: u64, bytes: []u8, pn_offset: usize, pn_length: usize, pn: u64) SealError!void {
    const payload_start = pn_offset + pn_length;
    const payload_end = bytes.len - crypto.tag_length;
    assert(payload_end >= pn_offset + packet.packet_number_length_max);
    if (key.used >= limit) return error.AeadLimitReached;
    key.used += 1;
    const nonce = key.nonce(pn);
    key.aead.seal(&nonce, bytes[0..payload_start], bytes[payload_start..payload_end], bytes[payload_end..][0..crypto.tag_length]) catch
        return error.InternalError;
    const mask = header.mask(bytes[pn_offset + packet.packet_number_length_max ..][0..crypto.sample_length]) catch return error.InternalError;
    bytes[0] ^= mask[0] & protectedBits(bytes[0]);
    for (bytes[pn_offset..][0..pn_length], mask[1..][0..pn_length]) |*b, m| b.* ^= m;
}

fn protectedBits(first: u8) u8 {
    return if (first & packet.long_form != 0) 0x0f else 0x1f;
}

pub const OpenError = error{
    /// The packet is too short or not authentic. It changes no state.
    Discarded,
    /// An authentic packet has reserved bits set.
    ProtocolViolation,
    /// More packets failed to authenticate than the connection may accept.
    AeadLimitReached,
    /// The provider failed.
    InternalError,
    /// The peer updated its keys again without waiting for an acknowledgment.
    KeyUpdateError,
};

pub const Opened = struct {
    pn: u64,
    payload: []u8,
    /// Protected with keys of the previous phase.
    previous_phase: bool = false,
    /// The first packet of a key phase that the peer began.
    updated_keys: bool = false,
};

const Unmasked = struct { pn: u64, payload_start: usize };

/// Removes header protection in place.
fn unmask(header: *const crypto.HeaderCipher, bytes: []u8, pn_offset: usize, largest: ?u64) OpenError!Unmasked {
    const sample_start = pn_offset + packet.packet_number_length_max;
    if (bytes.len < sample_start + crypto.sample_length) return error.Discarded;
    const mask = header.mask(bytes[sample_start..][0..crypto.sample_length]) catch return error.InternalError;
    bytes[0] ^= mask[0] & protectedBits(bytes[0]);
    const pn_length = @as(usize, bytes[0] & 3) + 1;
    var truncated: u32 = 0;
    for (bytes[pn_offset..][0..pn_length], mask[1..][0..pn_length]) |*b, m| {
        b.* ^= m;
        truncated = truncated << 8 | b.*;
    }
    return .{
        .pn = packet.decodePacketNumber(largest, truncated, pn_length),
        .payload_start = pn_offset + pn_length,
    };
}

/// The number of packets that failed to authenticate during a connection,
/// which all its keys share (RFC 9001 Section 6.6).
pub const Failures = struct {
    count: u64 = 0,

    fn add(f: *Failures, limit: u64) OpenError {
        f.count += 1;
        return if (f.count > limit) error.AeadLimitReached else error.Discarded;
    }
};

fn openWith(key: *const PacketKey, bytes: []u8, unmasked: Unmasked) ?[]u8 {
    const payload_end = bytes.len - crypto.tag_length;
    const nonce = key.nonce(unmasked.pn);
    const payload = bytes[unmasked.payload_start..payload_end];
    if (!key.aead.open(&nonce, bytes[0..unmasked.payload_start], payload, bytes[payload_end..][0..crypto.tag_length])) return null;
    return payload;
}

fn checkReserved(first: u8) error{ProtocolViolation}!void {
    const reserved = if (first & packet.long_form != 0) packet.long_reserved_bits else packet.short_reserved_bits;
    if (first & reserved != 0) return error.ProtocolViolation;
}

/// Keys of one direction at a level that has no key updates.
pub const Keys = struct {
    suite: Suite,
    key: PacketKey,
    header: crypto.HeaderCipher,
    /// Only tests lower the limits.
    confidentiality_limit: u64,
    integrity_limit: u64,

    pub fn init(provider: ?Provider, suite: Suite, secret: []const u8) crypto.Error!Keys {
        assert(secret.len == suite.hash().length());
        var key: PacketKey = try .init(provider, suite, secret);
        errdefer key.deinit();
        const header = try headerCipher(provider, suite, secret);
        return .{
            .suite = suite,
            .key = key,
            .header = header,
            .confidentiality_limit = suite.confidentialityLimit(),
            .integrity_limit = suite.integrityLimit(),
        };
    }

    pub fn deinit(k: *Keys) void {
        k.key.deinit();
        k.header.deinit();
        k.* = undefined;
    }

    /// Protects a complete packet in place. Its last 16 octets are for the tag.
    pub fn seal(k: *Keys, bytes: []u8, pn_offset: usize, pn_length: usize, pn: u64) SealError!void {
        try sealPacket(&k.key, &k.header, k.confidentiality_limit, bytes, pn_offset, pn_length, pn);
    }

    /// Removes the protection of one packet in place. After an error only the
    /// last 16 octets of `bytes` are as they were. `largest` is the largest
    /// packet number that was processed in the space. The caller refuses
    /// duplicates afterwards.
    pub fn open(k: *const Keys, bytes: []u8, pn_offset: usize, largest: ?u64, failures: *Failures) OpenError!Opened {
        const unmasked = try unmask(&k.header, bytes, pn_offset, largest);
        const payload = openWith(&k.key, bytes, unmasked) orelse return failures.add(k.integrity_limit);
        try checkReserved(bytes[0]);
        return .{ .pn = unmasked.pn, .payload = payload };
    }
};

/// A traffic secret, kept because the next one is derived from it.
const Secret = struct {
    bytes: [secret_length_max]u8 = @splat(0),
    len: u8,

    fn init(source: []const u8) Secret {
        var s: Secret = .{ .len = @intCast(source.len) };
        @memcpy(s.bytes[0..source.len], source);
        return s;
    }

    fn slice(s: *const Secret) []const u8 {
        return s.bytes[0..s.len];
    }

    fn next(s: *const Secret, hash: Hash) Secret {
        var n: Secret = .{ .len = s.len };
        expandLabel(hash, s.slice(), "quic ku", n.bytes[0..n.len]);
        return n;
    }

    fn wipe(s: *Secret) void {
        secureZero(u8, &s.bytes);
    }
};

/// 1-RTT keys of both directions with their updates. Reading and writing keys
/// always belong to the same key phase.
///
/// The next reading keys are made when a phase begins, so a packet with a
/// forged Key Phase bit costs the same as any other packet that is dropped.
pub const OneRtt = struct {
    provider: ?Provider,
    phase: u1 = 0,
    reader: ?Reader = null,
    writer: ?Writer = null,
    /// The peer began this phase, and no acknowledgment has left in it yet.
    unanswered: bool = false,
    /// The peer has acknowledged a packet of this phase, so a new one may begin.
    acknowledged: bool = false,

    const Reader = struct {
        suite: Suite,
        header: crypto.HeaderCipher,
        previous: ?PacketKey = null,
        current: PacketKey,
        next: PacketKey,
        /// The secret of `next`.
        secret: Secret,
        /// The lowest packet number that opened with `current`.
        lowest: ?u64 = null,
        integrity_limit: u64,
    };

    const Writer = struct {
        suite: Suite,
        header: crypto.HeaderCipher,
        current: PacketKey,
        secret: Secret,
        /// The first packet number protected with `current`.
        first: ?u64 = null,
        confidentiality_limit: u64,
    };

    pub fn init(provider: ?Provider) OneRtt {
        return .{ .provider = provider };
    }

    pub fn deinit(o: *OneRtt) void {
        if (o.reader) |*r| {
            if (r.previous) |*key| key.deinit();
            r.current.deinit();
            r.next.deinit();
            r.header.deinit();
            r.secret.wipe();
        }
        if (o.writer) |*w| {
            w.current.deinit();
            w.header.deinit();
            w.secret.wipe();
        }
        o.* = undefined;
    }

    pub fn installRead(o: *OneRtt, suite: Suite, secret: []const u8) crypto.Error!void {
        assert(o.reader == null and o.phase == 0 and secret.len == suite.hash().length());
        var current: PacketKey = try .init(o.provider, suite, secret);
        errdefer current.deinit();
        var first: Secret = .init(secret);
        defer first.wipe();
        var following = first.next(suite.hash());
        defer following.wipe();
        var next: PacketKey = try .init(o.provider, suite, following.slice());
        errdefer next.deinit();
        // A failure inside the assignment could leave `reader` half written.
        const header = try headerCipher(o.provider, suite, secret);
        o.reader = .{
            .suite = suite,
            .header = header,
            .current = current,
            .next = next,
            .secret = following,
            .integrity_limit = suite.integrityLimit(),
        };
    }

    pub fn installWrite(o: *OneRtt, suite: Suite, secret: []const u8) crypto.Error!void {
        assert(o.writer == null and o.phase == 0 and secret.len == suite.hash().length());
        var current: PacketKey = try .init(o.provider, suite, secret);
        errdefer current.deinit();
        const header = try headerCipher(o.provider, suite, secret);
        o.writer = .{
            .suite = suite,
            .header = header,
            .current = current,
            .secret = .init(secret),
            .confidentiality_limit = suite.confidentialityLimit(),
        };
    }

    /// Protects a packet whose header was written with the current `phase`.
    pub fn seal(o: *OneRtt, bytes: []u8, pn_offset: usize, pn_length: usize, pn: u64) SealError!void {
        const w = &o.writer.?;
        assert((bytes[0] & packet.key_phase_bit != 0) == (o.phase == 1));
        try sealPacket(&w.current, &w.header, w.confidentiality_limit, bytes, pn_offset, pn_length, pn);
        if (w.first == null) w.first = pn;
    }

    /// Like `Keys.open`. A packet of the next phase updates both directions.
    pub fn open(o: *OneRtt, bytes: []u8, pn_offset: usize, largest: ?u64, failures: *Failures) OpenError!Opened {
        const r = &o.reader.?;
        const unmasked = try unmask(&r.header, bytes, pn_offset, largest);
        const same_phase = (bytes[0] & packet.key_phase_bit != 0) == (o.phase == 1);
        const from_previous = !same_phase and r.previous != null and (r.lowest == null or unmasked.pn < r.lowest.?);
        const key = if (same_phase) &r.current else if (from_previous) &r.previous.? else &r.next;
        const payload = openWith(key, bytes, unmasked) orelse return failures.add(r.integrity_limit);
        try checkReserved(bytes[0]);
        const updated = !same_phase and !from_previous;
        if (updated) {
            if (o.unanswered or o.writer == null) return error.KeyUpdateError;
            o.advance() catch return error.InternalError;
            o.unanswered = true;
        }
        if (!from_previous) r.lowest = @min(r.lowest orelse unmasked.pn, unmasked.pn);
        return .{ .pn = unmasked.pn, .payload = payload, .previous_phase = from_previous, .updated_keys = updated };
    }

    /// Begins the next phase in both directions, or changes nothing.
    fn advance(o: *OneRtt) crypto.Error!void {
        const r = &o.reader.?;
        const w = &o.writer.?;
        var read_secret = r.secret.next(r.suite.hash());
        defer read_secret.wipe();
        var write_secret = w.secret.next(w.suite.hash());
        defer write_secret.wipe();
        var read_key: PacketKey = try .init(o.provider, r.suite, read_secret.slice());
        errdefer read_key.deinit();
        const write_key: PacketKey = try .init(o.provider, w.suite, write_secret.slice());

        if (r.previous) |*key| key.deinit();
        r.previous = r.current;
        r.current = r.next;
        r.next = read_key;
        r.secret = read_secret;
        r.lowest = null;
        w.current.deinit();
        w.current = write_key;
        w.secret = write_secret;
        w.first = null;
        o.phase ^= 1;
        o.acknowledged = false;
    }

    /// Whether this endpoint may begin a key update. The caller also waits
    /// until the handshake is confirmed.
    pub fn canUpdate(o: *const OneRtt) bool {
        return o.reader != null and o.writer != null and o.acknowledged;
    }

    pub fn update(o: *OneRtt) crypto.Error!void {
        assert(o.canUpdate());
        try o.advance();
        o.unanswered = false;
    }

    /// Whether the writing key is used up so far that an update is due.
    pub fn updateDue(o: *const OneRtt) bool {
        const w = &(o.writer orelse return false);
        return w.current.used >= w.confidentiality_limit / 2;
    }

    /// Whether old reading keys are kept although the peer uses the new ones.
    /// The caller drops them after about three times the PTO.
    pub fn previousIsStale(o: *const OneRtt) bool {
        const r = &(o.reader orelse return false);
        return r.previous != null and r.lowest != null;
    }

    pub fn dropPrevious(o: *OneRtt) void {
        const r = &o.reader.?;
        if (r.previous) |*key| key.deinit();
        r.previous = null;
    }

    /// The packet that was just sealed carries an acknowledgment.
    pub fn onAckSent(o: *OneRtt) void {
        o.unanswered = false;
    }

    /// `largest` is the largest number that an ACK frame in a packet opened as
    /// `opened` acknowledges.
    pub fn onAckReceived(o: *OneRtt, opened: Opened, largest: u64) error{KeyUpdateError}!void {
        const first = (o.writer orelse return).first orelse return;
        if (largest < first) return;
        // The peer has seen the new keys but did not follow (Section 6.2).
        if (opened.previous_phase) return error.KeyUpdateError;
        o.acknowledged = true;
    }
};

const retry_key = [16]u8{ 0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e };
const retry_nonce = [12]u8{ 0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb };

/// The longest Retry packet, without its tag, that a client looks at.
pub const retry_length_max = 1500;

/// `covered` is the Retry packet without its tag, `original` the Destination
/// Connection ID of the Initial that it answers (RFC 9001 Section 5.8).
fn retryTag(original: []const u8, covered: []const u8) [crypto.tag_length]u8 {
    assert(original.len <= packet.cid_length_max and covered.len <= retry_length_max);
    var pseudo: [1 + packet.cid_length_max + retry_length_max]u8 = undefined;
    var w: varint.Writer = .init(&pseudo);
    w.byte(@intCast(original.len)) catch unreachable;
    w.bytes(original) catch unreachable;
    w.bytes(covered) catch unreachable;
    var tag: [crypto.tag_length]u8 = undefined;
    std.crypto.aead.aes_gcm.Aes128Gcm.encrypt("", &tag, "", w.written(), retry_nonce, retry_key);
    return tag;
}

pub fn verifyRetry(original: []const u8, retry: packet.Retry) bool {
    if (retry.covered.len > retry_length_max) return false;
    return std.crypto.timing_safe.eql([crypto.tag_length]u8, retryTag(original, retry.covered), retry.tag.*);
}

/// Writes a complete Retry packet. `dcid` and `original` are the source and
/// destination connection IDs of the client's Initial.
pub fn writeRetry(out: []u8, dcid: []const u8, scid: []const u8, original: []const u8, token: []const u8, unused: u4) varint.Writer.Error![]u8 {
    assert(!std.mem.eql(u8, scid, original));
    var w: varint.Writer = .init(out[0..@min(out.len, retry_length_max)]);
    try packet.writeRetryHeader(&w, dcid, scid, token, unused);
    const tag = retryTag(original, w.written());
    try w.bytes(&tag);
    return w.written();
}

const testing = std.testing;

/// Both ends of one connection's 1-RTT keys.
const Pair = struct {
    a: OneRtt,
    b: OneRtt,
    failures: Failures = .{},
    pn: [2]u64 = .{ 0, 0 },

    fn init(suite: Suite) !Pair {
        const one: [48]u8 = @splat(1);
        const two: [48]u8 = @splat(2);
        const len = suite.hash().length();
        var p: Pair = .{ .a = .init(null), .b = .init(null) };
        try p.a.installWrite(suite, one[0..len]);
        try p.b.installRead(suite, one[0..len]);
        try p.b.installWrite(suite, two[0..len]);
        try p.a.installRead(suite, two[0..len]);
        return p;
    }

    fn deinit(p: *Pair) void {
        p.a.deinit();
        p.b.deinit();
    }

    fn sealed(o: *OneRtt, out: *[64]u8, pn: u64) ![]u8 {
        var w: varint.Writer = .init(out);
        try packet.writeShortHeader(&w, .{ .dcid = "cid", .pn = pn, .pn_length = 2, .key_phase = o.phase });
        try w.bytes("payload");
        try w.bytes(&@as([16]u8, @splat(0)));
        try o.seal(w.written(), 4, 2, pn);
        return w.written();
    }

    fn send(p: *Pair, from_a: bool) !Opened {
        var out: [64]u8 = undefined;
        const i = @intFromBool(from_a);
        const pn = p.pn[i];
        p.pn[i] += 1;
        const bytes = try sealed(if (from_a) &p.a else &p.b, &out, pn);
        const opened = try (if (from_a) &p.b else &p.a).open(bytes, 4, if (pn == 0) null else pn - 1, &p.failures);
        try testing.expectEqualStrings("payload", opened.payload);
        try testing.expectEqual(pn, opened.pn);
        return opened;
    }
};

test "keys update from either side and old packets still open" {
    for (std.enums.values(Suite)) |suite| {
        var p: Pair = try .init(suite);
        defer p.deinit();
        try testing.expect(!p.a.canUpdate());
        _ = try p.send(true);
        // A packet of the first phase that arrives late.
        var late: [64]u8 = undefined;
        const late_bytes = try Pair.sealed(&p.a, &late, p.pn[1]);
        const late_pn = p.pn[1];
        p.pn[1] += 1;
        const answer = try p.send(false);
        try p.a.onAckReceived(answer, 0);
        try testing.expect(p.a.canUpdate());

        try p.a.update();
        try testing.expect(!p.a.canUpdate());
        // The peer has not updated yet, and its packets open.
        try testing.expect((try p.send(false)).previous_phase);
        try testing.expect(!p.a.previousIsStale());
        try testing.expect((try p.send(true)).updated_keys);
        try testing.expectEqual(1, p.b.phase);
        const old = try p.b.open(late_bytes, 4, late_pn + 1, &p.failures);
        try testing.expect(old.previous_phase and old.pn == late_pn);
        p.b.onAckSent();
        const new = try p.send(false);
        try testing.expect(!new.previous_phase and !new.updated_keys);
        try testing.expect(p.a.previousIsStale());
        p.a.dropPrevious();
        try p.a.onAckReceived(new, p.pn[1] - 1);

        // Two more phases, the first from the other side.
        const third = try p.send(true);
        try p.b.onAckReceived(third, p.pn[0] - 1);
        try p.b.update();
        try testing.expect((try p.send(false)).updated_keys);
        p.a.onAckSent();
        try p.b.onAckReceived(try p.send(true), p.pn[0] - 1);
        try p.b.update();
        try testing.expect((try p.send(false)).updated_keys);
        try testing.expectEqual(1, p.a.phase);
        try testing.expectEqual(0, p.failures.count);
    }
}

test "key updates that break the rules end the connection" {
    var p: Pair = try .init(.aes_128_gcm_sha256);
    defer p.deinit();
    _ = try p.send(true);
    try p.a.advance();
    try testing.expect((try p.send(true)).updated_keys);
    // A second update before the first was answered.
    try p.a.advance();
    try testing.expectError(error.KeyUpdateError, p.send(true));

    var q: Pair = try .init(.aes_128_gcm_sha256);
    defer q.deinit();
    try q.a.advance();
    _ = try q.send(true);
    // An acknowledgment of the new phase under the old keys.
    try testing.expectError(error.KeyUpdateError, q.a.onAckReceived(.{ .pn = 0, .payload = "", .previous_phase = true }, 0));
}

test "a packet that is not authentic changes only the failure count" {
    var p: Pair = try .init(.chacha20_poly1305_sha256);
    defer p.deinit();
    var out: [64]u8 = undefined;
    const bytes = try Pair.sealed(&p.a, &out, 0);
    var copy: [64]u8 = undefined;
    const before = p.b;
    for (0..bytes.len) |i| for (0..8) |bit| {
        // The other header form would not get here, and the fixed and spin bits
        // are covered by the tag only.
        if (i == 0 and bit == 7) continue;
        @memcpy(copy[0..bytes.len], bytes);
        copy[i] ^= @as(u8, 1) << @intCast(bit);
        const tail = copy[bytes.len - 16 ..][0..16].*;
        try testing.expectError(error.Discarded, p.b.open(copy[0..bytes.len], 4, null, &p.failures));
        try testing.expectEqualSlices(u8, &tail, copy[bytes.len - 16 ..][0..16]);
    };
    try testing.expectEqual(bytes.len * 8 - 1, p.failures.count);
    try testing.expectEqual(before.phase, p.b.phase);
    try testing.expect(p.b.reader.?.lowest == null and p.b.reader.?.previous == null and !p.b.unanswered);
    for (0..bytes.len) |cut| {
        @memcpy(copy[0..cut], bytes[0..cut]);
        try testing.expectError(error.Discarded, p.b.open(copy[0..cut], 4, null, &p.failures));
    }
    _ = try p.b.open(bytes, 4, null, &p.failures);
}

test "reserved bits end the connection only if the packet is authentic" {
    const secret: [32]u8 = @splat(5);
    var p: Pair = try .init(.aes_128_gcm_sha256);
    defer p.deinit();
    var keys: Keys = try .init(null, .aes_128_gcm_sha256, &secret);
    defer keys.deinit();
    for ([_]bool{ true, false }) |long| for ([_]bool{ true, false }) |authentic| {
        var out: [64]u8 = undefined;
        var w: varint.Writer = .init(&out);
        if (long) {
            try packet.writeLongHeader(&w, .{ .type = .handshake, .dcid = "cid", .scid = "", .pn = 0, .pn_length = 1 });
        } else {
            try packet.writeShortHeader(&w, .{ .dcid = "cid", .pn = 0, .pn_length = 1, .key_phase = 0 });
        }
        out[0] |= if (long) 0x04 else 0x10;
        const pn_offset = w.pos - 1;
        try w.bytes("payload" ++ "tag tag tag tag ");
        const bytes = w.written();
        if (long) try keys.seal(bytes, pn_offset, 1, 0) else try p.a.seal(bytes, pn_offset, 1, 0);
        if (!authentic) bytes[bytes.len - 1] ^= 1;
        const result = if (long) keys.open(bytes, pn_offset, null, &p.failures) else p.b.open(bytes, pn_offset, null, &p.failures);
        try testing.expectError(if (authentic) error.ProtocolViolation else error.Discarded, result);
    };
}

test "AEAD limits stop a key and a connection" {
    const secret: [32]u8 = @splat(5);
    var keys: Keys = try .init(null, .aes_128_gcm_sha256, &secret);
    defer keys.deinit();
    try testing.expectEqual(1 << 23, keys.confidentiality_limit);
    try testing.expectEqual(1 << 52, keys.integrity_limit);
    keys.confidentiality_limit = 2;
    keys.integrity_limit = 2;
    var bytes: [40]u8 = @splat(0xc0);
    try keys.seal(&bytes, 7, 1, 0);
    try keys.seal(&bytes, 7, 1, 1);
    try testing.expectError(error.AeadLimitReached, keys.seal(&bytes, 7, 1, 2));
    var failures: Failures = .{};
    try testing.expectError(error.Discarded, keys.open(&bytes, 7, null, &failures));
    try testing.expectError(error.Discarded, keys.open(&bytes, 7, null, &failures));
    try testing.expectError(error.AeadLimitReached, keys.open(&bytes, 7, null, &failures));

    var p: Pair = try .init(.aes_256_gcm_sha384);
    defer p.deinit();
    p.a.writer.?.confidentiality_limit = 4;
    _ = try p.send(true);
    try testing.expect(!p.a.updateDue());
    _ = try p.send(true);
    try testing.expect(p.a.updateDue());
    // An update gives the new key a count of its own.
    try p.a.onAckReceived(try p.send(false), 1);
    try p.a.update();
    try testing.expect(!p.a.updateDue());
    for (0..4) |_| _ = try p.send(true);
    try testing.expectError(error.AeadLimitReached, p.send(true));
}

test "a Retry of any other connection or content is refused" {
    var out: [256]u8 = undefined;
    const bytes = try writeRetry(&out, "client", "server", "original", "a token", 5);
    try testing.expect(verifyRetry("original", (try packet.parse(bytes, 0)).retry));
    try testing.expect(!verifyRetry("Original", (try packet.parse(bytes, 0)).retry));
    for (0..bytes.len) |i| {
        bytes[i] ^= 0x01;
        defer bytes[i] ^= 0x01;
        switch (packet.parse(bytes, 0) catch continue) {
            .retry => |retry| try testing.expect(!verifyRetry("original", retry)),
            else => {},
        }
    }
    for (0..bytes.len) |room| {
        var small: [256]u8 = undefined;
        try testing.expectError(error.NoSpaceLeft, writeRetry(small[0..room], "client", "server", "original", "a token", 5));
    }
}

/// A provider that allocates every context, as one on top of a C library does.
const AllocatingProvider = struct {
    gpa: std.mem.Allocator,

    fn provider(p: *AllocatingProvider) Provider {
        return .{ .ptr = p, .vtable = &.{
            .createAead = create(crypto.Aead),
            .destroyAead = destroy(crypto.Aead),
            .seal = seal,
            .open = open,
            .createHeader = create(crypto.HeaderCipher),
            .destroyHeader = destroy(crypto.HeaderCipher),
            .mask = mask,
        } };
    }

    fn create(comptime T: type) fn (*anyopaque, Suite, []const u8) crypto.Error!*anyopaque {
        return struct {
            fn call(ptr: *anyopaque, suite: Suite, key: []const u8) crypto.Error!*anyopaque {
                const p: *AllocatingProvider = @ptrCast(@alignCast(ptr));
                const context = try p.gpa.create(T);
                context.* = T.init(null, suite, key) catch unreachable;
                return context;
            }
        }.call;
    }

    fn destroy(comptime T: type) fn (*anyopaque, *anyopaque) void {
        return struct {
            fn call(ptr: *anyopaque, context: *anyopaque) void {
                const p: *AllocatingProvider = @ptrCast(@alignCast(ptr));
                const c: *T = @ptrCast(@alignCast(context));
                c.deinit();
                p.gpa.destroy(c);
            }
        }.call;
    }

    fn seal(_: *anyopaque, context: *anyopaque, nonce: *const [12]u8, additional: []const u8, data: []u8, tag: *[16]u8) crypto.Error!void {
        const c: *crypto.Aead = @ptrCast(@alignCast(context));
        return c.seal(nonce, additional, data, tag);
    }

    fn open(_: *anyopaque, context: *anyopaque, nonce: *const [12]u8, additional: []const u8, data: []u8, tag: *const [16]u8) bool {
        const c: *crypto.Aead = @ptrCast(@alignCast(context));
        return c.open(nonce, additional, data, tag);
    }

    fn mask(_: *anyopaque, context: *anyopaque, sample: *const [16]u8, out: *[5]u8) crypto.Error!void {
        const c: *crypto.HeaderCipher = @ptrCast(@alignCast(context));
        out.* = try c.mask(sample);
    }
};

fn useProvider(gpa: std.mem.Allocator) !void {
    const secret: [32]u8 = @splat(1);
    var p: AllocatingProvider = .{ .gpa = gpa };
    var keys: Keys = try .init(p.provider(), .aes_128_gcm_sha256, &secret);
    defer keys.deinit();
    var a: OneRtt = .init(p.provider());
    defer a.deinit();
    try a.installWrite(.chacha20_poly1305_sha256, &secret);
    try a.installRead(.chacha20_poly1305_sha256, &secret);
    var b: OneRtt = .init(null);
    defer b.deinit();
    try b.installWrite(.chacha20_poly1305_sha256, &secret);
    try b.installRead(.chacha20_poly1305_sha256, &secret);

    var failures: Failures = .{};
    var out: [64]u8 = undefined;
    for (0..3) |pn| {
        // Both providers understand each other in both directions.
        _ = try b.open(try Pair.sealed(&a, &out, pn), 4, null, &failures);
        b.onAckSent();
        const opened = a.open(try Pair.sealed(&b, &out, pn), 4, null, &failures) catch |err| return switch (err) {
            error.InternalError => error.OutOfMemory,
            else => err,
        };
        try a.onAckReceived(opened, pn);
        const phase = a.phase;
        a.update() catch |err| {
            // The old keys stay in use as if nothing had happened.
            try testing.expectEqual(phase, a.phase);
            _ = try b.open(try Pair.sealed(&a, &out, pn + 1), 4, null, &failures);
            return err;
        };
    }
}

test "an external provider is used for everything, and its failures leak nothing" {
    try testing.checkAllAllocationFailures(testing.allocator, useProvider, .{});
}
