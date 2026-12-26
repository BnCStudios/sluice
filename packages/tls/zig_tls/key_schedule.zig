//! The TLS 1.3 key schedule (RFC 8446 section 7).

const std = @import("std");
const types = @import("types.zig");

const Error = types.Error;
const HashAlgorithm = types.HashAlgorithm;
const Role = types.Role;

const Sha256 = std.crypto.hash.sha2.Sha256;
const Sha384 = std.crypto.hash.sha2.Sha384;

/// A public hash or MAC value.
pub const Digest = struct {
    bytes: [types.digest_length_max]u8 = @splat(0),
    len: u8 = 0,

    pub fn slice(d: *const Digest) []const u8 {
        return d.bytes[0..d.len];
    }
};

pub const Secret = struct {
    bytes: [types.digest_length_max]u8 = @splat(0),
    len: u8 = 0,

    pub fn slice(s: *const Secret) []const u8 {
        return s.bytes[0..s.len];
    }

    pub fn wipe(s: *Secret) void {
        std.crypto.secureZero(u8, &s.bytes);
        s.len = 0;
    }
};

pub const BinderKind = enum { resumption, external };

pub fn Hash(comptime hash: HashAlgorithm) type {
    return switch (hash) {
        .sha256 => Sha256,
        .sha384 => Sha384,
    };
}

/// HMAC over the parts, written to `out[0..hash.digestLength()]`.
pub fn hmac(hash: HashAlgorithm, key: []const u8, parts: []const []const u8, out: *[types.digest_length_max]u8) void {
    switch (hash) {
        inline else => |h| {
            const Hmac = std.crypto.auth.hmac.Hmac(Hash(h));
            var state: Hmac = .init(key);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&state));
            for (parts) |part| state.update(part);
            state.final(out[0..Hmac.mac_length]);
        },
    }
}

pub fn digest(hash: HashAlgorithm, bytes: []const u8) Digest {
    var out: Digest = .{ .len = @intCast(hash.digestLength()) };
    switch (hash) {
        inline else => |h| Hash(h).hash(bytes, out.bytes[0..Hash(h).digest_length], .{}),
    }
    return out;
}

fn extract(hash: HashAlgorithm, salt: []const u8, key_material: []const u8) Secret {
    var out: Secret = .{ .len = @intCast(hash.digestLength()) };
    hmac(hash, salt, &.{key_material}, &out.bytes);
    return out;
}

const label_prefix = "tls13 ";
const label_length_max = 255 - label_prefix.len;

fn expandLabelFits(hash: HashAlgorithm, label: []const u8, context: []const u8, out_length: usize) bool {
    return label.len <= label_length_max and context.len <= 255 and out_length <= 255 * hash.digestLength();
}

/// HKDF-Expand-Label. Lengths out of range are a mistake in the caller and
/// panic in every build mode; no peer chooses them.
pub fn hkdfExpandLabel(hash: HashAlgorithm, secret: []const u8, label: []const u8, context: []const u8, out: []u8) void {
    if (!expandLabelFits(hash, label, context, out.len)) @panic("HKDF-Expand-Label length out of range");
    const header = [_]u8{
        @intCast(out.len >> 8),
        @truncate(out.len),
        @intCast(label_prefix.len + label.len),
    };
    const context_length = [_]u8{@intCast(context.len)};
    const digest_length = hash.digestLength();

    var block: [types.digest_length_max]u8 = undefined;
    defer std.crypto.secureZero(u8, &block);
    var written: usize = 0;
    var counter: u8 = 1;
    while (written < out.len) {
        const previous = block[0..if (written == 0) 0 else digest_length];
        var next: [types.digest_length_max]u8 = undefined;
        defer std.crypto.secureZero(u8, &next);
        hmac(hash, secret, &.{ previous, &header, label_prefix, label, &context_length, context, &.{counter} }, &next);
        block = next;
        const count = @min(digest_length, out.len - written);
        @memcpy(out[written..][0..count], block[0..count]);
        written += count;
        // Wraps only after the last of at most 255 blocks.
        counter +%= 1;
    }
}

fn expandSecret(hash: HashAlgorithm, secret: []const u8, label: []const u8, context: []const u8) Secret {
    var out: Secret = .{ .len = @intCast(hash.digestLength()) };
    hkdfExpandLabel(hash, secret, label, context, out.bytes[0..out.len]);
    return out;
}

/// Holds the current one of the early, handshake and master secrets. The
/// caller asks for the secrets of a stage before it enters the next one.
pub const Schedule = struct {
    hash: HashAlgorithm,
    secret: Secret,

    /// Starts at the early secret; without a PSK its input is all zero.
    pub fn init(hash: HashAlgorithm, psk: ?[]const u8) Schedule {
        const zeros: [types.digest_length_max]u8 = @splat(0);
        const zero = zeros[0..hash.digestLength()];
        return .{ .hash = hash, .secret = extract(hash, zero, psk orelse zero) };
    }

    pub fn binderKey(s: *const Schedule, kind: BinderKind) Secret {
        return s.derive(switch (kind) {
            .resumption => "res binder",
            .external => "ext binder",
        }, digest(s.hash, "").slice());
    }

    /// `th` covers the ClientHello.
    pub fn earlyTraffic(s: *const Schedule, th: []const u8) Secret {
        return s.derive("c e traffic", th);
    }

    /// Moves from the early to the handshake secret.
    pub fn enterHandshake(s: *Schedule, shared_secret: []const u8) void {
        s.advance(shared_secret);
    }

    /// `th` covers ClientHello to ServerHello.
    pub fn handshakeTraffic(s: *const Schedule, side: Role, th: []const u8) Secret {
        return s.derive(switch (side) {
            .client => "c hs traffic",
            .server => "s hs traffic",
        }, th);
    }

    /// Moves from the handshake to the master secret.
    pub fn enterMaster(s: *Schedule) void {
        const zeros: [types.digest_length_max]u8 = @splat(0);
        s.advance(zeros[0..s.hash.digestLength()]);
    }

    /// `th` covers ClientHello to the server's Finished.
    pub fn applicationTraffic(s: *const Schedule, side: Role, th: []const u8) Secret {
        return s.derive(switch (side) {
            .client => "c ap traffic",
            .server => "s ap traffic",
        }, th);
    }

    /// `th` covers ClientHello to the server's Finished.
    pub fn exporterMaster(s: *const Schedule, th: []const u8) Secret {
        return s.derive("exp master", th);
    }

    /// `th` covers ClientHello to the client's Finished.
    pub fn resumptionMaster(s: *const Schedule, th: []const u8) Secret {
        return s.derive("res master", th);
    }

    pub fn wipe(s: *Schedule) void {
        s.secret.wipe();
    }

    fn derive(s: *const Schedule, label: []const u8, th: []const u8) Secret {
        return expandSecret(s.hash, s.secret.slice(), label, th);
    }

    fn advance(s: *Schedule, key_material: []const u8) void {
        var salt = s.derive("derived", digest(s.hash, "").slice());
        defer salt.wipe();
        s.secret.wipe();
        s.secret = extract(s.hash, salt.slice(), key_material);
    }
};

/// verify_data of a Finished message, and a PSK binder when `base_key` is a
/// binder key. Compare with `std.crypto.timing_safe`.
pub fn finishedMac(hash: HashAlgorithm, base_key: []const u8, th: []const u8) Digest {
    var key = expandSecret(hash, base_key, "finished", "");
    defer key.wipe();
    var out: Digest = .{ .len = @intCast(hash.digestLength()) };
    hmac(hash, key.slice(), &.{th}, &out.bytes);
    return out;
}

/// The traffic secret after a KeyUpdate.
pub fn nextTraffic(hash: HashAlgorithm, secret: []const u8) Secret {
    return expandSecret(hash, secret, "traffic upd", "");
}

/// The PSK that goes with one ticket. A ticket nonce has at most 255 bytes.
pub fn resumptionPsk(hash: HashAlgorithm, resumption_master: []const u8, nonce: []const u8) Secret {
    return expandSecret(hash, resumption_master, "resumption", nonce);
}

/// RFC 8446 section 7.5. An absent context equals an empty one.
pub fn exportSecret(hash: HashAlgorithm, exporter_master: []const u8, label: []const u8, context: []const u8, out: []u8) Error!void {
    if (!expandLabelFits(hash, label, "", out.len)) return error.InternalError;
    var secret = expandSecret(hash, exporter_master, label, digest(hash, "").slice());
    defer secret.wipe();
    hkdfExpandLabel(hash, secret.slice(), "exporter", digest(hash, context).slice(), out);
}

test "exporter refuses lengths that do not fit" {
    const master: [32]u8 = @splat(1);
    var out: [255 * 32 + 1]u8 = undefined;
    const label: [250]u8 = @splat('a');
    try exportSecret(.sha256, &master, label[0..249], "", out[0 .. 255 * 32]);
    try std.testing.expectError(error.InternalError, exportSecret(.sha256, &master, &label, "", out[0..32]));
    try std.testing.expectError(error.InternalError, exportSecret(.sha256, &master, "l", "", &out));
}

test "wipe clears the secret" {
    var schedule: Schedule = .init(.sha384, null);
    try std.testing.expectEqual(48, schedule.secret.slice().len);
    schedule.wipe();
    try std.testing.expect(std.mem.allEqual(u8, &schedule.secret.bytes, 0));
    try std.testing.expectEqual(0, schedule.secret.slice().len);
}
