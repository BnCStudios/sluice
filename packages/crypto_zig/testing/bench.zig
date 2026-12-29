//! Time per operation of std, of each implementation here, and of AWS-LC, on
//! one thread. Every figure is the best of several rounds, which take turns, so
//! that other work on the machine disturbs all of them alike.
//! usage: crypto-bench [rounds [text in the name]]

const std = @import("std");
const builtin = @import("builtin");
const c = @import("openssl_c");
const crypto = @import("crypto_zig");
const aws_lc = @import("aws_lc.zig");
const certificate = @import("certificate.zig");
const zig_tls = @import("zig_tls");

const Algorithm = crypto.aead.Algorithm;
const Implementation = crypto.gcm.Implementation;
const P256 = std.crypto.ecc.P256;

const nonce: [12]u8 = @splat(7);
const additional: [13]u8 = @splat(3);
var buffer: [16384]u8 = @splat(0x5a);
var tag: [16]u8 = undefined;
var key_bytes: [64]u8 = undefined;

fn now(io: std.Io) u64 {
    return @intCast(std.Io.Clock.awake.now(io).nanoseconds);
}

const Case = struct {
    name: []const u8,
    who: []const u8,
    /// Zero for a handshake operation.
    length: usize = 0,
    run: *const fn (count: usize, length: usize) anyerror!void,
    best: f64 = std.math.inf(f64),
};

fn StdGcm(comptime Gcm: type) type {
    return struct {
        fn run(count: usize, length: usize) anyerror!void {
            for (0..count) |_| Gcm.encrypt(buffer[0..length], &tag, buffer[0..length], &additional, nonce, key_bytes[0..Gcm.key_length].*);
        }
    };
}

fn Ours(comptime algorithm: Algorithm, comptime implementation: ?Implementation) type {
    return struct {
        fn run(count: usize, length: usize) anyerror!void {
            const bytes = key_bytes[0..algorithm.keyLength()];
            if (implementation) |i| {
                var key: crypto.gcm.Key = undefined;
                try key.initFor(i, bytes);
                for (0..count) |_| try key.seal(&nonce, &additional, buffer[0..length], buffer[0..length], &tag);
            } else {
                var aead: crypto.aead.Aead = undefined;
                try aead.init(algorithm, bytes);
                for (0..count) |_| try aead.seal(&nonce, &additional, buffer[0..length], buffer[0..length], &tag);
            }
        }
    };
}

fn AwsLc(comptime algorithm: Algorithm) type {
    return struct {
        fn run(count: usize, length: usize) anyerror!void {
            const aead: aws_lc.Aead = try .init(algorithm, key_bytes[0..algorithm.keyLength()]);
            defer aead.deinit();
            for (0..count) |_| try aead.seal(&nonce, &additional, buffer[0..length], buffer[0..length], &tag);
        }
    };
}

const scalar = key_bytes[0..32];
var out32: [32]u8 = undefined;
var mlkem_public: [crypto.kx.mlkem_public_length]u8 = undefined;
var mlkem_ciphertext: [crypto.kx.mlkem_ciphertext_length]u8 = undefined;

const Signed = struct {
    key: *c.EVP_PKEY,
    bytes: [256]u8,
    length: usize,

    fn init() !Signed {
        var signed: Signed = .{ .key = try aws_lc.privateKey(.p256, scalar), .bytes = undefined, .length = 0 };
        signed.length = try aws_lc.sign(signed.key, .sha256, "message", &signed.bytes);
        return signed;
    }
};

const ours = struct {
    fn x25519Public(count: usize, _: usize) anyerror!void {
        for (0..count) |_| crypto.kx.x25519Public(scalar, &out32);
    }
    fn x25519(count: usize, _: usize) anyerror!void {
        const peer: [32]u8 = @splat(9);
        for (0..count) |_| try crypto.kx.x25519(scalar, &peer, &out32);
    }
    fn p256(count: usize, _: usize) anyerror!void {
        const peer = try P256.basePoint.mul(@splat(5), .big);
        for (0..count) |_| out32 = (try peer.mul(scalar.*, .big)).affineCoordinates().x.toBytes(.big);
    }
    fn p256Verify(count: usize, _: usize) anyerror!void {
        const signed: Signed = try .init();
        defer c.EVP_PKEY_free(signed.key);
        var der: [*c]u8 = null;
        const length = c.i2d_PUBKEY(signed.key, &der);
        if (length <= 0) return error.AwsLcFailed;
        defer c.OPENSSL_free(der);
        var encoded: [4096]u8 = undefined;
        const leaf = certificate.wrap(der[0..@intCast(length)], &encoded);
        for (0..count) |_| try zig_tls.signature.verify(.ecdsa_secp256r1_sha256, leaf, "message", signed.bytes[0..signed.length]);
    }
    fn keygen(count: usize, _: usize) anyerror!void {
        for (0..count) |_| crypto.kx.mlkemPublic(&key_bytes, &mlkem_public);
    }
    fn encapsulate(count: usize, _: usize) anyerror!void {
        crypto.kx.mlkemPublic(&key_bytes, &mlkem_public);
        for (0..count) |_| try crypto.kx.mlkemEncapsulate(&mlkem_public, scalar, &mlkem_ciphertext, &out32);
    }
    fn decapsulate(count: usize, _: usize) anyerror!void {
        crypto.kx.mlkemPublic(&key_bytes, &mlkem_public);
        try crypto.kx.mlkemEncapsulate(&mlkem_public, scalar, &mlkem_ciphertext, &out32);
        for (0..count) |_| crypto.kx.mlkemDecapsulate(&key_bytes, &mlkem_ciphertext, &out32);
    }
    fn Sign(comptime kind: crypto.sign.Kind, comptime hash: ?crypto.sign.Hash) type {
        return struct {
            fn run(count: usize, _: usize) anyerror!void {
                const key: crypto.sign.PrivateKey = try .init(kind, key_bytes[0..if (kind == .p384) 48 else 32]);
                var signature: [crypto.sign.signature_length_max]u8 = undefined;
                for (0..count) |_| _ = try key.sign(hash, "message", &signature);
            }
        };
    }
};

const theirs = struct {
    fn x25519Public(count: usize, _: usize) anyerror!void {
        for (0..count) |_| c.X25519_public_from_private(&out32, scalar);
    }
    fn x25519(count: usize, _: usize) anyerror!void {
        const peer: [32]u8 = @splat(9);
        for (0..count) |_| try aws_lc.check(c.X25519(&out32, scalar, &peer));
    }
    fn p256(count: usize, _: usize) anyerror!void {
        const peer = try aws_lc.privateKey(.p256, &@as([32]u8, @splat(5)));
        defer c.EVP_PKEY_free(peer);
        const own = try aws_lc.privateKey(.p256, scalar);
        defer c.EVP_PKEY_free(own);
        const point = c.EC_KEY_get0_public_key(c.EVP_PKEY_get0_EC_KEY(peer));
        for (0..count) |_| if (c.ECDH_compute_key(&out32, 32, point, c.EVP_PKEY_get0_EC_KEY(own), null) != 32) return error.AwsLcFailed;
    }
    fn p256Verify(count: usize, _: usize) anyerror!void {
        const signed: Signed = try .init();
        defer c.EVP_PKEY_free(signed.key);
        for (0..count) |_| try aws_lc.verify(signed.key, .sha256, "message", signed.bytes[0..signed.length]);
    }
    fn keygen(count: usize, _: usize) anyerror!void {
        for (0..count) |_| try aws_lc.mlkemPublic(&key_bytes, &mlkem_public);
    }
    fn encapsulate(count: usize, _: usize) anyerror!void {
        crypto.kx.mlkemPublic(&key_bytes, &mlkem_public);
        for (0..count) |_| try aws_lc.mlkemEncapsulate(&mlkem_public, scalar, &mlkem_ciphertext, &out32);
    }
    fn decapsulate(count: usize, _: usize) anyerror!void {
        crypto.kx.mlkemPublic(&key_bytes, &mlkem_public);
        try crypto.kx.mlkemEncapsulate(&mlkem_public, scalar, &mlkem_ciphertext, &out32);
        for (0..count) |_| try aws_lc.mlkemDecapsulate(&key_bytes, &mlkem_ciphertext, &out32);
    }
    fn Sign(comptime kind: crypto.sign.Kind, comptime hash: ?crypto.sign.Hash) type {
        return struct {
            fn run(count: usize, _: usize) anyerror!void {
                const key = try aws_lc.privateKey(kind, key_bytes[0..if (kind == .p384) 48 else 32]);
                defer c.EVP_PKEY_free(key);
                var signature: [256]u8 = undefined;
                for (0..count) |_| _ = try aws_lc.sign(key, hash, "message", &signature);
            }
        };
    }
};

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    const rounds = if (args.len > 1) try std.fmt.parseInt(usize, args[1], 10) else 5;
    const filter = if (args.len > 2) args[2] else "";
    for (&key_bytes, 0..) |*byte, i| byte.* = @truncate(i * 3 + 1);

    var cases: std.ArrayList(Case) = .empty;
    for ([_]usize{ 64, 1350, 16384 }) |length| {
        inline for (comptime std.enums.values(Algorithm)) |algorithm| {
            const name = @tagName(algorithm);
            const Std = switch (algorithm) {
                .aes_128_gcm => std.crypto.aead.aes_gcm.Aes128Gcm,
                .aes_256_gcm => std.crypto.aead.aes_gcm.Aes256Gcm,
                .chacha20_poly1305 => std.crypto.aead.chacha_poly.ChaCha20Poly1305,
            };
            try cases.append(arena, .{ .name = name, .who = "std", .length = length, .run = StdGcm(Std).run });
            if (algorithm != .chacha20_poly1305) {
                inline for (comptime std.enums.values(Implementation)) |implementation| {
                    if (crypto.cpu.supports(implementation))
                        try cases.append(arena, .{ .name = name, .who = @tagName(implementation), .length = length, .run = Ours(algorithm, implementation).run });
                }
            } else try cases.append(arena, .{ .name = name, .who = "crypto_zig", .length = length, .run = Ours(algorithm, null).run });
            try cases.append(arena, .{ .name = name, .who = "aws-lc", .length = length, .run = AwsLc(algorithm).run });
        }
    }
    inline for (.{ ours, theirs }, .{ "crypto_zig", "aws-lc" }) |side, who| {
        try cases.appendSlice(arena, &.{
            .{ .name = "x25519 public", .who = who, .run = side.x25519Public },
            .{ .name = "x25519 shared", .who = who, .run = side.x25519 },
            .{ .name = "p256 ecdh", .who = who, .run = side.p256 },
            .{ .name = "p256 sign", .who = who, .run = side.Sign(.p256, .sha256).run },
            .{ .name = "p256 verify", .who = who, .run = side.p256Verify },
            .{ .name = "p384 sign", .who = who, .run = side.Sign(.p384, .sha384).run },
            .{ .name = "ed25519 sign", .who = who, .run = side.Sign(.ed25519, null).run },
            .{ .name = "mlkem768 keygen", .who = who, .run = side.keygen },
            .{ .name = "mlkem768 encaps", .who = who, .run = side.encapsulate },
            .{ .name = "mlkem768 decaps", .who = who, .run = side.decapsulate },
        });
    }

    std.debug.print("{t} {t}, {t}, picks {t}\n", .{ builtin.cpu.arch, builtin.os.tag, builtin.mode, crypto.cpu.best() });
    for (0..rounds) |_| for (cases.items) |*case| {
        if (std.mem.find(u8, case.name, filter) == null) continue;
        // Enough calls for about 10 ms, found by doubling.
        var count: usize = 1;
        while (true) : (count *= 2) {
            const start = now(io);
            try case.run(count, case.length);
            const spent = now(io) - start;
            if (spent < 10 * std.time.ns_per_ms) continue;
            case.best = @min(case.best, @as(f64, @floatFromInt(spent)) / @as(f64, @floatFromInt(count)));
            break;
        }
    };
    for (cases.items) |case| {
        if (std.math.isInf(case.best)) continue;
        if (case.length != 0) {
            const rate = @as(f64, @floatFromInt(case.length)) * 1000 / case.best;
            std.debug.print("{s: <18} {d: >6} B  {s: <10} {d: >10.0} ns  {d: >8.1} MB/s\n", .{ case.name, case.length, case.who, case.best, rate });
        } else {
            std.debug.print("{s: <28} {s: <10} {d: >10.1} us\n", .{ case.name, case.who, case.best / 1000 });
        }
    }
}
