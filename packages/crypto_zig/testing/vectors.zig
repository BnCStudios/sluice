//! Runs Project Wycheproof's vectors against what `-Dcrypto-backend=zig` uses.
//! A valid vector must be accepted with the listed result and an invalid one
//! refused. Either will do for an "acceptable" one, but an accepted one must
//! have the listed result; the table shows how many were refused.
//! Every file has a fixed number of vectors, so that none can go missing.
//! usage: crypto-vectors <testvectors_v1 directory>

const std = @import("std");
const crypto = @import("crypto_zig");
const zig_tls = @import("zig_tls");
const certificate = @import("certificate.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const Object = std.json.ObjectMap;
const Scheme = zig_tls.types.SignatureScheme;

const Reason = enum {
    /// TLS and QUIC have no other nonces.
    nonce_not_96_bits,
    /// TLS and QUIC have no AES-192.
    aes_192,
};

const Verdict = union(enum) {
    /// Whether the result, if any, was the listed one.
    accepted: bool,
    refused,
    skipped: Reason,
};

const File = struct {
    name: []const u8,
    total: usize,
    run: *const fn (arena: Allocator, group: Object, case: Object) anyerror!Verdict,
};

const files = [_]File{
    .{ .name = "aes_gcm", .total = 316, .run = aesGcm },
    .{ .name = "chacha20_poly1305", .total = 325, .run = chacha20Poly1305 },
    .{ .name = "hmac_sha256", .total = 174, .run = Hmac(.Sha256).run },
    .{ .name = "hmac_sha384", .total = 174, .run = Hmac(.Sha384).run },
    .{ .name = "hmac_sha512", .total = 174, .run = Hmac(.Sha512).run },
    .{ .name = "hkdf_sha256", .total = 86, .run = Hkdf(.Sha256).run },
    .{ .name = "hkdf_sha384", .total = 83, .run = Hkdf(.Sha384).run },
    .{ .name = "hkdf_sha512", .total = 83, .run = Hkdf(.Sha512).run },
    .{ .name = "x25519", .total = 518, .run = x25519 },
    .{ .name = "ecdh_secp256r1_ecpoint", .total = 355, .run = Ecdh(.secp256r1).run },
    .{ .name = "ecdh_secp384r1_ecpoint", .total = 790, .run = Ecdh(.secp384r1).run },
    .{ .name = "mlkem_768_keygen_seed", .total = 100, .run = mlkemKeygen },
    .{ .name = "mlkem_768_encaps", .total = 265, .run = mlkemEncapsulate },
    .{ .name = "mlkem_768", .total = 201, .run = mlkemDecapsulate },
    .{ .name = "ecdsa_secp256r1_sha256", .total = 484, .run = Verify(.ecdsa_secp256r1_sha256, true).run },
    .{ .name = "ecdsa_secp384r1_sha384", .total = 504, .run = Verify(.ecdsa_secp384r1_sha384, true).run },
    // TLS 1.2 lets a P-384 key sign with SHA-256.
    .{ .name = "ecdsa_secp384r1_sha256", .total = 472, .run = Verify(.ecdsa_secp256r1_sha256, false).run },
    .{ .name = "ed25519", .total = 210, .run = Verify(.ed25519, true).run },
    .{ .name = "rsa_signature_2048_sha256", .total = 259, .run = Verify(.rsa_pkcs1_sha256, true).run },
    .{ .name = "rsa_signature_2048_sha384", .total = 258, .run = Verify(.rsa_pkcs1_sha384, true).run },
    .{ .name = "rsa_signature_2048_sha512", .total = 259, .run = Verify(.rsa_pkcs1_sha512, true).run },
    .{ .name = "rsa_signature_3072_sha256", .total = 259, .run = Verify(.rsa_pkcs1_sha256, true).run },
    .{ .name = "rsa_signature_3072_sha384", .total = 259, .run = Verify(.rsa_pkcs1_sha384, true).run },
    .{ .name = "rsa_signature_3072_sha512", .total = 260, .run = Verify(.rsa_pkcs1_sha512, true).run },
    .{ .name = "rsa_signature_4096_sha256", .total = 258, .run = Verify(.rsa_pkcs1_sha256, true).run },
    .{ .name = "rsa_signature_4096_sha384", .total = 259, .run = Verify(.rsa_pkcs1_sha384, true).run },
    .{ .name = "rsa_signature_4096_sha512", .total = 259, .run = Verify(.rsa_pkcs1_sha512, true).run },
    .{ .name = "rsa_signature_8192_sha256", .total = 258, .run = Verify(.rsa_pkcs1_sha256, true).run },
    .{ .name = "rsa_signature_8192_sha384", .total = 259, .run = Verify(.rsa_pkcs1_sha384, true).run },
    .{ .name = "rsa_signature_8192_sha512", .total = 259, .run = Verify(.rsa_pkcs1_sha512, true).run },
    .{ .name = "rsa_pss_2048_sha256_mgf1_32", .total = 108, .run = Verify(.rsa_pss_rsae_sha256, true).run },
    .{ .name = "rsa_pss_2048_sha384_mgf1_48", .total = 141, .run = Verify(.rsa_pss_rsae_sha384, true).run },
    .{ .name = "rsa_pss_3072_sha256_mgf1_32", .total = 108, .run = Verify(.rsa_pss_rsae_sha256, true).run },
    .{ .name = "rsa_pss_4096_sha256_mgf1_32", .total = 108, .run = Verify(.rsa_pss_rsae_sha256, true).run },
    .{ .name = "rsa_pss_4096_sha384_mgf1_48", .total = 141, .run = Verify(.rsa_pss_rsae_sha384, true).run },
    .{ .name = "rsa_pss_4096_sha512_mgf1_64", .total = 179, .run = Verify(.rsa_pss_rsae_sha512, true).run },
    .{ .name = "rsa_pss_2048_sha256_mgf1_32_params", .total = 108, .run = Verify(.rsa_pss_pss_sha256, true).run },
    .{ .name = "rsa_pss_4096_sha512_mgf1_64_params", .total = 179, .run = Verify(.rsa_pss_pss_sha512, true).run },
};

fn bytes(arena: Allocator, object: Object, name: []const u8) ![]u8 {
    const text = object.get(name) orelse return error.MissingField;
    const out = try arena.alloc(u8, text.string.len / 2);
    return std.fmt.hexToBytes(out, text.string);
}

fn number(object: Object, name: []const u8) !usize {
    return @intCast((object.get(name) orelse return error.MissingField).integer);
}

/// Null for a length that the fixed-size interface cannot even take.
fn fixed(comptime length: usize, value: []const u8) ?*const [length]u8 {
    return if (value.len == length) value[0..length] else null;
}

fn same(a: []const u8, b: []const u8) Verdict {
    return .{ .accepted = std.mem.eql(u8, a, b) };
}

const Message = struct {
    key: []const u8,
    nonce: *const [12]u8,
    additional: []const u8,
    plaintext: []const u8,
    ciphertext: []const u8,
    tag: *const [16]u8,

    fn read(arena: Allocator, case: Object) !?Message {
        return .{
            .key = try bytes(arena, case, "key"),
            .nonce = fixed(12, try bytes(arena, case, "iv")) orelse return null,
            .additional = try bytes(arena, case, "aad"),
            .plaintext = try bytes(arena, case, "msg"),
            .ciphertext = try bytes(arena, case, "ct"),
            .tag = fixed(16, try bytes(arena, case, "tag")) orelse return null,
        };
    }

    /// Opens, and seals too if that worked. The two must agree on a vector.
    fn check(m: Message, arena: Allocator, key: anytype) !Verdict {
        const out = try arena.alloc(u8, m.ciphertext.len);
        @memset(out, 0xaa);
        key.open(m.nonce, m.additional, m.ciphertext, m.tag, out) catch |err| {
            if (err != error.AuthenticationFailed) return err;
            // Nothing unverified may be left behind.
            return if (std.mem.allEqual(u8, out, 0)) .refused else .{ .accepted = false };
        };
        const sealed = try arena.alloc(u8, m.plaintext.len);
        var tag: [16]u8 = undefined;
        try key.seal(m.nonce, m.additional, m.plaintext, sealed, &tag);
        return .{ .accepted = std.mem.eql(u8, out, m.plaintext) and std.mem.eql(u8, sealed, m.ciphertext) and std.mem.eql(u8, &tag, m.tag) };
    }
};

/// On every implementation that this CPU has.
fn aesGcm(arena: Allocator, _: Object, case: Object) !Verdict {
    const message = (try Message.read(arena, case)) orelse return .{ .skipped = .nonce_not_96_bits };
    if (message.key.len == 24) return .{ .skipped = .aes_192 };
    var verdict: ?Verdict = null;
    for (std.enums.values(crypto.gcm.Implementation)) |implementation| {
        if (!crypto.cpu.supports(implementation)) continue;
        var key: crypto.gcm.Key = undefined;
        try key.initFor(implementation, message.key);
        defer key.deinit();
        const now = try message.check(arena, &key);
        if (verdict) |before| if (!std.meta.eql(before, now)) return .{ .accepted = false };
        verdict = now;
    }
    return verdict.?;
}

fn chacha20Poly1305(arena: Allocator, _: Object, case: Object) !Verdict {
    const message = (try Message.read(arena, case)) orelse return .{ .skipped = .nonce_not_96_bits };
    var key: crypto.aead.Aead = undefined;
    try key.init(.chacha20_poly1305, message.key);
    defer key.deinit();
    return message.check(arena, &key);
}

const HashName = enum { Sha256, Sha384, Sha512 };

fn HmacType(comptime hash: HashName) type {
    return std.crypto.auth.hmac.Hmac(@field(std.crypto.hash.sha2, @tagName(hash)));
}

fn Hmac(comptime hash: HashName) type {
    return struct {
        fn run(arena: Allocator, group: Object, case: Object) !Verdict {
            const H = HmacType(hash);
            var out: [H.mac_length]u8 = undefined;
            H.create(&out, try bytes(arena, case, "msg"), try bytes(arena, case, "key"));
            const tag = try bytes(arena, case, "tag");
            // Half of the vectors have a truncated tag.
            if (tag.len != try number(group, "tagSize") / 8 or tag.len > out.len) return .refused;
            return if (std.mem.eql(u8, tag, out[0..tag.len])) .{ .accepted = true } else .refused;
        }
    };
}

fn Hkdf(comptime hash: HashName) type {
    return struct {
        fn run(arena: Allocator, _: Object, case: Object) !Verdict {
            const H = std.crypto.kdf.hkdf.Hkdf(HmacType(hash));
            const size = try number(case, "size");
            // The engines ask for fixed lengths, all far below this limit.
            if (size > 255 * H.prk_length) return .refused;
            const out = try arena.alloc(u8, size);
            const prk = H.extract(try bytes(arena, case, "salt"), try bytes(arena, case, "ikm"));
            H.expand(out, try bytes(arena, case, "info"), prk);
            return same(out, try bytes(arena, case, "okm"));
        }
    };
}

fn x25519(arena: Allocator, _: Object, case: Object) !Verdict {
    const private = fixed(32, try bytes(arena, case, "private")) orelse return .refused;
    const public = fixed(32, try bytes(arena, case, "public")) orelse return .refused;
    var out: [32]u8 = undefined;
    crypto.kx.x25519(private, public, &out) catch return .refused;
    return same(&out, try bytes(arena, case, "shared"));
}

fn Ecdh(comptime group: zig_tls.types.NamedGroup) type {
    return struct {
        fn run(arena: Allocator, _: Object, case: Object) !Verdict {
            const length = if (group == .secp256r1) 32 else 48;
            const private = std.mem.trimStart(u8, try bytes(arena, case, "private"), "\x00");
            if (private.len > length) return error.PrivateKeyTooLong;
            var pair: zig_tls.kx.KeyPair = .{ .group = group, .public = undefined, .public_length = 0, .secret = @splat(0), .provider = null };
            @memcpy(pair.secret[length - private.len .. length], private);
            const shared = pair.clientFinish(try bytes(arena, case, "public")) catch |err| return if (err == error.BadKeyShare) .refused else err;
            return same(shared.slice(), try bytes(arena, case, "shared"));
        }
    };
}

fn mlkemKeygen(arena: Allocator, _: Object, case: Object) !Verdict {
    const seed = fixed(64, try bytes(arena, case, "seed")) orelse return .refused;
    var public: [crypto.kx.mlkem_public_length]u8 = undefined;
    crypto.kx.mlkemPublic(seed, &public);
    return same(&public, try bytes(arena, case, "ek"));
}

fn mlkemEncapsulate(arena: Allocator, _: Object, case: Object) !Verdict {
    const message = fixed(32, try bytes(arena, case, "m")) orelse return .refused;
    const public = fixed(crypto.kx.mlkem_public_length, try bytes(arena, case, "ek")) orelse return .refused;
    var ciphertext: [crypto.kx.mlkem_ciphertext_length]u8 = undefined;
    var shared: [32]u8 = undefined;
    crypto.kx.mlkemEncapsulate(public, message, &ciphertext, &shared) catch return .refused;
    return .{ .accepted = std.mem.eql(u8, &ciphertext, try bytes(arena, case, "c")) and std.mem.eql(u8, &shared, try bytes(arena, case, "K")) };
}

fn mlkemDecapsulate(arena: Allocator, _: Object, case: Object) !Verdict {
    const seed = fixed(64, try bytes(arena, case, "seed")) orelse return .refused;
    const ciphertext = fixed(crypto.kx.mlkem_ciphertext_length, try bytes(arena, case, "c")) orelse return .refused;
    var shared: [32]u8 = undefined;
    crypto.kx.mlkemDecapsulate(seed, ciphertext, &shared);
    return same(&shared, try bytes(arena, case, "K"));
}

fn Verify(comptime scheme: Scheme, comptime tls13: bool) type {
    return struct {
        fn run(arena: Allocator, group: Object, case: Object) !Verdict {
            var buffer: [4096]u8 = undefined;
            const leaf = certificate.wrap(try bytes(arena, group, "publicKeyDer"), &buffer);
            const verify = if (tls13) zig_tls.signature.verify else zig_tls.signature.verifyTls12;
            verify(scheme, leaf, try bytes(arena, case, "msg"), try bytes(arena, case, "sig")) catch |err| switch (err) {
                error.DecryptError => return .refused,
                // The key itself: a mistake in the wrapping must not look like
                // a bad signature.
                else => return err,
            };
            return .{ .accepted = true };
        }
    };
}

const Count = struct { total: usize = 0, valid: usize = 0, invalid: usize = 0, taken: usize = 0, refused: usize = 0, skipped: usize = 0, wrong: usize = 0 };

fn runFile(io: std.Io, gpa: Allocator, dir: std.Io.Dir, file: File) !Count {
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const text = try dir.readFileAlloc(io, try std.fmt.allocPrint(arena, "{s}_test.json", .{file.name}), arena, .limited(64 << 20));
    const root = (try std.json.parseFromSliceLeaky(Value, arena, text, .{})).object;

    var count: Count = .{};
    var reasons: std.enums.EnumArray(Reason, usize) = .initFill(0);
    for ((root.get("testGroups") orelse return error.MissingField).array.items) |group| {
        for ((group.object.get("tests") orelse return error.MissingField).array.items) |case| {
            count.total += 1;
            const wanted = (case.object.get("result") orelse return error.MissingField).string;
            const verdict = file.run(arena, group.object, case.object) catch |err| {
                count.wrong += 1;
                std.debug.print("{s}: test {d}: {t}\n", .{ file.name, try number(case.object, "tcId"), err });
                continue;
            };
            const good = switch (verdict) {
                .skipped => |why| {
                    count.skipped += 1;
                    reasons.getPtr(why).* += 1;
                    continue;
                },
                .accepted => |right| right and !std.mem.eql(u8, wanted, "invalid"),
                .refused => !std.mem.eql(u8, wanted, "valid"),
            };
            if (!good) {
                count.wrong += 1;
                std.debug.print("{s}: test {d}: {s} vector, but {any}\n", .{ file.name, try number(case.object, "tcId"), wanted, verdict });
            } else if (std.mem.eql(u8, wanted, "valid")) {
                count.valid += 1;
            } else if (std.mem.eql(u8, wanted, "invalid")) {
                count.invalid += 1;
            } else if (std.mem.eql(u8, wanted, "acceptable")) {
                if (verdict == .refused) count.refused += 1 else count.taken += 1;
            } else return error.UnknownResult;
        }
    }
    std.debug.print("{s: <36} {d: >6} {d: >7} {d: >9} {d: >9} {d: >8} {d: >6}", .{ file.name, count.valid, count.invalid, count.taken, count.refused, count.skipped, count.wrong });
    var skipped = reasons.iterator();
    while (skipped.next()) |entry| if (entry.value.* != 0) std.debug.print("  {t}: {d}", .{ entry.key, entry.value.* });
    std.debug.print("\n", .{});
    if (count.total != file.total) {
        std.debug.print("{s}: {d} vectors, but there should be {d}\n", .{ file.name, count.total, file.total });
        count.wrong += 1;
    }
    return count;
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 2) return error.MissingDirectory;
    var dir = try std.Io.Dir.cwd().openDir(init.io, args[1], .{});
    defer dir.close(init.io);

    // All tests go by `supports`, so this holds for them too.
    std.debug.print("dispatch picks {t}\n", .{crypto.cpu.best()});
    for (std.enums.values(crypto.gcm.Implementation)) |implementation| {
        std.debug.print("AES {t}: {s}\n", .{ implementation, if (crypto.cpu.supports(implementation)) "run" else "not run, this CPU or build lacks it" });
    }
    std.debug.print("{s: <36} {s: >6} {s: >7} {s: >19} {s: >8} {s: >6}\n", .{ "", "valid", "invalid", "acceptable:", "", "" });
    std.debug.print("{s: <36} {s: >6} {s: >7} {s: >9} {s: >9} {s: >8} {s: >6}\n", .{ "file", "passed", "passed", "accepted", "refused", "skipped", "wrong" });
    var sum: Count = .{};
    for (files) |file| {
        const count = try runFile(init.io, init.gpa, dir, file);
        inline for (comptime std.meta.fieldNames(Count)) |name| @field(sum, name) += @field(count, name);
    }
    std.debug.print("{s: <36} {d: >6} {d: >7} {d: >9} {d: >9} {d: >8} {d: >6}\n", .{ "all", sum.valid, sum.invalid, sum.taken, sum.refused, sum.skipped, sum.wrong });
    if (sum.wrong != 0 or sum.valid == 0 or sum.invalid == 0) std.process.exit(1);
}
