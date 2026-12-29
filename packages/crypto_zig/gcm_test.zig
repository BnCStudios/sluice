//! Compares every implementation of AES-GCM that this CPU runs with std's.

const std = @import("std");
const cpu = @import("cpu.zig");
const gcm = @import("gcm.zig");

const Key = gcm.Key;
const HeaderKey = gcm.HeaderKey;
const Implementation = gcm.Implementation;
const Aes128Gcm = std.crypto.aead.aes_gcm.Aes128Gcm;
const Aes256Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;

/// Both sides of every multiple of a block and of a batch that the code
/// treats apart: 8 and 16 blocks, and the sizes of packets and records.
const lengths = blk: {
    @setEvalBranchQuota(20_000);
    var list: []const usize = &.{};
    for (0..17) |i| list = list ++ [_]usize{i};
    for ([_]usize{ 2, 3, 4, 7, 8, 9, 15, 16, 17, 23, 24, 25, 31, 32, 33, 40, 47, 48, 49, 63, 64, 65, 85 }) |blocks| {
        list = list ++ [_]usize{ 16 * blocks - 1, 16 * blocks, 16 * blocks + 1 };
    }
    break :blk list ++ [_]usize{ 1200, 1350, 1500, 4096, 5264, 16384, 16385 };
};
const length_max = 16385;

fn expected(key: []const u8, nonce: [12]u8, additional: []const u8, plaintext: []const u8, out: []u8) [16]u8 {
    var tag: [16]u8 = undefined;
    switch (key.len) {
        16 => Aes128Gcm.encrypt(out, &tag, plaintext, additional, nonce, key[0..16].*),
        32 => Aes256Gcm.encrypt(out, &tag, plaintext, additional, nonce, key[0..32].*),
        else => unreachable,
    }
    return tag;
}

test "every implementation agrees with std at every length, in place and apart" {
    const gpa = std.testing.allocator;
    var prng: std.Random.DefaultPrng = .init(0x6c75);
    const random = prng.random();
    const plaintext = try gpa.alloc(u8, length_max);
    defer gpa.free(plaintext);
    // One byte more, so that nothing is aligned.
    const buffers = try gpa.alloc(u8, 3 * (length_max + 1));
    defer gpa.free(buffers);
    const wanted = buffers[1..][0..length_max];
    const apart = buffers[length_max + 2 ..][0..length_max];
    const place = buffers[2 * length_max + 3 ..][0..length_max];
    random.bytes(plaintext);

    var ran: usize = 0;
    for (std.enums.values(Implementation)) |implementation| {
        if (!cpu.supports(implementation)) continue;
        ran += 1;
        for (lengths, 0..) |length, i| for ([_]usize{ 16, 32 }) |key_length| {
            errdefer std.debug.print("{t}, {d}-byte key, {d} bytes\n", .{ implementation, key_length, length });
            var bytes: [32]u8 = undefined;
            random.bytes(&bytes);
            var nonce: [12]u8 = undefined;
            random.bytes(&nonce);
            var additional: [300]u8 = undefined;
            random.bytes(&additional);
            const ad = additional[0..if (i % 7 == 6) 257 + i % 40 else i % 50];

            const text = plaintext[0..length];
            const tag = expected(bytes[0..key_length], nonce, ad, text, wanted[0..length]);
            var key: Key = undefined;
            try key.initFor(implementation, bytes[0..key_length]);
            defer key.deinit();
            var got: [16]u8 = undefined;
            try key.seal(&nonce, ad, text, apart[0..length], &got);
            try std.testing.expectEqualSlices(u8, wanted[0..length], apart[0..length]);
            try std.testing.expectEqual(tag, got);
            @memcpy(place[0..length], text);
            try key.seal(&nonce, ad, place[0..length], place[0..length], &got);
            try std.testing.expectEqualSlices(u8, wanted[0..length], place[0..length]);
            try std.testing.expectEqual(tag, got);

            @memset(apart, 0xaa);
            try key.open(&nonce, ad, wanted[0..length], &tag, apart[0..length]);
            try std.testing.expectEqualSlices(u8, text, apart[0..length]);
            try std.testing.expect(std.mem.allEqual(u8, apart[length..], 0xaa));
            try key.open(&nonce, ad, place[0..length], &tag, place[0..length]);
            try std.testing.expectEqualSlices(u8, text, place[0..length]);
        };
    }
    try std.testing.expect(ran >= 1);
}

test "nothing of a message with a wrong tag, text, nonce or additional data comes out" {
    var plaintext: [333]u8 = undefined;
    for (&plaintext, 0..) |*byte, i| byte.* = @truncate(i *% 31 + 1);
    for (std.enums.values(Implementation)) |implementation| {
        if (!cpu.supports(implementation)) continue;
        errdefer std.debug.print("{t}\n", .{implementation});
        var key: Key = undefined;
        try key.initFor(implementation, &@as([16]u8, @splat(0x42)));
        defer key.deinit();
        const nonce: [12]u8 = @splat(7);
        var ciphertext: [plaintext.len]u8 = undefined;
        var tag: [16]u8 = undefined;
        try key.seal(&nonce, "ad", &plaintext, &ciphertext, &tag);
        const zeros: [plaintext.len]u8 = @splat(0);
        var out: [plaintext.len]u8 = undefined;
        for (0..128) |bit| {
            var wrong = tag;
            wrong[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
            @memset(&out, 0xaa);
            try std.testing.expectError(error.AuthenticationFailed, key.open(&nonce, "ad", &ciphertext, &wrong, &out));
            try std.testing.expectEqualSlices(u8, &zeros, &out);
        }
        for (0..ciphertext.len) |i| {
            var changed = ciphertext;
            changed[i] ^= 0x10;
            try std.testing.expectError(error.AuthenticationFailed, key.open(&nonce, "ad", &changed, &tag, &changed));
            try std.testing.expectEqualSlices(u8, &zeros, &changed);
        }
        try std.testing.expectError(error.AuthenticationFailed, key.open(&@splat(8), "ad", &ciphertext, &tag, &out));
        try std.testing.expectError(error.AuthenticationFailed, key.open(&nonce, "aD", &ciphertext, &tag, &out));
        // The lengths count: the same bytes, divided differently.
        try std.testing.expectError(error.AuthenticationFailed, key.open(&nonce, "ad\x00", &ciphertext, &tag, &out));
        try key.open(&nonce, "ad", &ciphertext, &tag, &out);
        try std.testing.expectEqualSlices(u8, &plaintext, &out);
        try std.testing.expectError(error.InvalidLength, key.open(&nonce, "ad", &ciphertext, &tag, out[1..]));
        try std.testing.expectError(error.InvalidLength, key.seal(&nonce, "ad", &plaintext, out[1..], &tag));
    }
}

test "the header mask agrees with std, and other key lengths are refused" {
    const aes = std.crypto.core.aes;
    var prng: std.Random.DefaultPrng = .init(3);
    for (std.enums.values(Implementation)) |implementation| {
        var key: HeaderKey = undefined;
        var whole: Key = undefined;
        if (!cpu.supports(implementation)) {
            try std.testing.expectError(error.Unsupported, key.initFor(implementation, &@as([16]u8, @splat(1))));
            try std.testing.expectError(error.Unsupported, whole.initFor(implementation, &@as([16]u8, @splat(1))));
            continue;
        }
        for (0..100) |_| {
            var bytes: [32]u8 = undefined;
            var sample: [16]u8 = undefined;
            prng.random().bytes(&bytes);
            prng.random().bytes(&sample);
            var wanted: [16]u8 = undefined;
            var got: [16]u8 = undefined;
            try key.initFor(implementation, bytes[0..16]);
            key.encrypt(&sample, &got);
            aes.Aes128.initEnc(bytes[0..16].*).encrypt(&wanted, &sample);
            try std.testing.expectEqual(wanted, got);
            try key.initFor(implementation, &bytes);
            key.encrypt(&sample, &got);
            aes.Aes256.initEnc(bytes).encrypt(&wanted, &sample);
            try std.testing.expectEqual(wanted, got);
            key.deinit();
            try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&key), 0));
        }
        for ([_]usize{ 0, 15, 17, 24, 31 }) |length| {
            const bytes: [32]u8 = @splat(1);
            try std.testing.expectError(error.InvalidLength, key.initFor(implementation, bytes[0..length]));
            try std.testing.expectError(error.InvalidLength, whole.initFor(implementation, bytes[0..length]));
        }
    }
}
