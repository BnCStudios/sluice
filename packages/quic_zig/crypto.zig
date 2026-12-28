//! The AEAD and header protection behind one switch. std's implementations are
//! the default. A caller can supply its own through `Provider`: std picks AES
//! at compile time, so a baseline x86_64 build would get software AES.

const std = @import("std");
const assert = std.debug.assert;

const Aes128Gcm = std.crypto.aead.aes_gcm.Aes128Gcm;
const Aes256Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const ChaCha20 = std.crypto.stream.chacha.ChaCha20IETF;
const Aes128 = std.crypto.core.aes.Aes128;
const Aes256 = std.crypto.core.aes.Aes256;

pub const tag_length = 16;
pub const nonce_length = 12;
pub const sample_length = 16;
pub const mask_length = 5;
pub const key_length_max = 32;

pub const Hash = enum {
    sha256,
    sha384,

    pub fn length(h: Hash) usize {
        return switch (h) {
            .sha256 => 32,
            .sha384 => 48,
        };
    }
};

/// The TLS 1.3 cipher suites that this engine protects packets with.
pub const Suite = enum(u16) {
    aes_128_gcm_sha256 = 0x1301,
    aes_256_gcm_sha384 = 0x1302,
    chacha20_poly1305_sha256 = 0x1303,

    pub fn hash(s: Suite) Hash {
        return if (s == .aes_256_gcm_sha384) .sha384 else .sha256;
    }

    /// Length of both the AEAD key and the header protection key.
    pub fn keyLength(s: Suite) usize {
        return if (s == .aes_128_gcm_sha256) 16 else 32;
    }

    /// Packets that one key may protect (RFC 9001 Section 6.6).
    pub fn confidentialityLimit(s: Suite) u64 {
        return switch (s) {
            .aes_128_gcm_sha256, .aes_256_gcm_sha384 => 1 << 23,
            .chacha20_poly1305_sha256 => 1 << 62,
        };
    }

    /// Packets that may fail authentication during a connection.
    pub fn integrityLimit(s: Suite) u64 {
        return switch (s) {
            .aes_128_gcm_sha256, .aes_256_gcm_sha384 => 1 << 52,
            .chacha20_poly1305_sha256 => 1 << 36,
        };
    }
};

pub const Error = error{ OutOfMemory, CryptoFailed };

/// Packet protection from outside the engine. It sees keys and nonces but
/// decides neither. Contexts are made when keys are installed, never per packet.
pub const Provider = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        /// `key` has `suite.keyLength()` octets and is wiped after the call.
        createAead: *const fn (ptr: *anyopaque, suite: Suite, key: []const u8) Error!*anyopaque,
        /// Wipes and frees a context. Runs once for each one created.
        destroyAead: *const fn (ptr: *anyopaque, context: *anyopaque) void,
        /// Works in place: `data` is the plaintext and becomes the ciphertext.
        seal: *const fn (ptr: *anyopaque, context: *anyopaque, nonce: *const [nonce_length]u8, additional: []const u8, data: []u8, tag: *[tag_length]u8) Error!void,
        /// Works in place. False if the packet is not authentic. `data` has no
        /// defined content then, but `additional` and `tag` must be unchanged.
        open: *const fn (ptr: *anyopaque, context: *anyopaque, nonce: *const [nonce_length]u8, additional: []const u8, data: []u8, tag: *const [tag_length]u8) bool,
        createHeader: *const fn (ptr: *anyopaque, suite: Suite, key: []const u8) Error!*anyopaque,
        destroyHeader: *const fn (ptr: *anyopaque, context: *anyopaque) void,
        mask: *const fn (ptr: *anyopaque, context: *anyopaque, sample: *const [sample_length]u8, out: *[mask_length]u8) Error!void,
    };
};

const External = struct { provider: Provider, context: *anyopaque };

pub const Aead = union(enum) {
    aes_128: [16]u8,
    aes_256: [32]u8,
    chacha20: [32]u8,
    external: External,

    pub fn init(provider: ?Provider, suite: Suite, key: []const u8) Error!Aead {
        assert(key.len == suite.keyLength());
        if (provider) |p| return .{ .external = .{ .provider = p, .context = try p.vtable.createAead(p.ptr, suite, key) } };
        return switch (suite) {
            .aes_128_gcm_sha256 => .{ .aes_128 = key[0..16].* },
            .aes_256_gcm_sha384 => .{ .aes_256 = key[0..32].* },
            .chacha20_poly1305_sha256 => .{ .chacha20 = key[0..32].* },
        };
    }

    pub fn deinit(a: *Aead) void {
        switch (a.*) {
            .external => |e| e.provider.vtable.destroyAead(e.provider.ptr, e.context),
            inline else => |*key| std.crypto.secureZero(u8, key),
        }
        a.* = undefined;
    }

    pub fn seal(a: *const Aead, nonce: *const [nonce_length]u8, additional: []const u8, data: []u8, tag: *[tag_length]u8) Error!void {
        switch (a.*) {
            .aes_128 => |*key| Aes128Gcm.encrypt(data, tag, data, additional, nonce.*, key.*),
            .aes_256 => |*key| Aes256Gcm.encrypt(data, tag, data, additional, nonce.*, key.*),
            .chacha20 => |*key| ChaCha20Poly1305.encrypt(data, tag, data, additional, nonce.*, key.*),
            .external => |e| try e.provider.vtable.seal(e.provider.ptr, e.context, nonce, additional, data, tag),
        }
    }

    pub fn open(a: *const Aead, nonce: *const [nonce_length]u8, additional: []const u8, data: []u8, tag: *const [tag_length]u8) bool {
        switch (a.*) {
            .aes_128 => |*key| Aes128Gcm.decrypt(data, data, tag.*, additional, nonce.*, key.*) catch return false,
            .aes_256 => |*key| Aes256Gcm.decrypt(data, data, tag.*, additional, nonce.*, key.*) catch return false,
            .chacha20 => |*key| ChaCha20Poly1305.decrypt(data, data, tag.*, additional, nonce.*, key.*) catch return false,
            .external => |e| return e.provider.vtable.open(e.provider.ptr, e.context, nonce, additional, data, tag),
        }
        return true;
    }
};

/// The header protection function (RFC 9001 Sections 5.4.3 and 5.4.4).
pub const HeaderCipher = union(enum) {
    aes_128: std.crypto.core.aes.AesEncryptCtx(Aes128),
    aes_256: std.crypto.core.aes.AesEncryptCtx(Aes256),
    chacha20: [32]u8,
    external: External,

    pub fn init(provider: ?Provider, suite: Suite, key: []const u8) Error!HeaderCipher {
        assert(key.len == suite.keyLength());
        if (provider) |p| return .{ .external = .{ .provider = p, .context = try p.vtable.createHeader(p.ptr, suite, key) } };
        return switch (suite) {
            .aes_128_gcm_sha256 => .{ .aes_128 = Aes128.initEnc(key[0..16].*) },
            .aes_256_gcm_sha384 => .{ .aes_256 = Aes256.initEnc(key[0..32].*) },
            .chacha20_poly1305_sha256 => .{ .chacha20 = key[0..32].* },
        };
    }

    pub fn deinit(h: *HeaderCipher) void {
        switch (h.*) {
            .external => |e| e.provider.vtable.destroyHeader(e.provider.ptr, e.context),
            inline else => |*key| std.crypto.secureZero(u8, std.mem.asBytes(key)),
        }
        h.* = undefined;
    }

    pub fn mask(h: *const HeaderCipher, sample: *const [sample_length]u8) Error![mask_length]u8 {
        var block: [sample_length]u8 = undefined;
        switch (h.*) {
            .aes_128 => |*aes| aes.encrypt(&block, sample),
            .aes_256 => |*aes| aes.encrypt(&block, sample),
            .chacha20 => |*key| {
                const counter = std.mem.readInt(u32, sample[0..4], .little);
                ChaCha20.stream(block[0..mask_length], counter, key.*, sample[4..16].*);
            },
            .external => |e| try e.provider.vtable.mask(e.provider.ptr, e.context, sample, block[0..mask_length]),
        }
        return block[0..mask_length].*;
    }
};

test "each AEAD works in place and refuses changed input" {
    const key: [32]u8 = @splat(0x42);
    const nonce: [nonce_length]u8 = @splat(7);
    for (std.enums.values(Suite)) |suite| {
        var aead: Aead = try .init(null, suite, key[0..suite.keyLength()]);
        defer aead.deinit();
        const plaintext = "a payload of more than one block, in place";
        var data = plaintext.*;
        var tag: [tag_length]u8 = undefined;
        try aead.seal(&nonce, "header", &data, &tag);
        const sealed = data;
        try std.testing.expect(!std.mem.eql(u8, plaintext, &data));
        try std.testing.expect(aead.open(&nonce, "header", &data, &tag));
        try std.testing.expectEqualStrings(plaintext, &data);
        data = sealed;
        try std.testing.expect(!aead.open(&nonce, "Header", &data, &tag));
        data = sealed;
        data[3] ^= 1;
        try std.testing.expect(!aead.open(&nonce, "header", &data, &tag));
        data = sealed;
        tag[15] ^= 0x80;
        try std.testing.expect(!aead.open(&nonce, "header", &data, &tag));
    }
}
