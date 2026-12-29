//! Whose cryptography the engine uses: AWS-LC's libcrypto, or with
//! `-Dcrypto-backend=zig` the code in `packages/crypto_zig`.

const std = @import("std");
const c = @import("openssl_c");
const zig_tls = @import("zig_tls");

pub const zig = @import("crypto_options").zig;

pub const aead: zig_tls.config.AeadProvider = if (zig) @import("zig_crypto.zig").aead else @import("aead.zig").provider;
pub const kx: zig_tls.config.KeyExchangeProvider = if (zig) @import("zig_crypto.zig").kx else @import("kx.zig").provider;

pub fn fillRandom(out: []u8) void {
    if (zig) return @import("zig_crypto.zig").fillRandom(out);
    // Going on without randomness would expose every key.
    if (c.RAND_bytes(out.ptr, out.len) != 1) std.process.abort();
}

/// Decides whether AES or ChaCha20 comes first among the cipher suites.
pub fn hasAesHardware() bool {
    if (zig) return @import("zig_crypto.zig").hasAesHardware();
    return c.EVP_has_aes_hardware() == 1;
}

test {
    if (zig) _ = @import("zig_crypto.zig");
}
