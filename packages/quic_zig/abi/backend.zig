//! Whose cryptography protects the packets: AWS-LC's libcrypto, or with
//! `-Dcrypto-backend=zig` the code in `packages/crypto_zig`.

const c = @import("ngtcp2_c");
const crypto = @import("quic_zig").crypto;

pub const zig = @import("crypto_options").zig;

pub const provider: crypto.Provider = if (zig) @import("zig_crypto.zig").provider else @import("provider.zig").provider;

/// False if there is no randomness.
pub fn fillRandom(out: []u8) bool {
    if (!zig) return c.RAND_bytes(out.ptr, out.len) == 1;
    @import("zig_crypto.zig").fillRandom(out);
    return true;
}
