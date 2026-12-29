//! The cryptographic operations of the TLS and QUIC engines without C, for
//! `-Dcrypto-backend=zig`. Experimental, and not audited. AES picks its
//! instructions at run time; the rest is std's code behind interfaces that
//! check lengths and wipe secrets.

pub const aead = @import("aead.zig");
pub const aes_soft = @import("aes_soft.zig");
pub const cpu = @import("cpu.zig");
pub const gcm = @import("gcm.zig");
pub const kx = @import("kx.zig");
pub const random = @import("random.zig");
pub const sign = @import("sign.zig");

test {
    _ = aead;
    _ = aes_soft;
    _ = cpu;
    _ = gcm;
    _ = @import("gcm_test.zig");
    _ = kx;
    _ = random;
    _ = sign;
}
