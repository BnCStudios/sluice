//! X.509 and PKIX in Zig, without libc: keys, certificates, requests,
//! revocation lists and path validation. Experimental and not audited.

pub const der = @import("der.zig");
pub const pem = @import("pem.zig");
pub const names = @import("names.zig");
pub const key = @import("key.zig");
pub const signer = @import("signer.zig");
pub const verify = @import("verify.zig");
pub const extensions = @import("extensions.zig");
pub const certificate = @import("certificate.zig");
pub const csr = @import("csr.zig");
pub const crl = @import("crl.zig");
pub const path = @import("path.zig");
pub const builder = @import("builder.zig");

pub const Certificate = certificate.Certificate;
pub const Request = csr.Request;
pub const Crl = crl.Crl;
pub const KeyPair = signer.KeyPair;
pub const Identity = names.Identity;

test {
    _ = der;
    _ = @import("time.zig");
    _ = pem;
    _ = names;
    _ = key;
    _ = signer;
    _ = verify;
    _ = extensions;
    _ = certificate;
    _ = csr;
    _ = crl;
    _ = path;
    _ = builder;
    _ = @import("builder_test.zig");
    _ = @import("path_test.zig");
    _ = @import("fuzz_test.zig");
}
