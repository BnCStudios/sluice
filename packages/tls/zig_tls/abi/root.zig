//! The part of libssl's C interface that this repository uses, on top of the
//! Zig engine. BIOs, X.509, keys and the error queue stay in libcrypto.

pub const context = @import("context.zig");
pub const exports = @import("exports.zig");
pub const ssl = @import("ssl.zig");
pub const suites = @import("suites.zig");

comptime {
    exports.exportAll(exports.table);
}

test {
    _ = @import("aead.zig");
    _ = @import("backend.zig");
    _ = @import("kx.zig");
    _ = @import("errors.zig");
    _ = @import("ex_data.zig");
    _ = @import("suites.zig");
    _ = @import("tickets.zig");
    _ = @import("certs.zig");
    _ = @import("context.zig");
    _ = @import("ssl.zig");
    _ = @import("quic_test.zig");
    _ = @import("tls_test.zig");
    _ = exports;
}
