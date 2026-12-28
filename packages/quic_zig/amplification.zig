//! The anti-amplification limit of RFC 9000, section 8: until a server has
//! validated the client's address it sends at most three times what it received.

const std = @import("std");

pub const Amplification = struct {
    pub const factor = 3;

    /// UDP payload bytes attributed to this connection.
    received: u64 = 0,
    sent: u64 = 0,
    validated: bool,

    /// A client may send without this limit.
    pub fn init(is_server: bool) Amplification {
        return .{ .validated = !is_server };
    }

    /// Counts every datagram that belongs to the connection, even when no
    /// packet in it could be processed.
    pub fn onDatagramReceived(self: *Amplification, bytes: usize) void {
        self.received +|= bytes;
    }

    pub fn onDatagramSent(self: *Amplification, bytes: usize) void {
        std.debug.assert(bytes <= self.allowance());
        self.sent +|= bytes;
    }

    /// The largest datagram that may be sent now.
    pub fn allowance(self: *const Amplification) u64 {
        if (self.validated) return std.math.maxInt(u64);
        return (self.received *| factor) -| self.sent;
    }

    /// Call after a Handshake packet or a token from Retry or NEW_TOKEN proved
    /// that the client receives at its address.
    pub fn validate(self: *Amplification) void {
        self.validated = true;
    }
};

test "a server sends three times what it received until the address is validated" {
    const t = std.testing;
    var a = Amplification.init(true);
    try t.expectEqual(0, a.allowance());
    a.onDatagramReceived(1200);
    try t.expectEqual(3600, a.allowance());
    a.onDatagramSent(1200);
    a.onDatagramSent(2399);
    try t.expectEqual(1, a.allowance());
    a.onDatagramSent(1);
    try t.expectEqual(0, a.allowance());
    a.onDatagramReceived(1);
    try t.expectEqual(3, a.allowance());
    a.validate();
    try t.expectEqual(std.math.maxInt(u64), a.allowance());
}

test "a client has no limit and the counters saturate" {
    const t = std.testing;
    const client = Amplification.init(false);
    try t.expectEqual(std.math.maxInt(u64), client.allowance());
    var server = Amplification.init(true);
    server.onDatagramReceived(std.math.maxInt(usize));
    server.onDatagramReceived(std.math.maxInt(usize));
    try t.expectEqual(std.math.maxInt(u64), server.allowance());
}
