//! Types that the packet layer and loss recovery share.

/// Monotonic time in nanoseconds. The engine never reads a clock.
pub const Instant = u64;

pub const Space = enum(u2) { initial, handshake, application };

/// An inclusive range of packet numbers.
pub const PacketRange = struct { smallest: u64, largest: u64 };

pub const packet_number_max: u64 = (1 << 62) - 1;
