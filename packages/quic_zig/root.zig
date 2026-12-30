//! QUIC version 1 (RFC 9000 and RFC 9001) without I/O, clocks or libc. The
//! caller passes datagrams, time and random octets in and takes datagrams out.

pub const types = @import("types.zig");
pub const errors = @import("errors.zig");
pub const varint = @import("varint.zig");
pub const packet = @import("packet.zig");
pub const crypto = @import("crypto.zig");
pub const protection = @import("protection.zig");
pub const frame = @import("frame.zig");
pub const range_set = @import("range_set.zig");
pub const ack = @import("ack.zig");
pub const transport_params = @import("transport_params.zig");
pub const cid = @import("cid.zig");
pub const token = @import("token.zig");
pub const reassembly = @import("reassembly.zig");
pub const send_buffer = @import("send_buffer.zig");
pub const stream = @import("stream.zig");
pub const recovery = @import("recovery.zig");
pub const amplification = @import("amplification.zig");
pub const connection = @import("connection.zig");

/// For tests of what is built on the engine.
pub const sim_net = @import("sim_net.zig");
pub const sim_conn = @import("sim_conn.zig");
pub const sim = @import("sim.zig");

test {
    _ = types;
    _ = errors;
    _ = varint;
    _ = packet;
    _ = crypto;
    _ = protection;
    _ = frame;
    _ = range_set;
    _ = ack;
    _ = transport_params;
    _ = cid;
    _ = token;
    _ = reassembly;
    _ = send_buffer;
    _ = stream;
    _ = recovery;
    _ = amplification;
    _ = connection;
    _ = sim_conn;
    _ = @import("connection_test.zig");
    _ = @import("vectors_test.zig");
    _ = @import("fuzz_test.zig");
}
