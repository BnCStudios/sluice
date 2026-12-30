//! A TLS 1.3 and TLS 1.2 engine that does no I/O. The default in builds with
//! TLS; `-Dtls-backend=aws-lc` selects AWS-LC's libssl instead.

pub const types = @import("types.zig");
pub const config = @import("config.zig");
pub const session = @import("session.zig");
pub const connection = @import("connection.zig");
pub const aead = @import("aead.zig");
pub const record = @import("record.zig");
pub const key_schedule = @import("key_schedule.zig");
pub const transcript = @import("transcript.zig");
pub const prf12 = @import("prf12.zig");
pub const kx = @import("kx.zig");
pub const signature = @import("signature.zig");
pub const codec = @import("codec.zig");
pub const messages = @import("messages.zig");
pub const handshake = @import("handshake.zig");
pub const client = @import("client.zig");
pub const server = @import("server.zig");

pub const Config = config.Config;
pub const Connection = connection.Connection;
pub const Credential = config.Credential;
pub const Hooks = config.Hooks;
pub const Session = session.Session;

test {
    _ = types;
    _ = config;
    _ = session;
    _ = connection;
    _ = aead;
    _ = record;
    _ = key_schedule;
    _ = transcript;
    _ = prf12;
    _ = kx;
    _ = signature;
    _ = @import("vectors_test.zig");
    _ = codec;
    _ = messages;
    _ = handshake;
    _ = client;
    _ = server;
    _ = @import("handshake_test.zig");
    _ = @import("handshake_hostile_test.zig");
    _ = @import("handshake_policy_test.zig");
    _ = @import("handshake_aead_test.zig");
}
