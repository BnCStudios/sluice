//! Wraps a public key in the least that `zig_tls.signature` reads as a
//! certificate, because its verifier takes the peer's leaf.

const std = @import("std");

fn element(out: []u8, end: usize, tag: u8, length: usize) usize {
    var start = end;
    if (length < 0x80) {
        start -= 1;
        out[start] = @intCast(length);
    } else {
        const count: usize = if (length < 0x100) 1 else 2;
        start -= count;
        for (0..count) |i| out[start + i] = @truncate(length >> @intCast(8 * (count - 1 - i)));
        start -= 1;
        out[start] = 0x80 | @as(u8, @intCast(count));
    }
    start -= 1;
    out[start] = tag;
    return start;
}

/// `info` is a DER SubjectPublicKeyInfo. Everything else is empty.
pub fn wrap(info: []const u8, buffer: *[4096]u8) []const u8 {
    // The empty signature algorithm, and a signature of no bits.
    const tail = "\x30\x00\x03\x01\x00";
    // Serial number, signature, issuer, validity and subject.
    const head = "\x02\x01\x01\x30\x00\x30\x00\x30\x00\x30\x00";
    const body_end = buffer.len - tail.len;
    buffer[body_end..][0..tail.len].* = tail.*;
    var at = body_end - info.len;
    @memcpy(buffer[at..body_end], info);
    at -= head.len;
    buffer[at..][0..head.len].* = head.*;
    at = element(buffer, at, 0x30, body_end - at);
    at = element(buffer, at, 0x30, buffer.len - at);
    return buffer[at..];
}
