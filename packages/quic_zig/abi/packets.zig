//! Functions that work without a connection: header parsing, Retry, tokens and
//! the refusal of an invalid token.

const std = @import("std");
const c = @import("ngtcp2_c");
const quic = @import("quic_zig");
const backend = @import("backend.zig");
const packet = quic.packet;

/// The shortest datagram that may carry a client's first Initial packet.
const initial_datagram_min = 1200;

fn slice(ptr: [*c]const u8, length: usize) []const u8 {
    return if (length == 0) "" else ptr[0..length];
}

pub fn toCid(bytes: []const u8) c.ngtcp2_cid {
    var cid: c.ngtcp2_cid = .{ .datalen = bytes.len, .data = @splat(0) };
    @memcpy(cid.data[0..bytes.len], bytes);
    return cid;
}

/// Null if the length is out of range.
pub fn fromCid(cid: [*c]const c.ngtcp2_cid) ?packet.ConnectionId {
    if (cid.*.datalen > packet.cid_length_max) return null;
    return packet.ConnectionId.init(cid.*.data[0..cid.*.datalen]) catch unreachable;
}

fn fillHeader(dest: [*c]c.ngtcp2_pkt_hd, first: u8, dcid: []const u8, scid: []const u8, token: []const u8) void {
    dest.* = .{
        .dcid = toCid(dcid),
        .scid = toCid(scid),
        .token = if (token.len == 0) null else token.ptr,
        .tokenlen = token.len,
        .version = packet.version_1,
        .type = @as(u8, c.NGTCP2_PKT_INITIAL) + (first >> 4 & 3),
    };
}

pub fn accept(dest: [*c]c.ngtcp2_pkt_hd, pkt: [*c]const u8, pktlen: usize) callconv(.c) c_int {
    const bytes = slice(pkt, pktlen);
    if (bytes.len < initial_datagram_min) return c.NGTCP2_ERR_INVALID_ARGUMENT;
    const parsed = packet.parse(bytes, 0) catch return c.NGTCP2_ERR_INVALID_ARGUMENT;
    if (parsed != .protected or parsed.protected.type != .initial) return c.NGTCP2_ERR_INVALID_ARGUMENT;
    const initial = parsed.protected;
    if (initial.dcid.len < c.NGTCP2_MIN_INITIAL_DCIDLEN and initial.token.len == 0) return c.NGTCP2_ERR_INVALID_ARGUMENT;
    if (dest != null) fillHeader(dest, bytes[0], initial.dcid, initial.scid, initial.token);
    return 0;
}

pub fn decodeVersionCid(dest: [*c]c.ngtcp2_version_cid, data: [*c]const u8, datalen: usize, short_dcidlen: usize) callconv(.c) c_int {
    const head = packet.parseInvariant(slice(data, datalen), short_dcidlen) catch return c.NGTCP2_ERR_INVALID_ARGUMENT;
    dest.* = .{
        .version = head.version orelse 0,
        .dcid = head.dcid.ptr,
        .dcidlen = head.dcid.len,
        .scid = if (head.version == null) null else head.scid.ptr,
        .scidlen = head.scid.len,
    };
    return 0;
}

/// Returns the length of the header up to the packet number, or up to the token
/// for a Retry. As in ngtcp2, that token is not in `dest`.
pub fn decodeLongHeader(dest: [*c]c.ngtcp2_pkt_hd, pkt: [*c]const u8, pktlen: usize) callconv(.c) c.ngtcp2_ssize {
    const bytes = slice(pkt, pktlen);
    switch (packet.parse(bytes, 0) catch return c.NGTCP2_ERR_INVALID_ARGUMENT) {
        .protected => |p| {
            if (p.type == .one_rtt) return c.NGTCP2_ERR_INVALID_ARGUMENT;
            fillHeader(dest, bytes[0], p.dcid, p.scid, p.token);
            return @intCast(p.pn_offset);
        },
        .retry => |r| {
            fillHeader(dest, bytes[0], r.dcid, r.scid, "");
            return @intCast(r.covered.len - r.token.len);
        },
        else => return c.NGTCP2_ERR_INVALID_ARGUMENT,
    }
}

fn addressBytes(address: ?*const c.struct_sockaddr, length: c.socklen_t) ?[]const u8 {
    const size = std.math.cast(usize, length) orelse return null;
    if (address == null or size > quic.token.address_length_max) return null;
    return @as([*]const u8, @ptrCast(address.?))[0..size];
}

/// `remote_addr` is taken as it is, so padding in it must be zero.
pub fn generateRetryToken(
    token: [*c]u8,
    secret: [*c]const u8,
    secretlen: usize,
    version: u32,
    remote_addr: [*c]const c.struct_sockaddr,
    remote_addrlen: c.socklen_t,
    retry_scid: [*c]const c.ngtcp2_cid,
    odcid: [*c]const c.ngtcp2_cid,
    ts: c.ngtcp2_tstamp,
) callconv(.c) c.ngtcp2_ssize {
    const address = addressBytes(remote_addr, remote_addrlen) orelse return -1;
    const scid = fromCid(retry_scid) orelse return -1;
    const original = fromCid(odcid) orelse return -1;
    var nonce: [quic.token.nonce_length]u8 = undefined;
    if (!backend.fillRandom(&nonce)) return -1;
    var sealer: quic.token.Sealer = .init(slice(secret, secretlen));
    defer sealer.deinit();
    const sealed = sealer.retry(nonce, version, address, scid.slice(), original, ts);
    @memcpy(token[0..sealed.len], &sealed);
    return sealed.len;
}

pub fn verifyRetryToken(
    odcid: [*c]c.ngtcp2_cid,
    token: [*c]const u8,
    tokenlen: usize,
    secret: [*c]const u8,
    secretlen: usize,
    version: u32,
    remote_addr: [*c]const c.struct_sockaddr,
    remote_addrlen: c.socklen_t,
    dcid: [*c]const c.ngtcp2_cid,
    timeout: c.ngtcp2_duration,
    ts: c.ngtcp2_tstamp,
) callconv(.c) c_int {
    const address = addressBytes(remote_addr, remote_addrlen) orelse return -1;
    const destination = fromCid(dcid) orelse return -1;
    var sealer: quic.token.Sealer = .init(slice(secret, secretlen));
    defer sealer.deinit();
    const original = sealer.verifyRetry(slice(token, tokenlen), version, address, destination.slice(), ts, timeout) catch return -1;
    odcid.* = toCid(original.slice());
    return 0;
}

pub fn writeRetry(
    dest: [*c]u8,
    destlen: usize,
    version: u32,
    dcid: [*c]const c.ngtcp2_cid,
    scid: [*c]const c.ngtcp2_cid,
    odcid: [*c]const c.ngtcp2_cid,
    token: [*c]const u8,
    tokenlen: usize,
) callconv(.c) c.ngtcp2_ssize {
    if (version != packet.version_1) return -1;
    const to = fromCid(dcid) orelse return -1;
    const from = fromCid(scid) orelse return -1;
    const original = fromCid(odcid) orelse return -1;
    var unused: [1]u8 = undefined;
    if (!backend.fillRandom(&unused)) return -1;
    const written = quic.protection.writeRetry(dest[0..destlen], to.slice(), from.slice(), original.slice(), slice(token, tokenlen), @truncate(unused[0])) catch return -1;
    return @intCast(written.len);
}

/// The keys come from `scid`, the Destination Connection ID that the client chose.
pub fn writeStatelessClose(
    dest: [*c]u8,
    destlen: usize,
    version: u32,
    dcid: [*c]const c.ngtcp2_cid,
    scid: [*c]const c.ngtcp2_cid,
    error_code: u64,
    reason: [*c]const u8,
    reasonlen: usize,
) callconv(.c) c.ngtcp2_ssize {
    if (version != packet.version_1) return -1;
    const to = fromCid(dcid) orelse return -1;
    const from = fromCid(scid) orelse return -1;
    const written = closePacket(dest[0..destlen], to.slice(), from.slice(), error_code, slice(reason, reasonlen)) catch return -1;
    return @intCast(written.len);
}

fn closePacket(out: []u8, dcid: []const u8, scid: []const u8, error_code: u64, reason: []const u8) ![]u8 {
    var w: quic.varint.Writer = .init(out);
    const pn_length = 1;
    const pn = 0;
    const header: packet.LongHeader = .{ .type = .initial, .dcid = dcid, .scid = scid, .token = "", .pn = pn, .pn_length = pn_length };
    try packet.writeLongHeader(&w, header);
    const pn_offset = w.written().len - pn_length;
    const close: quic.frame.Frame = .{ .connection_close = .{ .code = error_code, .frame_type = 0, .reason = reason } };
    try close.write(&w);
    _ = try w.reserve(quic.crypto.tag_length);
    const bytes = out[0..w.written().len];
    packet.finishLongHeader(bytes, pn_offset, bytes.len - pn_offset);
    var secrets = quic.protection.initialSecrets(scid);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&secrets));
    var keys: quic.protection.Keys = try .init(backend.provider, .aes_128_gcm_sha256, &secrets.server);
    defer keys.deinit();
    try keys.seal(bytes, pn_offset, pn_length, pn);
    return bytes;
}
