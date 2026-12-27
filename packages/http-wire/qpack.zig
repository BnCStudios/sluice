//! qpack: field compression for HTTP/3 (RFC 9204) with the static table only.
//!
//! We announce a dynamic table capacity of zero, so the peer's encoder may not
//! insert or refer to anything, and we never use the peer's dynamic table
//! either. No field section can then block, and a section can be skipped
//! without losing compression state. Nothing here allocates.

const std = @import("std");
const hpack = @import("hpack.zig");
const huffman = @import("huffman.zig");
const prefix_coding = @import("prefix_coding.zig");

pub const Field = hpack.Field;

/// RFC 9204 Appendix A.
pub const static_table = [99]Field{
    .{ .name = ":authority", .value = "" },
    .{ .name = ":path", .value = "/" },
    .{ .name = "age", .value = "0" },
    .{ .name = "content-disposition", .value = "" },
    .{ .name = "content-length", .value = "0" },
    .{ .name = "cookie", .value = "" },
    .{ .name = "date", .value = "" },
    .{ .name = "etag", .value = "" },
    .{ .name = "if-modified-since", .value = "" },
    .{ .name = "if-none-match", .value = "" },
    .{ .name = "last-modified", .value = "" },
    .{ .name = "link", .value = "" },
    .{ .name = "location", .value = "" },
    .{ .name = "referer", .value = "" },
    .{ .name = "set-cookie", .value = "" },
    .{ .name = ":method", .value = "CONNECT" },
    .{ .name = ":method", .value = "DELETE" },
    .{ .name = ":method", .value = "GET" },
    .{ .name = ":method", .value = "HEAD" },
    .{ .name = ":method", .value = "OPTIONS" },
    .{ .name = ":method", .value = "POST" },
    .{ .name = ":method", .value = "PUT" },
    .{ .name = ":scheme", .value = "http" },
    .{ .name = ":scheme", .value = "https" },
    .{ .name = ":status", .value = "103" },
    .{ .name = ":status", .value = "200" },
    .{ .name = ":status", .value = "304" },
    .{ .name = ":status", .value = "404" },
    .{ .name = ":status", .value = "503" },
    .{ .name = "accept", .value = "*/*" },
    .{ .name = "accept", .value = "application/dns-message" },
    .{ .name = "accept-encoding", .value = "gzip, deflate, br" },
    .{ .name = "accept-ranges", .value = "bytes" },
    .{ .name = "access-control-allow-headers", .value = "cache-control" },
    .{ .name = "access-control-allow-headers", .value = "content-type" },
    .{ .name = "access-control-allow-origin", .value = "*" },
    .{ .name = "cache-control", .value = "max-age=0" },
    .{ .name = "cache-control", .value = "max-age=2592000" },
    .{ .name = "cache-control", .value = "max-age=604800" },
    .{ .name = "cache-control", .value = "no-cache" },
    .{ .name = "cache-control", .value = "no-store" },
    .{ .name = "cache-control", .value = "public, max-age=31536000" },
    .{ .name = "content-encoding", .value = "br" },
    .{ .name = "content-encoding", .value = "gzip" },
    .{ .name = "content-type", .value = "application/dns-message" },
    .{ .name = "content-type", .value = "application/javascript" },
    .{ .name = "content-type", .value = "application/json" },
    .{ .name = "content-type", .value = "application/x-www-form-urlencoded" },
    .{ .name = "content-type", .value = "image/gif" },
    .{ .name = "content-type", .value = "image/jpeg" },
    .{ .name = "content-type", .value = "image/png" },
    .{ .name = "content-type", .value = "text/css" },
    .{ .name = "content-type", .value = "text/html; charset=utf-8" },
    .{ .name = "content-type", .value = "text/plain" },
    .{ .name = "content-type", .value = "text/plain;charset=utf-8" },
    .{ .name = "range", .value = "bytes=0-" },
    .{ .name = "strict-transport-security", .value = "max-age=31536000" },
    .{ .name = "strict-transport-security", .value = "max-age=31536000; includesubdomains" },
    .{ .name = "strict-transport-security", .value = "max-age=31536000; includesubdomains; preload" },
    .{ .name = "vary", .value = "accept-encoding" },
    .{ .name = "vary", .value = "origin" },
    .{ .name = "x-content-type-options", .value = "nosniff" },
    .{ .name = "x-xss-protection", .value = "1; mode=block" },
    .{ .name = ":status", .value = "100" },
    .{ .name = ":status", .value = "204" },
    .{ .name = ":status", .value = "206" },
    .{ .name = ":status", .value = "302" },
    .{ .name = ":status", .value = "400" },
    .{ .name = ":status", .value = "403" },
    .{ .name = ":status", .value = "421" },
    .{ .name = ":status", .value = "425" },
    .{ .name = ":status", .value = "500" },
    .{ .name = "accept-language", .value = "" },
    .{ .name = "access-control-allow-credentials", .value = "FALSE" },
    .{ .name = "access-control-allow-credentials", .value = "TRUE" },
    .{ .name = "access-control-allow-headers", .value = "*" },
    .{ .name = "access-control-allow-methods", .value = "get" },
    .{ .name = "access-control-allow-methods", .value = "get, post, options" },
    .{ .name = "access-control-allow-methods", .value = "options" },
    .{ .name = "access-control-expose-headers", .value = "content-length" },
    .{ .name = "access-control-request-headers", .value = "content-type" },
    .{ .name = "access-control-request-method", .value = "get" },
    .{ .name = "access-control-request-method", .value = "post" },
    .{ .name = "alt-svc", .value = "clear" },
    .{ .name = "authorization", .value = "" },
    .{ .name = "content-security-policy", .value = "script-src 'none'; object-src 'none'; base-uri 'none'" },
    .{ .name = "early-data", .value = "1" },
    .{ .name = "expect-ct", .value = "" },
    .{ .name = "forwarded", .value = "" },
    .{ .name = "if-range", .value = "" },
    .{ .name = "origin", .value = "" },
    .{ .name = "purpose", .value = "prefetch" },
    .{ .name = "server", .value = "" },
    .{ .name = "timing-allow-origin", .value = "*" },
    .{ .name = "upgrade-insecure-requests", .value = "1" },
    .{ .name = "user-agent", .value = "" },
    .{ .name = "x-forwarded-for", .value = "" },
    .{ .name = "x-frame-options", .value = "deny" },
    .{ .name = "x-frame-options", .value = "sameorigin" },
};

/// For each entry, the next one with the same name, or zero (entry 0 has no
/// namesake).
const next_namesake: [static_table.len]u8 = blk: {
    @setEvalBranchQuota(200_000);
    var next: [static_table.len]u8 = @splat(0);
    for (static_table, 0..) |field, index| {
        for (static_table[index + 1 ..], index + 1..) |other, other_index| {
            if (!std.mem.eql(u8, other.name, field.name)) continue;
            next[index] = other_index;
            break;
        }
    }
    break :blk next;
};

/// The first entry with each name.
const first_by_name: std.StaticStringMap(u8) = blk: {
    @setEvalBranchQuota(200_000);
    var entries: [static_table.len]struct { []const u8, u8 } = undefined;
    var count: usize = 0;
    for (static_table, 0..) |field, index| {
        if (std.mem.findScalar(u8, &next_namesake, index) != null and index != 0) continue;
        entries[count] = .{ field.name, index };
        count += 1;
    }
    const names = entries[0..count].*;
    break :blk .initComptime(names);
};

/// The Encoded Field Section Prefix of a section without dynamic references:
/// Required Insert Count 0 and Base 0.
pub const section_prefix = [_]u8{ 0, 0 };

/// Largest output of `encodeField` for this field.
pub fn encodedLenMax(field: Field) usize {
    return prefix_coding.intLenMax(u32) + prefix_coding.stringLenMax(field.name.len) +
        prefix_coding.stringLenMax(field.value.len);
}

/// Writes one field line, whose name must already be lowercase. `out` must hold
/// `encodedLenMax(field)` bytes. Credentials are literals that no later hop may
/// put in a table (RFC 9204 Section 7.1.3).
pub fn encodeField(field: Field, out: []u8) usize {
    const never_index = hpack.chooseIndexing(field, std.math.maxInt(u32)) == .never;
    const never_flag = @as(u8, @intFromBool(never_index));
    const first = first_by_name.get(field.name) orelse {
        const len = prefix_coding.encodeString(3, 0x20 | never_flag << 4, field.name, out);
        return len + prefix_coding.encodeString(7, 0, field.value, out[len..]);
    };
    if (!never_index) {
        var index = first;
        while (true) {
            if (std.mem.eql(u8, static_table[index].value, field.value)) return prefix_coding.encodeInt(u32, 6, 0xc0, index, out);
            index = next_namesake[index];
            if (index == 0) break;
        }
    }
    const len = prefix_coding.encodeInt(u32, 4, 0x50 | never_flag << 5, first, out);
    return len + prefix_coding.encodeString(7, 0, field.value, out[len..]);
}

pub const DecodeError = error{
    InvalidInteger,
    InvalidHuffman,
    /// The static table has no such entry.
    InvalidIndex,
    /// The section needs a dynamic table, which we do not have.
    DynamicReference,
    /// The name or the field exceeds the caller's limits.
    FieldTooLarge,
};

/// Decodes one field section that arrives in pieces: the prefix and then its
/// lines. The result does not depend on how the input is cut. After an error
/// the decoder must not be used again.
pub const SectionDecoder = struct {
    step: Step = .insert_count,
    prefix_integer: prefix_coding.IntDecoder(u62) = .{},
    integer: prefix_coding.IntDecoder(u32) = .{},
    never_index: bool = false,
    is_huffman: bool = false,
    /// Encoded octets of the current string still to come.
    remaining: u32 = 0,
    /// Progress of the current string. Plain text only uses the length.
    text: huffman.Decoder = .{},
    /// Null when the name is a literal, which then starts the scratch buffer.
    static_name: ?[]const u8 = null,
    name_len: usize = 0,

    const Step = enum { insert_count, base, start, indexed, name_index, name_len, name, value_len, value };

    /// Octets of a Huffman string to decode before its length is checked again.
    const piece_max = 64;

    /// Decodes up to the next field and advances `in` past what it used.
    /// Returns null when the piece is used up, perhaps inside a line.
    ///
    /// A name may have `name_max` octets, and name and value together as many
    /// as `scratch` holds. Text over a limit is refused as soon as its
    /// announced or its decoded length shows it. `scratch` must be the same
    /// buffer until a field is returned, whose text is there or static.
    pub fn next(decoder: *SectionDecoder, in: *[]const u8, scratch: []u8, name_max: usize) DecodeError!?Field {
        while (in.len > 0) {
            const first = in.*[0];
            switch (decoder.step) {
                .insert_count => {
                    const count = try takeInt(&decoder.prefix_integer, 8, in) orelse return null;
                    if (count != 0) return error.DynamicReference;
                    decoder.step = .base;
                },
                .base => {
                    // Without dynamic references the Base has no effect and may
                    // have any valid value (RFC 9204 Section 4.5.1.2). A
                    // negative delta would put it below zero.
                    if (decoder.prefix_integer.shift == null and first & 0x80 != 0) return error.DynamicReference;
                    _ = try takeInt(&decoder.prefix_integer, 7, in) orelse return null;
                    decoder.step = .start;
                },
                .start => {
                    if (first & 0x80 != 0) {
                        if (first & 0x40 == 0) return error.DynamicReference;
                        decoder.step = .indexed;
                        continue;
                    }
                    // Both post-base forms name dynamic entries.
                    if (first & 0x60 == 0) return error.DynamicReference;
                    if (first & 0x40 != 0) {
                        if (first & 0x10 == 0) return error.DynamicReference;
                        decoder.never_index = first & 0x20 != 0;
                        decoder.step = .name_index;
                    } else {
                        decoder.never_index = first & 0x10 != 0;
                        decoder.static_name = null;
                        decoder.step = .name_len;
                    }
                },
                .indexed => {
                    const field = try lookup(try takeInt(&decoder.integer, 6, in) orelse return null);
                    if (field.name.len > name_max or field.name.len + field.value.len > scratch.len) return error.FieldTooLarge;
                    decoder.step = .start;
                    return field;
                },
                .name_index => {
                    const name = (try lookup(try takeInt(&decoder.integer, 4, in) orelse return null)).name;
                    if (name.len > @min(name_max, scratch.len)) return error.FieldTooLarge;
                    decoder.static_name = name;
                    decoder.name_len = name.len;
                    decoder.step = .value_len;
                },
                .name_len, .value_len => |step| {
                    const prefix: u4 = if (step == .name_len) 3 else 7;
                    if (decoder.integer.shift == null) decoder.is_huffman = first & @as(u8, 1) << @intCast(prefix) != 0;
                    decoder.remaining = try takeInt(&decoder.integer, prefix, in) orelse return null;
                    const limit = decoder.textMax(step == .name_len, scratch.len, name_max);
                    if (decoder.remaining > if (decoder.is_huffman) huffman.encodedLenMax(limit) else limit) return error.FieldTooLarge;
                    decoder.text = .{};
                    decoder.step = if (step == .name_len) .name else .value;
                    // An empty string has no octets to wait for.
                    if (decoder.remaining == 0) if (try decoder.finishString(scratch)) |field| return field;
                },
                .name, .value => |step| {
                    const limit = decoder.textMax(step == .name, scratch.len, name_max);
                    const start = if (step == .value and decoder.static_name == null) decoder.name_len else 0;
                    const out = scratch[start..][0..limit];
                    var piece = in.*[0..@min(in.len, decoder.remaining)];
                    if (decoder.is_huffman) {
                        piece = piece[0..@min(piece.len, piece_max)];
                        const result = decoder.text.feed(piece, out);
                        // The limit was passed before whatever is wrong behind it.
                        if (decoder.text.len > limit) return error.FieldTooLarge;
                        try result;
                    } else {
                        @memcpy(out[decoder.text.len..][0..piece.len], piece);
                        decoder.text.len += piece.len;
                    }
                    in.* = in.*[piece.len..];
                    decoder.remaining -= @intCast(piece.len);
                    if (decoder.remaining == 0) if (try decoder.finishString(scratch)) |field| return field;
                },
            }
        }
        return null;
    }

    /// Whether the section may end here: behind the prefix and between lines.
    pub fn complete(decoder: *const SectionDecoder) bool {
        return decoder.step == .start;
    }

    fn textMax(decoder: *const SectionDecoder, is_name: bool, field_max: usize, name_max: usize) usize {
        return if (is_name) @min(name_max, field_max) else field_max - decoder.name_len;
    }

    /// Ends the current string; after the value, the field is complete.
    fn finishString(decoder: *SectionDecoder, scratch: []const u8) DecodeError!?Field {
        if (decoder.is_huffman) try decoder.text.finish();
        if (decoder.step == .name) {
            decoder.name_len = decoder.text.len;
            decoder.step = .value_len;
            return null;
        }
        decoder.step = .start;
        const name = decoder.static_name orelse scratch[0..decoder.name_len];
        const start = if (decoder.static_name == null) name.len else 0;
        return .{ .name = name, .value = scratch[start..][0..decoder.text.len], .never_index = decoder.never_index };
    }

    fn takeInt(integer: anytype, prefix: u4, in: *[]const u8) error{InvalidInteger}!?@TypeOf(integer.value) {
        while (in.len > 0) {
            const octet = in.*[0];
            in.* = in.*[1..];
            const value = try integer.feed(prefix, octet) orelse continue;
            integer.* = .{};
            return value;
        }
        return null;
    }
};

fn lookup(index: u32) error{InvalidIndex}!Field {
    return if (index < static_table.len) static_table[index] else error.InvalidIndex;
}

/// Checks the peer's encoder stream. The only instruction that a capacity of
/// zero allows is to set the capacity to zero.
pub const EncoderStream = struct {
    /// A larger capacity has begun, which is an error once its next octet comes.
    is_cut: bool = false,

    /// Returns the number of instructions in `in`.
    pub fn check(stream: *EncoderStream, in: []const u8) error{EncoderStreamError}!usize {
        for (in, 1..) |octet, count| {
            if (!stream.is_cut and octet == 0x20) continue;
            if (stream.is_cut or octet != 0x3f or count < in.len) return error.EncoderStreamError;
            stream.is_cut = true;
        }
        return in.len;
    }
};

/// Checks the peer's decoder stream. We never send dynamic references, so there
/// is nothing to acknowledge and only cancellations are valid.
pub const DecoderStream = struct {
    partial: [prefix_coding.intLenMax(u62)]u8 = undefined,
    partial_len: u8 = 0,

    /// Returns the number of instructions that `in` completed.
    pub fn check(stream: *DecoderStream, in: []const u8) error{DecoderStreamError}!usize {
        var count: usize = 0;
        for (in) |octet| {
            if (stream.partial_len == 0 and octet & 0xc0 != 0x40) return error.DecoderStreamError;
            stream.partial[stream.partial_len] = octet;
            stream.partial_len += 1;
            _ = prefix_coding.decodeInt(u62, 6, stream.partial[0..stream.partial_len]) catch |err| switch (err) {
                // The decoder refuses a longer integer than `partial` holds.
                error.Truncated => if (stream.partial_len < stream.partial.len) continue else return error.DecoderStreamError,
                error.InvalidInteger => return error.DecoderStreamError,
            };
            stream.partial_len = 0;
            count += 1;
        }
        return count;
    }
};

test {
    _ = @import("qpack_test.zig");
}
