//! PEM blocks (RFC 7468), under the rules `pki.x509` has for provisioned
//! files: only whitespace may surround a block, and a partial or damaged block
//! is an error, never the end of the input. Encryption is not supported: a
//! block that has any is refused as `Encrypted`.

const std = @import("std");

pub const Error = error{ Malformed, Encrypted };

const begin_prefix = "-----BEGIN ";
const end_prefix = "-----END ";
const dashes = "-----";
const whitespace = " \t\r\n";
const label_len_max = 64;

pub const Block = struct {
    /// Text between `-----BEGIN ` and `-----`, such as `CERTIFICATE`.
    label: []const u8,
    /// The lines between the delimiters.
    body: []const u8,

    /// An encrypted PKCS#8 key or RFC 1421 encryption headers.
    pub fn isEncrypted(block: Block) bool {
        return std.mem.eql(u8, block.label, "ENCRYPTED PRIVATE KEY") or
            std.mem.indexOf(u8, block.body, "Proc-Type:") != null or std.mem.indexOf(u8, block.body, "DEK-Info:") != null;
    }

    /// A buffer for `decode` never has to be longer.
    pub fn decodedLenMax(block: Block) usize {
        return block.body.len / 4 * 3;
    }

    /// Decodes into `out`, which the caller wipes if the block is a secret,
    /// also after an error.
    pub fn decode(block: Block, out: []u8) (Error || error{NoSpaceLeft})![]u8 {
        if (block.isEncrypted()) return error.Encrypted;
        const decoder = comptime std.base64.standard.decoderWithIgnore(whitespace);
        const length = decoder.decode(out, block.body) catch |err| switch (err) {
            error.NoSpaceLeft => return error.NoSpaceLeft,
            else => return error.Malformed,
        };
        if (length == 0) return error.Malformed;
        return out[0..length];
    }
};

pub const Blocks = struct {
    rest: []const u8,

    pub fn init(text: []const u8) Blocks {
        return .{ .rest = text };
    }

    /// The next block, or null once only whitespace is left.
    pub fn next(self: *Blocks) error{Malformed}!?Block {
        const start = std.mem.indexOfNone(u8, self.rest, whitespace) orelse {
            self.rest = self.rest[self.rest.len..];
            return null;
        };
        const tail = self.rest[start..];
        if (!std.mem.startsWith(u8, tail, begin_prefix)) return error.Malformed;
        const label_end = std.mem.indexOfPos(u8, tail, begin_prefix.len, dashes) orelse return error.Malformed;
        const label = tail[begin_prefix.len..label_end];
        if (label.len == 0 or label.len > label_len_max) return error.Malformed;
        for (label) |byte| switch (byte) {
            'A'...'Z', '0'...'9', ' ' => {},
            else => return error.Malformed,
        };
        const body_start = label_end + dashes.len;
        const body_end = std.mem.indexOfPos(u8, tail, body_start, end_prefix) orelse return error.Malformed;
        const body = tail[body_start..body_end];
        const opener_ends_line = std.mem.startsWith(u8, body, "\n") or std.mem.startsWith(u8, body, "\r\n");
        if (!opener_ends_line or !std.mem.endsWith(u8, body, "\n")) return error.Malformed;
        if (std.mem.indexOf(u8, body, dashes) != null) return error.Malformed;
        const closer = tail[body_end + end_prefix.len ..];
        if (!std.mem.startsWith(u8, closer, label) or !std.mem.startsWith(u8, closer[label.len..], dashes)) return error.Malformed;
        const rest = closer[label.len + dashes.len ..];
        if (rest.len != 0 and std.mem.indexOfScalar(u8, whitespace, rest[0]) == null) return error.Malformed;
        self.rest = rest;
        return .{ .label = label, .body = body };
    }
};

/// The only block in `text`, which must have one of `labels`.
pub fn only(text: []const u8, labels: []const []const u8) Error!Block {
    var blocks: Blocks = .init(text);
    const block = try blocks.next() orelse return error.Malformed;
    if (block.isEncrypted()) return error.Encrypted;
    for (labels) |label| {
        if (std.mem.eql(u8, block.label, label)) break;
    } else return error.Malformed;
    if (try blocks.next() != null) return error.Malformed;
    return block;
}

/// Writes one block with lines of 64 characters and returns the text. `contents`
/// may not be empty, because `Block.decode` refuses that.
pub fn encode(out: []u8, label: []const u8, contents: []const u8) error{NoSpaceLeft}![]const u8 {
    const encoder = std.base64.standard.Encoder;
    var w: std.Io.Writer = .fixed(out);
    w.print("-----BEGIN {s}-----\n", .{label}) catch return error.NoSpaceLeft;
    var rest = contents;
    while (rest.len != 0) {
        const count = @min(48, rest.len);
        var line: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &line);
        w.print("{s}\n", .{encoder.encode(&line, rest[0..count])}) catch return error.NoSpaceLeft;
        rest = rest[count..];
    }
    w.print("-----END {s}-----\n", .{label}) catch return error.NoSpaceLeft;
    return w.buffered();
}

const testing = std.testing;

test "blocks round trip and damaged input is an error, not the end" {
    var text_buffer: [1024]u8 = undefined;
    var out: [256]u8 = undefined;
    var contents: [200]u8 = undefined;
    for (&contents, 0..) |*byte, i| byte.* = @truncate(i *% 37);
    for ([_]usize{ 1, 47, 48, 49, 96, 200 }) |length| {
        const text = try encode(&text_buffer, "CERTIFICATE", contents[0..length]);
        const block = try only(text, &.{ "X509 CRL", "CERTIFICATE" });
        try testing.expect(block.decodedLenMax() >= length);
        try testing.expectEqualSlices(u8, contents[0..length], try block.decode(&out));
        try testing.expectError(error.NoSpaceLeft, block.decode(out[0 .. length - 1]));
        try testing.expectError(error.Malformed, only(text, &.{"X509 CRL"}));
        // A cut anywhere is an error, except where only the last newline goes.
        for (0..text.len - 1) |cut| {
            var blocks: Blocks = .init(text[0..cut]);
            if (cut == 0) try testing.expectEqual(null, try blocks.next()) else try testing.expectError(error.Malformed, blocks.next());
        }
    }
}

test "text around blocks, encryption and bad base64 are refused" {
    const good = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    var two: Blocks = .init(" \r\n" ++ good ++ "\t" ++ good);
    try testing.expect(try two.next() != null);
    try testing.expect(try two.next() != null);
    try testing.expectEqual(null, try two.next());
    try testing.expectError(error.Malformed, only(good ++ good, &.{"CERTIFICATE"}));
    for ([_][]const u8{ "note\n" ++ good, good ++ "-", good ++ "# note", "-----BEGIN CERTIFICATE-----AAAA\n-----END CERTIFICATE-----" }) |text|
        try testing.expectError(error.Malformed, only(text, &.{"CERTIFICATE"}));

    var out: [32]u8 = undefined;
    const bodies = [_][]const u8{ "", "A", "AAA", "AAB=", "AA==AAAA", "AA=", "AAAA=", "AA*A", "====" };
    for (bodies) |body| {
        var buffer: [128]u8 = undefined;
        const text = try std.fmt.bufPrint(&buffer, "-----BEGIN CERTIFICATE-----\n{s}\n-----END CERTIFICATE-----", .{body});
        try testing.expectError(error.Malformed, (try only(text, &.{"CERTIFICATE"})).decode(&out));
    }
    const encrypted = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n";
    const legacy = "-----BEGIN EC PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\nAAAA\n-----END EC PRIVATE KEY-----\n";
    for ([_][]const u8{ encrypted, legacy }) |text| {
        try testing.expectError(error.Encrypted, only(text, &.{ "PRIVATE KEY", "EC PRIVATE KEY" }));
        var blocks: Blocks = .init(text);
        try testing.expectError(error.Encrypted, (try blocks.next()).?.decode(&out));
    }
}
