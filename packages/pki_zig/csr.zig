//! PKCS#10 certification requests (RFC 2986) with the extensions a requester
//! asks for (RFC 2985 section 5.4.2). Borrows the DER it was read from.

const std = @import("std");
const der = @import("der.zig");
const key = @import("key.zig");
const extensions = @import("extensions.zig");
const certificate = @import("certificate.zig");

const Tag = der.Tag;

pub const len_max = 64 * 1024;
const attributes_max = 32;

pub const extension_request = "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x0e";

pub const Request = struct {
    der: []const u8,
    signed: certificate.Signed,
    subject: certificate.Name,
    spki: []const u8,
    key: key.PublicKey,
    /// Empty if none are asked for. A CA decides what it grants.
    ext: extensions.Extensions,

    pub fn parse(bytes: []const u8) der.Error!Request {
        if (bytes.len > len_max) return error.Malformed;
        const signed: certificate.Signed = try .parse(bytes);
        var fields: der.Reader = .init(signed.contents);
        if (try fields.small() != 0) return error.Malformed;
        const subject: certificate.Name = try .read(&fields);
        const spki = (try fields.takeElement(Tag.sequence)).encoded;
        // Some requesters leave out the empty set of attributes.
        var attributes: der.Reader = .init(try fields.optional(Tag.constructed(0)) orelse "");
        try fields.finish();
        var ext: ?extensions.Extensions = null;
        var count: usize = 0;
        while (!attributes.isEmpty()) : (count += 1) {
            if (count == attributes_max) return error.Malformed;
            var attribute = try attributes.enter(Tag.sequence);
            const id = try attribute.oid();
            const values = try attribute.take(Tag.set);
            try attribute.finish();
            if (!std.mem.eql(u8, id, extension_request)) continue;
            if (ext != null) return error.Malformed;
            ext = try .parse(values);
        }
        return .{ .der = bytes, .signed = signed, .subject = subject, .spki = spki, .key = try .parse(spki), .ext = ext orelse .{} };
    }

    /// Checks that the requester holds the private key.
    pub fn verify(request: *const Request) error{ BadSignature, UnsupportedSignature, UnsupportedKey }!void {
        try request.key.check();
        return request.signed.verifyWith(request.spki);
    }
};
