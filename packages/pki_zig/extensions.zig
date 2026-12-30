//! Extensions of certificates, requests and revocation lists. Those of a
//! certificate are decoded into `Extensions`; what this package does not
//! apply sets `unhandled`, and the path is then refused.

const std = @import("std");
const der = @import("der.zig");
const names = @import("names.zig");

const serial_len_max = @import("certificate.zig").serial_len_max;
const Tag = der.Tag;

const count_max = 64;

pub const Extension = struct {
    id: []const u8,
    critical: bool,
    value: []const u8,

    /// For the extensions of RFC 5280, 2.5.29.n.
    pub fn standard(ext: Extension) ?u8 {
        return if (ext.id.len == 3 and ext.id[0] == 0x55 and ext.id[1] == 0x1d) ext.id[2] else null;
    }
};

/// Walks a SEQUENCE OF Extension and refuses one that is there twice.
pub const Iterator = struct {
    r: der.Reader,
    seen: [count_max][]const u8 = undefined,
    count: usize = 0,

    /// `encoded` is the whole SEQUENCE, which may not be empty.
    pub fn init(encoded: []const u8) der.Error!Iterator {
        const contents = try der.single(encoded, Tag.sequence);
        if (contents.len == 0) return error.Malformed;
        return .{ .r = .init(contents) };
    }

    pub fn next(it: *Iterator) der.Error!?Extension {
        if (it.r.isEmpty()) return null;
        var fields = try it.r.enter(Tag.sequence);
        const id = try fields.oid();
        if (it.count == it.seen.len) return error.Malformed;
        for (it.seen[0..it.count]) |prior| if (std.mem.eql(u8, prior, id)) return error.Malformed;
        it.seen[it.count] = id;
        it.count += 1;
        const critical = try fields.flag();
        const value = try fields.take(Tag.octet_string);
        try fields.finish();
        return .{ .id = id, .critical = critical, .value = value };
    }
};

pub const Id = struct {
    pub const subject_key_id = 14;
    pub const key_usage = 15;
    pub const subject_alt_name = 17;
    pub const basic_constraints = 19;
    pub const crl_number = 20;
    pub const name_constraints = 30;
    pub const authority_key_id = 35;
    pub const ext_key_usage = 37;
};

pub const purpose = struct {
    pub const server_auth = "\x2b\x06\x01\x05\x05\x07\x03\x01";
    pub const client_auth = "\x2b\x06\x01\x05\x05\x07\x03\x02";
    pub const any = "\x55\x1d\x25\x00";
};

const authority_info_access = "\x2b\x06\x01\x05\x05\x07\x01\x01";

pub const KeyUsage = struct {
    /// The first eight named bits, with digitalSignature on top.
    bits: u8,

    pub const digital_signature = 0x80;
    pub const key_cert_sign = 0x04;
    pub const crl_sign = 0x02;

    pub fn has(usage: KeyUsage, bit: u8) bool {
        return usage.bits & bit != 0;
    }

    fn parse(value: []const u8) der.Error!KeyUsage {
        const bits = try der.single(value, Tag.bit_string);
        // Nine named bits without trailing zeros, so the second byte can only
        // hold decipherOnly.
        if (bits.len < 2 or bits.len > 3 or bits[0] > 7 or (bits.len == 3 and (bits[0] != 7 or bits[2] != 0x80))) return error.Malformed;
        const last = bits[bits.len - 1];
        if (last == 0 or @ctz(last) != bits[0]) return error.Malformed;
        return .{ .bits = bits[1] };
    }
};

pub const Extensions = struct {
    /// A critical extension that is not known here, or a restriction that is
    /// not applied: policy mappings and constraints, inhibitAnyPolicy, and the
    /// obsolete forms of subjectAltName and basicConstraints.
    unhandled: bool = false,
    basic_constraints: ?struct { ca: bool, path_len: ?u32, critical: bool } = null,
    key_usage: ?KeyUsage = null,
    ext_key_usage: ?struct { server_auth: bool, client_auth: bool, any: bool, critical: bool } = null,
    alternative_names: ?struct { list: names.AlternativeNames, critical: bool } = null,
    name_constraints: ?struct { list: names.Constraints, critical: bool } = null,
    subject_key_id: ?struct { bytes: []const u8, critical: bool } = null,
    /// `issuer` is the contents of GeneralNames and `serial` is as in
    /// `Certificate.serial`.
    authority_key_id: ?struct { bytes: ?[]const u8, issuer: ?[]const u8, serial: ?[]const u8, critical: bool } = null,

    /// `encoded` is the whole SEQUENCE OF Extension.
    pub fn parse(encoded: []const u8) der.Error!Extensions {
        var self: Extensions = .{};
        var it: Iterator = try .init(encoded);
        while (try it.next()) |ext| {
            const id = ext.standard() orelse {
                if (std.mem.eql(u8, ext.id, authority_info_access)) try checkAccessDescriptions(ext.value);
                self.unhandled = self.unhandled or ext.critical;
                continue;
            };
            switch (id) {
                Id.basic_constraints => {
                    var r: der.Reader = .init(try der.single(ext.value, Tag.sequence));
                    const ca = try r.flag();
                    const path_len: ?u32 = if (r.isEmpty()) null else try r.small();
                    try r.finish();
                    if (path_len != null and !ca) return error.Malformed;
                    self.basic_constraints = .{ .ca = ca, .path_len = path_len, .critical = ext.critical };
                },
                Id.key_usage => self.key_usage = try .parse(ext.value),
                Id.ext_key_usage => {
                    var r: der.Reader = .init(try der.single(ext.value, Tag.sequence));
                    if (r.isEmpty()) return error.Malformed;
                    var server_auth = false;
                    var client_auth = false;
                    var any = false;
                    while (!r.isEmpty()) {
                        const usage = try r.oid();
                        if (std.mem.eql(u8, usage, purpose.server_auth)) server_auth = true;
                        if (std.mem.eql(u8, usage, purpose.client_auth)) client_auth = true;
                        if (std.mem.eql(u8, usage, purpose.any)) any = true;
                    }
                    self.ext_key_usage = .{ .server_auth = server_auth, .client_auth = client_auth, .any = any, .critical = ext.critical };
                },
                Id.subject_alt_name => self.alternative_names = .{ .list = try .parse(ext.value), .critical = ext.critical },
                Id.name_constraints => self.name_constraints = .{ .list = try .parse(ext.value), .critical = ext.critical },
                Id.subject_key_id => {
                    const bytes = try der.single(ext.value, Tag.octet_string);
                    if (bytes.len == 0) return error.Malformed;
                    self.subject_key_id = .{ .bytes = bytes, .critical = ext.critical };
                },
                Id.authority_key_id => {
                    var r: der.Reader = .init(try der.single(ext.value, Tag.sequence));
                    const bytes = try r.optional(Tag.primitive(0));
                    const issuer = try r.optional(Tag.constructed(1));
                    const serial = if (try r.optional(Tag.primitive(2))) |value| try der.unsignedDigits(value, serial_len_max) else null;
                    try r.finish();
                    if (bytes != null and bytes.?.len == 0) return error.Malformed;
                    self.authority_key_id = .{ .bytes = bytes, .issuer = issuer, .serial = serial, .critical = ext.critical };
                },
                7, 10, 33, 36, 54 => self.unhandled = true,
                else => self.unhandled = self.unhandled or ext.critical,
            }
        }
        return self;
    }
};

/// AuthorityInfoAccessSyntax. Nothing is fetched, so only the form matters.
fn checkAccessDescriptions(value: []const u8) der.Error!void {
    var list: der.Reader = .init(try der.single(value, Tag.sequence));
    if (list.isEmpty()) return error.Malformed;
    while (!list.isEmpty()) {
        var description = try list.enter(Tag.sequence);
        _ = try description.oid();
        if ((try description.next()).tag & 0xc0 != 0x80) return error.Malformed;
        try description.finish();
    }
}

const testing = std.testing;

fn one(comptime id: []const u8, comptime critical: bool, comptime value: []const u8) []const u8 {
    const flag = if (critical) "\x01\x01\xff" else "";
    const fields = "\x06" ++ [1]u8{id.len} ++ id ++ flag ++ "\x04" ++ [1]u8{value.len} ++ value;
    return "\x30" ++ [1]u8{fields.len} ++ fields;
}

fn parse(comptime list: []const u8) der.Error!Extensions {
    return .parse("\x30" ++ [1]u8{list.len} ++ list);
}

test "extensions are decoded strictly and never twice" {
    const ca = comptime one("\x55\x1d\x13", true, "\x30\x06\x01\x01\xff\x02\x01\x03");
    const ext = try parse(ca ++ comptime one("\x55\x1d\x0f", true, "\x03\x02\x01\x06"));
    try testing.expect(!ext.unhandled and ext.basic_constraints.?.ca and ext.basic_constraints.?.path_len == 3);
    try testing.expect(ext.key_usage.?.has(KeyUsage.key_cert_sign) and !ext.key_usage.?.has(KeyUsage.digital_signature));
    try testing.expectError(error.Malformed, parse(ca ++ ca));
    try testing.expectError(error.Malformed, parse(""));
    inline for (.{
        .{ "\x55\x1d\x13", "\x30\x03\x02\x01\x00" }, // a path length without cA
        .{ "\x55\x1d\x13", "\x30\x03\x01\x01\x00" }, // FALSE written out
        .{ "\x55\x1d\x0f", "\x03\x02\x00\x06" }, // unused bits not counted
        .{ "\x55\x1d\x0f", "\x03\x02\x07\x00" }, // no usage at all
        .{ "\x55\x1d\x0f", "\x03\x03\x07\x80\x00" },
        .{ "\x55\x1d\x25", "\x30\x00" },
        .{ "\x55\x1d\x0e", "\x04\x00" },
        .{ "\x55\x1d\x23", "\x30\x02\x80\x00" },
        .{ authority_info_access, "\x30\x00" },
        .{ authority_info_access, "\x04\x00" },
    }) |case| try testing.expectError(error.Malformed, parse(comptime one(case[0], false, case[1])));
}

fn authoritySerial(comptime contents: []const u8) []const u8 {
    return one("\x55\x1d\x23", false, "\x30" ++ [_]u8{contents.len + 2} ++ "\x82" ++ [_]u8{contents.len} ++ contents);
}

test "the serial number in an authority key identifier is a certificate's" {
    const long: [serial_len_max]u8 = @splat(1);
    inline for (.{ .{ "\x05", "\x05" }, .{ "\x00\x80", "\x80" }, .{ &long, &long } }) |case| {
        const parsed: Extensions = try parse(comptime authoritySerial(case[0]));
        try testing.expectEqualSlices(u8, case[1], parsed.authority_key_id.?.serial.?);
    }
    // Negative, padded, empty and too long.
    inline for (.{ "\x80", "\x00\x05", "", &long ++ "\x01" }) |serial|
        try testing.expectError(error.Malformed, parse(comptime authoritySerial(serial)));
}

test "a critical extension that is not known, or a restriction not applied, is remembered" {
    try testing.expect((try parse(comptime one("\x2a\x03", true, "\x05\x00"))).unhandled);
    try testing.expect(!(try parse(comptime one("\x2a\x03", false, "\x05\x00"))).unhandled);
    try testing.expect((try parse(comptime one("\x55\x1d\x63", true, "\x05\x00"))).unhandled);
    inline for (.{ 7, 10, 33, 36, 54 }) |id|
        try testing.expect((try parse(comptime one(&.{ 0x55, 0x1d, id }, false, "\x05\x00"))).unhandled);
}
