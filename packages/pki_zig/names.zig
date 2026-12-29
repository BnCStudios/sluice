//! Host names, addresses and name constraints (RFC 5280 section 4.2.1.10,
//! RFC 9525). DNS and IP constraints are applied. For any other kind the rule
//! is to fail closed: if a constraint and a name of that kind meet on a path,
//! the path is refused. A subject counts as a directory name.

const std = @import("std");
const der = @import("der.zig");

const Tag = der.Tag;

pub const GeneralName = union(enum) {
    dns: []const u8,
    /// 4 or 16 bytes, or 8 or 32 with the mask in a constraint.
    ip: []const u8,
    email: []const u8,
    uri: []const u8,
    directory: []const u8,
    other_name,
    registered_id,

    const Place = enum { alternative_name, constraint };

    fn read(r: *der.Reader, place: Place) der.Error!GeneralName {
        const name = try readShallow(r, place);
        if (name == .directory) {
            var fields: der.Reader = .init(name.directory);
            _ = try @import("certificate.zig").Name.read(&fields);
            try fields.finish();
        }
        return name;
    }

    /// Leaves the attributes of a directory name alone. There can be thousands,
    /// and a constraint is read again for every name it is compared with.
    fn readShallow(r: *der.Reader, place: Place) der.Error!GeneralName {
        const element = try r.next();
        return switch (element.tag) {
            Tag.constructed(0) => {
                var fields: der.Reader = .init(element.value);
                _ = try fields.oid();
                var value = try fields.enter(Tag.constructed(0));
                _ = try value.next();
                try value.finish();
                try fields.finish();
                return .other_name;
            },
            Tag.primitive(1) => .{ .email = element.value },
            Tag.primitive(2) => .{ .dns = element.value },
            Tag.constructed(4) => .{ .directory = element.value },
            Tag.primitive(6) => .{ .uri = element.value },
            Tag.primitive(7) => {
                const v4: usize, const v6: usize = if (place == .constraint) .{ 8, 32 } else .{ 4, 16 };
                if (element.value.len != v4 and element.value.len != v6) return error.Malformed;
                return .{ .ip = element.value };
            },
            Tag.primitive(8) => if (der.isOid(element.value)) .registered_id else error.Malformed,
            // X.400 addresses and EDI party names are not read.
            else => error.Malformed,
        };
    }
};

/// subjectAltName, checked by `parse`: every entry has a known tag.
pub const AlternativeNames = struct {
    contents: []const u8,

    pub fn parse(value: []const u8) der.Error!AlternativeNames {
        const names: AlternativeNames = .{ .contents = try der.single(value, Tag.sequence) };
        var r: der.Reader = .init(names.contents);
        if (r.isEmpty()) return error.Malformed;
        while (!r.isEmpty()) _ = try GeneralName.read(&r, .alternative_name);
        return names;
    }

    pub const Iterator = struct {
        r: der.Reader,

        pub fn next(it: *Iterator) ?GeneralName {
            if (it.r.isEmpty()) return null;
            return GeneralName.readShallow(&it.r, .alternative_name) catch unreachable; // checked by `parse`
        }
    };

    pub fn iterate(names: AlternativeNames) Iterator {
        return .{ .r = .init(names.contents) };
    }

    /// The common name is never looked at. A DNS name is compared without case,
    /// and `*` stands for exactly one label. An address matches only the same
    /// bytes in an iPAddress entry.
    pub fn match(names: AlternativeNames, identity: Identity) bool {
        var it = names.iterate();
        while (it.next()) |name| switch (name) {
            .dns => |pattern| switch (identity) {
                .dns => |host| if (matchDns(pattern, host)) return true,
                .ip => {},
            },
            .ip => |bytes| switch (identity) {
                .ip => |ip| if (std.mem.eql(u8, bytes, ip.slice())) return true,
                .dns => {},
            },
            else => {},
        };
        return false;
    }

    /// True for a DNS entry that is the wildcard `pattern` itself.
    pub fn hasWildcard(names: AlternativeNames, pattern: []const u8) bool {
        if (!isDnsName(pattern, .{ .wildcard = true, .underscore = true }) or pattern[0] != '*') return false;
        var it = names.iterate();
        while (it.next()) |name| switch (name) {
            .dns => |entry| if (std.ascii.eqlIgnoreCase(entry, pattern)) return true,
            else => {},
        };
        return false;
    }
};

/// Who the peer has to be.
pub const Identity = union(enum) {
    dns: []const u8,
    ip: Ip,

    pub const Ip = struct {
        bytes: [16]u8,
        len: u8,

        pub fn slice(ip: *const Ip) []const u8 {
            return ip.bytes[0..ip.len];
        }
    };

    /// An IPv4 or IPv6 literal without brackets, or a host name without a
    /// trailing dot. Borrows `host`.
    pub fn parse(host: []const u8) error{InvalidHost}!Identity {
        if (std.Io.net.Ip4Address.parse(host, 0)) |v4| {
            var ip: Ip = .{ .bytes = @splat(0), .len = 4 };
            ip.bytes[0..4].* = v4.bytes;
            return .{ .ip = ip };
        } else |_| {}
        if (std.mem.indexOfScalar(u8, host, ':') != null) {
            if (std.mem.indexOfScalar(u8, host, '%') != null) return error.InvalidHost;
            const v6 = std.Io.net.Ip6Address.parse(host, 0) catch return error.InvalidHost;
            return .{ .ip = .{ .bytes = v6.bytes, .len = 16 } };
        }
        if (!isDnsName(host, .{ .underscore = true })) return error.InvalidHost;
        return .{ .dns = host };
    }
};

pub const DnsRules = struct {
    /// A whole leftmost `*` label above at least two others.
    wildcard: bool = false,
    /// Not in host names (RFC 1123), but internal names have them.
    underscore: bool = false,
};

/// ASCII letters, digits and inner hyphens in labels of 1 to 63 bytes. The
/// last label is not a number, so nothing here reads as an IPv4 address.
pub fn isDnsName(name: []const u8, rules: DnsRules) bool {
    if (name.len == 0 or name.len > 253) return false;
    var labels = std.mem.splitScalar(u8, name, '.');
    var count: usize = 0;
    var wildcard = false;
    var numeric = false;
    while (labels.next()) |label| : (count += 1) {
        if (count == 0 and rules.wildcard and std.mem.eql(u8, label, "*")) {
            wildcard = true;
            continue;
        }
        if (label.len == 0 or label.len > 63 or label[0] == '-' or label[label.len - 1] == '-') return false;
        numeric = true;
        for (label) |c| {
            if (!std.ascii.isDigit(c)) numeric = false;
            if (!std.ascii.isAlphanumeric(c) and c != '-' and !(c == '_' and rules.underscore)) return false;
        }
    }
    return !numeric and (!wildcard or count >= 3);
}

fn matchDns(pattern: []const u8, host: []const u8) bool {
    if (!isDnsName(pattern, .{ .wildcard = true, .underscore = true })) return false;
    if (pattern[0] != '*') return std.ascii.eqlIgnoreCase(pattern, host);
    const dot = std.mem.indexOfScalar(u8, host, '.') orelse return false;
    return dot != 0 and std.ascii.eqlIgnoreCase(pattern[1..], host[dot..]);
}

/// Comparisons left. Constraints times names grows with the square of what a
/// peer sends, so one validation has a fixed number.
pub const Budget = struct {
    left: u32,

    pub fn spend(budget: *Budget) error{LimitExceeded}!void {
        if (budget.left == 0) return error.LimitExceeded;
        budget.left -= 1;
    }
};

pub const ConstraintError = error{ NameConstraintViolation, UnsupportedNameConstraint, LimitExceeded };

/// NameConstraints, checked by `parse`.
pub const Constraints = struct {
    permitted: []const u8,
    excluded: []const u8,
    /// A DNS constraint starts with a dot, which RFC 5280 has for URIs only.
    /// No path accepts it.
    leading_dot: bool = false,

    pub fn parse(value: []const u8) der.Error!Constraints {
        var r: der.Reader = .init(try der.single(value, Tag.sequence));
        const permitted = try r.optional(Tag.constructed(0));
        const excluded = try r.optional(Tag.constructed(1));
        try r.finish();
        if (permitted == null and excluded == null) return error.Malformed;
        var self: Constraints = .{ .permitted = permitted orelse "", .excluded = excluded orelse "" };
        for ([_]?[]const u8{ permitted, excluded }) |present| {
            const subtrees = present orelse continue;
            if (subtrees.len == 0) return error.Malformed;
            var it: Subtrees = .init(subtrees);
            while (try it.read(GeneralName.read)) |base| switch (base) {
                .dns => |name| {
                    if (name.len == 0) continue; // Every name.
                    const dot = name[0] == '.';
                    self.leading_dot = self.leading_dot or dot;
                    if (!isDnsName(name[@intFromBool(dot)..], .{ .underscore = true })) return error.Malformed;
                },
                .ip => |bytes| if (!isPrefixMask(bytes[bytes.len / 2 ..])) return error.Malformed,
                else => {},
            };
        }
        return self;
    }

    const Subtrees = struct {
        r: der.Reader,

        fn init(contents: []const u8) Subtrees {
            return .{ .r = .init(contents) };
        }

        fn read(it: *Subtrees, comptime readName: fn (*der.Reader, GeneralName.Place) der.Error!GeneralName) der.Error!?GeneralName {
            if (it.r.isEmpty()) return null;
            var subtree = try it.r.enter(Tag.sequence);
            const base = try readName(&subtree, .constraint);
            // `minimum` has only its default and `maximum` is not used.
            try subtree.finish();
            return base;
        }

        fn next(it: *Subtrees) ?GeneralName {
            return it.read(GeneralName.readShallow) catch unreachable; // checked by `parse`
        }
    };

    /// Checks the names of one certificate below the constrained CA.
    pub fn check(self: Constraints, subject: Subject, names: ?AlternativeNames, budget: *Budget) ConstraintError!void {
        if (names) |list| {
            var it = list.iterate();
            while (it.next()) |name| try self.checkName(name, budget);
        }
        for ([_][]const u8{ self.permitted, self.excluded }) |subtrees| {
            var it: Subtrees = .init(subtrees);
            while (it.next()) |base| {
                try budget.spend();
                switch (base) {
                    .directory => if (!subject.empty) return error.UnsupportedNameConstraint,
                    .email => if (subject.has_email) return error.UnsupportedNameConstraint,
                    else => {},
                }
            }
        }
    }

    fn checkName(self: Constraints, name: GeneralName, budget: *Budget) ConstraintError!void {
        var constrained = false;
        var permitted = false;
        var it: Subtrees = .init(self.permitted);
        while (it.next()) |base| {
            try budget.spend();
            if (std.meta.activeTag(base) != std.meta.activeTag(name)) continue;
            constrained = true;
            permitted = permitted or switch (name) {
                .dns => |dns| try dnsWithin(dns, base.dns),
                .ip => |ip| ipWithin(ip, base.ip),
                else => return error.UnsupportedNameConstraint,
            };
        }
        if (constrained and !permitted) return error.NameConstraintViolation;
        it = .init(self.excluded);
        while (it.next()) |base| {
            try budget.spend();
            if (std.meta.activeTag(base) != std.meta.activeTag(name)) continue;
            const hit = switch (name) {
                .dns => |dns| try dnsOverlaps(dns, base.dns),
                .ip => |ip| ipWithin(ip, base.ip),
                else => return error.UnsupportedNameConstraint,
            };
            if (hit) return error.NameConstraintViolation;
        }
    }
};

/// What `Constraints` needs to know about a subject.
pub const Subject = struct { empty: bool, has_email: bool };

/// True when every host that `name` stands for lies in the subtree `base`.
fn dnsWithin(name: []const u8, base: []const u8) error{NameConstraintViolation}!bool {
    if (!isDnsName(name, .{ .wildcard = true, .underscore = true })) return error.NameConstraintViolation;
    if (base.len == 0) return true;
    const wildcard = name[0] == '*';
    const suffix = if (wildcard) name[2..] else name;
    if (std.ascii.eqlIgnoreCase(suffix, base)) return true;
    return suffix.len > base.len and suffix[suffix.len - base.len - 1] == '.' and endsWithIgnoreCase(suffix, base);
}

/// True when some host that `name` stands for lies in the subtree `base`. A
/// wildcard also meets an exclusion one label below it (CVE-2025-61727).
fn dnsOverlaps(name: []const u8, base: []const u8) error{NameConstraintViolation}!bool {
    if (try dnsWithin(name, base)) return true;
    if (name[0] != '*' or base[0] == '.') return false;
    const dot = std.mem.indexOfScalar(u8, base, '.') orelse return false;
    return std.ascii.eqlIgnoreCase(base[dot..], name[1..]);
}

fn endsWithIgnoreCase(text: []const u8, suffix: []const u8) bool {
    return text.len >= suffix.len and std.ascii.eqlIgnoreCase(text[text.len - suffix.len ..], suffix);
}

/// `range` is an address followed by its mask.
fn ipWithin(address: []const u8, range: []const u8) bool {
    if (range.len != 2 * address.len) return false;
    for (address, range[0..address.len], range[address.len..]) |a, base, mask| if ((a ^ base) & mask != 0) return false;
    return true;
}

fn isPrefixMask(mask: []const u8) bool {
    var ended = false;
    for (mask) |byte| {
        if (ended and byte != 0) return false;
        if (byte != 0xff) {
            ended = true;
            if (@clz(~byte) + @ctz(byte) != 8 and byte != 0) return false;
        }
    }
    return true;
}

const testing = std.testing;

fn tlv(comptime tag: u8, comptime value: []const u8) []const u8 {
    return &[_]u8{ tag, value.len } ++ value;
}

fn sequence(comptime contents: []const u8) []const u8 {
    return tlv(Tag.sequence, contents);
}

fn dnsEntry(comptime name: []const u8) []const u8 {
    return tlv(Tag.primitive(2), name);
}

fn ipEntry(comptime bytes: []const u8) []const u8 {
    return tlv(Tag.primitive(7), bytes);
}

test "host names match alternative names label by label" {
    const names: AlternativeNames = try .parse(comptime sequence(dnsEntry("Example.com") ++ dnsEntry("*.wild.example.com") ++ dnsEntry("w*.example.com") ++ dnsEntry("*.com") ++
        dnsEntry("10.0.0.1") ++ dnsEntry("my_service") ++ ipEntry("\x7f\x00\x00\x01")));
    for ([_][]const u8{ "example.com", "EXAMPLE.com", "a.wild.example.com", "A.WILD.example.com", "my_service", "127.0.0.1" }) |host|
        try testing.expect(names.match(try .parse(host)));
    // A wildcard is one label: not none, not two, and never part of one.
    for ([_][]const u8{ "wild.example.com", "a.b.wild.example.com", "www.example.com", "other.com", "10.0.0.1", "127.0.0.2", "::ffff:127.0.0.1", "xexample.com" }) |host|
        try testing.expect(!names.match(try .parse(host)));
    for ([_][]const u8{ "", ".", ".example.com", "example.com.", "a..b", "*.example.com", "a\x00.example.com", "1.2.3", "127.1", "fe80::1%eth0", "[::1]", "-a.com" }) |host|
        try testing.expectError(error.InvalidHost, Identity.parse(host));
    try testing.expect(names.hasWildcard("*.WILD.example.com"));
    try testing.expect(!names.hasWildcard("*.com"));
    try testing.expect(!names.hasWildcard("*.example.com"));
    try testing.expect(!names.hasWildcard("example.com"));
}

test "alternative names need known tags and whole addresses" {
    inline for (.{ "", comptime dnsEntry("a"), "\x30\x00", sequence(ipEntry("\x7f\x00\x00")), sequence(tlv(0x82 + 0x20, "a")), sequence(tlv(0x89, "a")), sequence("\x82\x05a"), sequence(tlv(0xa0, "")), sequence(tlv(0x88, "\x80")), sequence(tlv(0xa4, "\x05\x00")), sequence(tlv(0xa3, "\x30\x00")) }) |value|
        try testing.expectError(error.Malformed, AlternativeNames.parse(value));
}

fn constraints(comptime permitted: []const u8, comptime excluded: []const u8) !Constraints {
    comptime var contents: []const u8 = "";
    if (permitted.len != 0) contents = contents ++ comptime tlv(Tag.constructed(0), permitted);
    if (excluded.len != 0) contents = contents ++ comptime tlv(Tag.constructed(1), excluded);
    return Constraints.parse(comptime sequence(contents));
}

fn allows(c: Constraints, comptime names: []const u8) !void {
    var budget: Budget = .{ .left = 100 };
    try c.check(.{ .empty = true, .has_email = false }, try .parse(comptime sequence(names)), &budget);
}

test "DNS constraints cover a name and everything below it" {
    const permitted = try constraints(comptime sequence(dnsEntry("example.com")), "");
    try allows(permitted, dnsEntry("example.com") ++ dnsEntry("a.b.EXAMPLE.com") ++ dnsEntry("*.example.com"));
    // Another kind of name is not constrained.
    try allows(permitted, ipEntry("\x0a\x00\x00\x01"));
    inline for (.{ "badexample.com", "example.org", "com", "*.com.example", ".example.com", "example.com." }) |name|
        try testing.expectError(error.NameConstraintViolation, allows(permitted, dnsEntry("example.com") ++ dnsEntry(name)));
    // A wildcard is permitted only if all it stands for is.
    try testing.expectError(error.NameConstraintViolation, allows(try constraints(comptime sequence(dnsEntry("a.example.com")), ""), dnsEntry("*.example.com")));

    const excluded = try constraints("", comptime sequence(dnsEntry("bad.example.com")));
    try allows(excluded, dnsEntry("example.com") ++ dnsEntry("notbad.example.com") ++ dnsEntry("*.a.example.com"));
    inline for (.{ "bad.example.com", "a.bad.example.com", "*.bad.example.com", "*.example.com" }) |name|
        try testing.expectError(error.NameConstraintViolation, allows(excluded, dnsEntry(name)));
    try testing.expectError(error.NameConstraintViolation, allows(try constraints("", comptime sequence(dnsEntry(""))), dnsEntry("example.com")));
    try testing.expect((try constraints(comptime sequence(dnsEntry(".example.com")), "")).leading_dot);
    try testing.expectError(error.Malformed, constraints(comptime sequence(dnsEntry("..example.com")), ""));
}

test "IP constraints compare the masked bits of the same address family" {
    const permitted = try constraints(comptime sequence(ipEntry("\x0a\x01\x00\x00\xff\xff\x80\x00")), "");
    try allows(permitted, ipEntry("\x0a\x01\x7f\xff") ++ dnsEntry("example.com"));
    try testing.expectError(error.NameConstraintViolation, allows(permitted, ipEntry("\x0a\x01\x80\x00")));
    try testing.expectError(error.NameConstraintViolation, allows(permitted, ipEntry("\x0a\x01\x00\x01") ++ ipEntry(&@as([16]u8, @splat(0)))));
    const excluded = try constraints("", comptime sequence(ipEntry("\x0a\x00\x00\x00\xff\x00\x00\x00")));
    try testing.expectError(error.NameConstraintViolation, allows(excluded, ipEntry("\x0a\xff\xff\xff")));
    try allows(excluded, ipEntry("\x0b\x00\x00\x00"));
}

test "constraints of an unsupported kind refuse only paths with such a name" {
    const email = try constraints(comptime sequence(tlv(0x81, "example.com")), "");
    try allows(email, dnsEntry("example.com"));
    try testing.expectError(error.UnsupportedNameConstraint, allows(email, tlv(0x81, "a@example.com")));
    const others = try constraints("", comptime sequence(tlv(0x86, "example.com")) ++ sequence(tlv(0xa0, "\x06\x01\x2a\xa0\x02\x05\x00")) ++ sequence(tlv(0xa4, "\x30\x00")));
    try allows(others, dnsEntry("example.com"));
    try testing.expectError(error.UnsupportedNameConstraint, allows(others, tlv(0x86, "https://example.org")));
    try testing.expectError(error.UnsupportedNameConstraint, allows(others, tlv(0xa0, "\x06\x01\x2a\xa0\x02\x05\x00")));
    var budget: Budget = .{ .left = 100 };
    try testing.expectError(error.UnsupportedNameConstraint, others.check(.{ .empty = false, .has_email = false }, null, &budget));
    try testing.expectError(error.UnsupportedNameConstraint, email.check(.{ .empty = false, .has_email = true }, null, &budget));
    try email.check(.{ .empty = false, .has_email = false }, null, &budget);
}

test "a comparison costs the same however long the constraint is" {
    var buffer: [16_000]u8 = undefined;
    var w: der.Writer = .init(&buffer);
    var open: [5]usize = undefined;
    for (&open, [_]u8{ Tag.sequence, Tag.constructed(1), Tag.sequence, Tag.constructed(4), Tag.sequence }) |*start, tag| start.* = try w.open(tag);
    for (0..1_000) |_| try w.bytes("\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01x");
    std.mem.reverse(usize, &open);
    for (open) |start| try w.close(start);
    der.work = 0;
    const limits: Constraints = try .parse(w.written());
    try testing.expect(der.work > 4_000); // each attribute is read here
    const list: AlternativeNames = try .parse(sequence(comptime tlv(Tag.primitive(2), "a.test") ++ tlv(Tag.primitive(2), "b.test")));
    var budget: Budget = .{ .left = 1_000 };
    der.work = 0;
    for (0..300) |_| try limits.check(.{ .empty = true, .has_email = false }, list, &budget);
    try testing.expectEqual(100, budget.left);
    try testing.expect(der.work <= 900 * 4);
}

test "malformed constraints are refused and comparisons are limited" {
    const refused = [_][]const u8{
        "\x30\x00",                                                                                  comptime sequence("\xa0\x00"),
        comptime sequence("\x05\x00"),                                                               comptime sequence(tlv(0xa0, sequence(dnsEntry("*.example.com")))),
        comptime sequence(tlv(0xa0, sequence(ipEntry("\x0a\x00\x00\x00")))),                         comptime sequence(tlv(0xa0, sequence(ipEntry("\x0a\x00\x00\x00\xff\x00\xff\x00")))),
        comptime sequence(tlv(0xa0, sequence(ipEntry("\x0a\x00\x00\x00\xfd\x00\x00\x00")))),         comptime sequence(tlv(0xa0, sequence(dnsEntry("a") ++ "\x80\x01\x01"))),
        comptime sequence(tlv(0xa1, sequence(dnsEntry("a"))) ++ tlv(0xa0, sequence(dnsEntry("a")))),
    };
    for (refused) |value| try testing.expectError(error.Malformed, Constraints.parse(value));
    const c = try constraints(comptime sequence(dnsEntry("a")) ++ sequence(dnsEntry("b")), "");
    var budget: Budget = .{ .left = 3 };
    try testing.expectError(error.LimitExceeded, c.check(.{ .empty = true, .has_email = false }, try .parse(comptime sequence(dnsEntry("a") ++ dnsEntry("b"))), &budget));
}
