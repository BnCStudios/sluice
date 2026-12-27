//! Cipher suite and group names, and the list syntax that configures them.

const std = @import("std");
const types = @import("zig_tls").types;

const CipherSuite = types.CipherSuite;
const NamedGroup = types.NamedGroup;

/// What an `SSL_CIPHER` pointer points to.
pub const Cipher = struct {
    suite: CipherSuite,
    name: [:0]const u8,
    standard_name: [:0]const u8,
};

pub const ciphers = [_]Cipher{
    .{ .suite = .aes_128_gcm_sha256, .name = "TLS_AES_128_GCM_SHA256", .standard_name = "TLS_AES_128_GCM_SHA256" },
    .{ .suite = .aes_256_gcm_sha384, .name = "TLS_AES_256_GCM_SHA384", .standard_name = "TLS_AES_256_GCM_SHA384" },
    .{ .suite = .chacha20_poly1305_sha256, .name = "TLS_CHACHA20_POLY1305_SHA256", .standard_name = "TLS_CHACHA20_POLY1305_SHA256" },
    .{ .suite = .ecdhe_ecdsa_aes_128_gcm_sha256, .name = "ECDHE-ECDSA-AES128-GCM-SHA256", .standard_name = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" },
    .{ .suite = .ecdhe_rsa_aes_128_gcm_sha256, .name = "ECDHE-RSA-AES128-GCM-SHA256", .standard_name = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" },
    .{ .suite = .ecdhe_ecdsa_aes_256_gcm_sha384, .name = "ECDHE-ECDSA-AES256-GCM-SHA384", .standard_name = "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" },
    .{ .suite = .ecdhe_rsa_aes_256_gcm_sha384, .name = "ECDHE-RSA-AES256-GCM-SHA384", .standard_name = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" },
    .{ .suite = .ecdhe_ecdsa_chacha20_poly1305_sha256, .name = "ECDHE-ECDSA-CHACHA20-POLY1305", .standard_name = "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" },
    .{ .suite = .ecdhe_rsa_chacha20_poly1305_sha256, .name = "ECDHE-RSA-CHACHA20-POLY1305", .standard_name = "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" },
};

pub fn find(suite: CipherSuite) ?*const Cipher {
    for (&ciphers) |*cipher| {
        if (cipher.suite == suite) return cipher;
    }
    return null;
}

pub fn List(comptime T: type, comptime capacity: usize) type {
    return struct {
        items: [capacity]T = undefined,
        len: usize = 0,

        const Self = @This();

        pub fn slice(l: *const Self) []const T {
            return l.items[0..l.len];
        }

        pub fn contains(l: *const Self, item: T) bool {
            return std.mem.indexOfScalar(T, l.slice(), item) != null;
        }

        pub fn append(l: *Self, item: T) void {
            l.items[l.len] = item;
            l.len += 1;
        }

        pub fn from(items: []const T) Self {
            var l: Self = .{};
            for (items) |item| l.append(item);
            return l;
        }
    };
}

pub const Tls12List = List(CipherSuite, 6);
pub const Tls13List = List(CipherSuite, 3);
pub const GroupList = List(NamedGroup, 4);

pub const ListError = error{ InvalidCommand, NoMatch };

/// Without fast AES the ChaCha20 suites come first, as in AWS-LC.
pub fn defaultTls13(fast_aes: bool) Tls13List {
    return .from(if (fast_aes)
        &.{ .aes_128_gcm_sha256, .aes_256_gcm_sha384, .chacha20_poly1305_sha256 }
    else
        &.{ .chacha20_poly1305_sha256, .aes_128_gcm_sha256, .aes_256_gcm_sha384 });
}

fn preferenceOrder(fast_aes: bool) [6]CipherSuite {
    const aes = [4]CipherSuite{
        .ecdhe_ecdsa_aes_128_gcm_sha256, .ecdhe_rsa_aes_128_gcm_sha256,
        .ecdhe_ecdsa_aes_256_gcm_sha384, .ecdhe_rsa_aes_256_gcm_sha384,
    };
    const chacha = [2]CipherSuite{ .ecdhe_ecdsa_chacha20_poly1305_sha256, .ecdhe_rsa_chacha20_poly1305_sha256 };
    return if (fast_aes) aes ++ chacha else chacha ++ aes;
}

const Entry = struct { suite: CipherSuite, active: bool = false, killed: bool = false };

fn aliasMatches(alias: []const u8, suite: CipherSuite) ?bool {
    const Kind = enum { any, none, rsa, ecdsa, aes, aes128, aes256, chacha };
    const aliases = [_]struct { []const u8, Kind }{
        .{ "ALL", .any },       .{ "kECDHE", .any },    .{ "kEECDH", .any },      .{ "ECDH", .any },
        .{ "ECDHE", .any },     .{ "EECDH", .any },     .{ "TLSv1.2", .any },     .{ "aRSA", .rsa },
        .{ "aECDSA", .ecdsa },  .{ "ECDSA", .ecdsa },   .{ "AES", .aes },         .{ "AESGCM", .aes },
        .{ "AES128", .aes128 }, .{ "AES256", .aes256 }, .{ "CHACHA20", .chacha },
        // Known names that select only suites this engine does not have.
        .{ "kRSA", .none },
        .{ "RSA", .none },      .{ "kPSK", .none },     .{ "aPSK", .none },       .{ "PSK", .none },
        .{ "3DES", .none },     .{ "SHA", .none },      .{ "SHA1", .none },       .{ "SHA256", .none },
        .{ "SHA384", .none },   .{ "SSLv3", .none },    .{ "TLSv1", .none },
    };
    for (aliases) |entry| {
        if (!std.mem.eql(u8, entry[0], alias)) continue;
        return switch (entry[1]) {
            .any => true,
            .none => false,
            .rsa => suite.tls12Authentication() == .rsa,
            .ecdsa => suite.tls12Authentication() == .ecdsa,
            .aes => suite.aead() != .chacha20_poly1305,
            .aes128 => suite.aead() == .aes_128_gcm,
            .aes256 => suite.aead() == .aes_256_gcm,
            .chacha => suite.aead() == .chacha20_poly1305,
        };
    }
    return null;
}

fn ruleMatches(rule: []const u8, suite: CipherSuite) bool {
    const cipher = find(suite).?;
    if (std.mem.eql(u8, rule, cipher.name) or std.mem.eql(u8, rule, cipher.standard_name)) return true;
    var parts = std.mem.splitScalar(u8, rule, '+');
    while (parts.next()) |part| {
        // A name nobody knows matches nothing.
        if (!(aliasMatches(part, suite) orelse false)) return false;
    }
    return true;
}

fn moveToEnd(entries: *[6]Entry, at: usize) void {
    const moved = entries[at];
    for (at..entries.len - 1) |i| entries[i] = entries[i + 1];
    entries[entries.len - 1] = moved;
}

fn moveToStart(entries: *[6]Entry, at: usize) void {
    const moved = entries[at];
    var i = at;
    while (i > 0) : (i -= 1) entries[i] = entries[i - 1];
    entries[0] = moved;
}

const Operation = enum { add, order, remove, kill };

fn apply(entries: *[6]Entry, operation: Operation, rule: []const u8) void {
    var selected: Tls12List = .{};
    for (entries) |entry| {
        if (!entry.killed and ruleMatches(rule, entry.suite)) selected.append(entry.suite);
    }
    for (0..selected.len) |n| {
        // Removal runs backwards, so removed suites keep their order in front.
        const wanted = selected.items[if (operation == .remove) selected.len - 1 - n else n];
        const at = for (entries, 0..) |entry, i| {
            if (entry.suite == wanted) break i;
        } else continue;
        switch (operation) {
            .add => if (!entries[at].active) {
                entries[at].active = true;
                moveToEnd(entries, at);
            },
            .order => if (entries[at].active) moveToEnd(entries, at),
            .remove => if (entries[at].active) {
                entries[at].active = false;
                moveToStart(entries, at);
            },
            .kill => {
                entries[at].active = false;
                entries[at].killed = true;
            },
        }
    }
}

/// Parses an OpenSSL TLS 1.2 cipher list. Names of suites this engine lacks
/// select nothing; a list that selects nothing at all is an error. Groups of
/// equal preference are refused rather than reordered silently.
pub fn parseTls12(text: []const u8, fast_aes: bool) ListError!Tls12List {
    var entries: [6]Entry = undefined;
    for (preferenceOrder(fast_aes), &entries) |suite, *entry| entry.* = .{ .suite = suite };

    var rest = text;
    for ([_][]const u8{ "ALL", "DEFAULT", "FIPS", "HIGH" }) |keyword| {
        if (!std.mem.startsWith(u8, rest, keyword)) continue;
        apply(&entries, .add, "ALL");
        rest = rest[keyword.len..];
        break;
    }
    var rules = std.mem.tokenizeAny(u8, rest, ": ;,");
    while (rules.next()) |token| {
        if (std.mem.eql(u8, token, "@STRENGTH")) {
            // Stable: the 128-bit suites go behind the 256-bit ones.
            apply(&entries, .order, "AES128");
            continue;
        }
        const operation: Operation = switch (token[0]) {
            '+' => .order,
            '-' => .remove,
            '!' => .kill,
            else => .add,
        };
        const rule = if (operation == .add) token else token[1..];
        if (rule.len == 0) return error.InvalidCommand;
        for (rule) |byte| {
            const valid = std.ascii.isAlphanumeric(byte) or byte == '-' or byte == '.' or byte == '_' or byte == '+';
            if (!valid) return error.InvalidCommand;
        }
        apply(&entries, operation, rule);
    }
    var list: Tls12List = .{};
    for (entries) |entry| {
        if (entry.active) list.append(entry.suite);
    }
    if (list.len == 0) return error.NoMatch;
    return list;
}

pub const Group = struct { id: u16, name: [:0]const u8, alias: []const u8 = "" };

/// Every group AWS-LC can name, so an id from a peer still prints.
pub const groups = [_]Group{
    .{ .id = 21, .name = "P-224", .alias = "secp224r1" },
    .{ .id = 23, .name = "P-256", .alias = "prime256v1" },
    .{ .id = 24, .name = "P-384", .alias = "secp384r1" },
    .{ .id = 25, .name = "P-521", .alias = "secp521r1" },
    .{ .id = 29, .name = "X25519", .alias = "x25519" },
    .{ .id = 0x11eb, .name = "SecP256r1MLKEM768" },
    .{ .id = 0x11ec, .name = "X25519MLKEM768" },
    .{ .id = 0x11ed, .name = "SecP384r1MLKEM1024" },
};

pub fn groupName(id: u16) ?[:0]const u8 {
    for (groups) |group| {
        if (group.id == id) return group.name;
    }
    return null;
}

pub const GroupError = error{ UnsupportedGroup, DuplicateGroup };

/// Unlike AWS-LC this also refuses duplicates and groups the engine lacks,
/// because leaving one out silently would weaken what the caller asked for.
pub fn parseGroups(text: []const u8) GroupError!GroupList {
    var list: GroupList = .{};
    var names = std.mem.splitScalar(u8, text, ':');
    while (names.next()) |name| {
        const id = for (groups) |group| {
            if (std.mem.eql(u8, name, group.name) or (group.alias.len != 0 and std.mem.eql(u8, name, group.alias))) break group.id;
        } else return error.UnsupportedGroup;
        const group: NamedGroup = @fromBackingInt(id);
        if (!group.isSupported()) return error.UnsupportedGroup;
        if (list.contains(group)) return error.DuplicateGroup;
        list.append(group);
    }
    return list;
}

test "an explicit list keeps its order" {
    const list = try parseTls12("ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305", true);
    try std.testing.expectEqualSlices(CipherSuite, &.{ .ecdhe_rsa_aes_256_gcm_sha384, .ecdhe_ecdsa_chacha20_poly1305_sha256 }, list.slice());
}

test "suites the engine lacks select nothing" {
    const list = try parseTls12("ECDHE-RSA-AES128-SHA:kRSA:ECDHE-RSA-AES128-GCM-SHA256", true);
    try std.testing.expectEqualSlices(CipherSuite, &.{.ecdhe_rsa_aes_128_gcm_sha256}, list.slice());
    try std.testing.expectError(error.NoMatch, parseTls12("ECDHE-RSA-AES128-SHA", true));
    try std.testing.expectError(error.NoMatch, parseTls12("", true));
    try std.testing.expectError(error.InvalidCommand, parseTls12("[ECDHE-RSA-AES128-GCM-SHA256|AES256]", true));
}

test "operators remove, kill and reorder" {
    try std.testing.expectEqual(@as(usize, 6), (try parseTls12("ALL", false)).len);
    try std.testing.expectEqual(CipherSuite.ecdhe_ecdsa_chacha20_poly1305_sha256, (try parseTls12("ALL", false)).items[0]);
    const no_rsa = try parseTls12("ALL:!aRSA:ECDHE-RSA-AES128-GCM-SHA256", true);
    try std.testing.expectEqualSlices(CipherSuite, &.{ .ecdhe_ecdsa_aes_128_gcm_sha256, .ecdhe_ecdsa_aes_256_gcm_sha384, .ecdhe_ecdsa_chacha20_poly1305_sha256 }, no_rsa.slice());
    const reordered = try parseTls12("ECDHE+aRSA:-AES:+CHACHA20:AES256+aRSA", true);
    try std.testing.expectEqualSlices(CipherSuite, &.{ .ecdhe_rsa_chacha20_poly1305_sha256, .ecdhe_rsa_aes_256_gcm_sha384 }, reordered.slice());
}

test "group lists refuse unknown, unsupported and repeated names" {
    const list = try parseGroups("X25519MLKEM768:X25519:P-256");
    try std.testing.expectEqualSlices(NamedGroup, &.{ .x25519_mlkem768, .x25519, .secp256r1 }, list.slice());
    try std.testing.expectError(error.UnsupportedGroup, parseGroups("P-521"));
    try std.testing.expectError(error.UnsupportedGroup, parseGroups("X25519:"));
    try std.testing.expectError(error.DuplicateGroup, parseGroups("P-256:prime256v1"));
}
