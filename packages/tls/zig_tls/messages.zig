//! Strict parsers for every handshake message and extension the engine knows.
//! Results point into the message. A parser either accepts the whole body or
//! fails; which values make sense in which state is for the caller to decide.

const std = @import("std");
const types = @import("types.zig");
const codec = @import("codec.zig");

const Error = types.Error;
const ExtensionType = types.ExtensionType;
const List16 = codec.List16;
const Reader = codec.Reader;

/// ServerHello.random of a HelloRetryRequest (RFC 8446 section 4.1.3).
pub const hello_retry_random = [32]u8{
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
};

/// Last bytes of ServerHello.random when a newer server negotiates less.
pub const downgrade_tls12 = "DOWNGRD\x01".*;
pub const downgrade_tls11 = "DOWNGRD\x00".*;
/// Not in any RFC: some servers send it when they turn TLS 1.3 off for JDK 11.
pub const downgrade_jdk11 = [8]u8{ 0xed, 0xbf, 0xb4, 0xa8, 0xc2, 0x47, 0x10, 0xff };

/// An extension list that is well formed and has no duplicates.
pub const Extensions = struct {
    bytes: []const u8 = &.{},

    pub const Entry = struct { kind: ExtensionType, body: []const u8 };

    pub const Iterator = struct {
        rest: []const u8,

        pub fn next(it: *Iterator) ?Entry {
            var r = Reader.init(it.rest);
            const kind = r.int(u16) catch return null;
            const body = r.vector(u16) catch return null;
            it.rest = r.rest;
            return .{ .kind = @fromBackingInt(kind), .body = body };
        }
    };

    /// `bytes` is the list without its length prefix. RFC 8446 section 4.2
    /// names no alert for a duplicate, so `duplicate` follows AWS-LC, which
    /// has two.
    pub fn parse(bytes: []const u8, duplicate: Error) Error!Extensions {
        // One bit per code point keeps a hello full of extensions linear.
        var seen: [65536 / 8]u8 = @splat(0);
        var r = Reader.init(bytes);
        while (!r.empty()) {
            const kind = try r.int(u16);
            _ = try r.vector(u16);
            const bit = @as(u8, 1) << @as(u3, @truncate(kind));
            if (seen[kind >> 3] & bit != 0) return duplicate;
            seen[kind >> 3] |= bit;
        }
        return .{ .bytes = bytes };
    }

    pub fn iterator(e: Extensions) Iterator {
        return .{ .rest = e.bytes };
    }

    pub fn find(e: Extensions, kind: ExtensionType) ?[]const u8 {
        var it = e.iterator();
        while (it.next()) |entry| {
            if (entry.kind == kind) return entry.body;
        }
        return null;
    }
};

/// Runs `parser` over a whole extension body.
fn whole(comptime T: type, body: []const u8, parser: fn (*Reader) Error!T) Error!T {
    var r = Reader.init(body);
    const out = try parser(&r);
    try r.finish();
    return out;
}

pub fn emptyBody(body: []const u8) Error!void {
    if (body.len != 0) return error.DecodeError;
}

/// Shape shared by ALPN in both directions; returns the list itself.
pub fn protocolNameList(body: []const u8) Error![]const u8 {
    var r = Reader.init(body);
    const list = try r.vectorMin(u16, 2);
    try r.finish();
    try checkProtocolNames(list);
    return list;
}

pub fn checkProtocolNames(list: []const u8) Error!void {
    var names = Reader.init(list);
    while (!names.empty()) _ = try names.vectorMin(u8, 1);
}

/// The single name in a server's ALPN answer.
pub fn selectedProtocol(body: []const u8) Error![]const u8 {
    var names = Reader.init(try protocolNameList(body));
    const name = try names.vector(u8);
    try names.finish();
    return name;
}

pub fn offersProtocol(list: []const u8, wanted: []const u8) bool {
    var names = Reader.init(list);
    while (!names.empty()) {
        const name = names.vector(u8) catch return false;
        if (std.mem.eql(u8, name, wanted)) return true;
    }
    return false;
}

/// One host_name entry, as RFC 6066 section 3 lets a client send.
fn serverName(r: *Reader) Error![]const u8 {
    var list = Reader.init(try r.vector(u16));
    if (try list.int(u8) != 0) return error.DecodeError;
    const name = try list.vectorMin(u16, 1);
    try list.finish();
    if (name.len > 255 or std.mem.findScalar(u8, name, 0) != null) return error.DecodeError;
    return name;
}

pub const KeyShare = struct { group: types.NamedGroup, public: []const u8 };

pub const KeyShares = struct {
    bytes: []const u8,

    /// Far more groups than are registered.
    const entries_max = 64;

    fn read(r: *Reader) Error!KeyShares {
        const bytes = try r.vector(u16);
        var list = Reader.init(bytes);
        while (!list.empty()) _ = try keyShare(&list);
        // Quadratic, so the number of entries is bounded.
        var outer = Reader.init(bytes);
        var seen: usize = 0;
        while (!outer.empty()) : (seen += 1) {
            if (seen == entries_max) return error.IllegalParameter;
            const share = try keyShare(&outer);
            var later = outer;
            while (!later.empty()) {
                if ((try keyShare(&later)).group == share.group) return error.IllegalParameter;
            }
        }
        return .{ .bytes = bytes };
    }

    pub fn count(shares: KeyShares) usize {
        var list = Reader.init(shares.bytes);
        var n: usize = 0;
        while (!list.empty()) : (n += 1) _ = keyShare(&list) catch return n;
        return n;
    }

    pub fn iterator(shares: KeyShares) Reader {
        return .init(shares.bytes);
    }

    pub fn find(shares: KeyShares, group: types.NamedGroup) ?[]const u8 {
        var list = Reader.init(shares.bytes);
        while (!list.empty()) {
            const share = keyShare(&list) catch return null;
            if (share.group == group) return share.public;
        }
        return null;
    }
};

pub fn keyShare(r: *Reader) Error!KeyShare {
    const group = try r.int(u16);
    return .{ .group = @fromBackingInt(group), .public = try r.vectorMin(u16, 1) };
}

pub fn serverKeyShare(body: []const u8) Error!KeyShare {
    return whole(KeyShare, body, keyShare);
}

pub const PskOffer = struct {
    identities: []const u8,
    binders: []const u8,
    /// Bytes at the end of the ClientHello that the binders do not cover.
    binders_length: usize,

    pub const Identity = struct { ticket: []const u8, obfuscated_age: u32, binder: []const u8 };

    fn read(r: *Reader) Error!PskOffer {
        const identities = try r.vectorMin(u16, 7);
        const before = r.rest.len;
        const binders = try r.vectorMin(u16, 33);
        const offer: PskOffer = .{ .identities = identities, .binders = binders, .binders_length = before - r.rest.len };
        var ids = Reader.init(identities);
        var macs = Reader.init(binders);
        while (!ids.empty()) {
            _ = try ids.vectorMin(u16, 1);
            _ = try ids.int(u32);
            // RFC 8446 section 4.2.11: one binder for each identity.
            if (macs.empty()) return error.IllegalParameter;
            _ = try macs.vectorMin(u8, 32);
        }
        if (!macs.empty()) {
            while (!macs.empty()) _ = try macs.vectorMin(u8, 32);
            return error.IllegalParameter;
        }
        return offer;
    }

    pub fn iterator(offer: PskOffer) IdentityIterator {
        return .{ .ids = .init(offer.identities), .macs = .init(offer.binders) };
    }

    pub const IdentityIterator = struct {
        ids: Reader,
        macs: Reader,

        pub fn next(it: *IdentityIterator) ?Identity {
            if (it.ids.empty()) return null;
            return .{
                .ticket = it.ids.vector(u16) catch return null,
                .obfuscated_age = it.ids.int(u32) catch return null,
                .binder = it.macs.vector(u8) catch return null,
            };
        }
    };
};

fn list16In16(r: *Reader) Error!List16 {
    return r.list16(u16);
}

fn list16In8(r: *Reader) Error!List16 {
    return r.list16(u8);
}

fn bytes8(r: *Reader) Error![]const u8 {
    return r.vectorMin(u8, 1);
}

fn bytes16(r: *Reader) Error![]const u8 {
    return r.vectorMin(u16, 1);
}

fn distinguishedNames(r: *Reader) Error![]const u8 {
    const bytes = try r.vectorMin(u16, 3);
    try checkNames(bytes);
    return bytes;
}

fn checkNames(bytes: []const u8) Error!void {
    var names = Reader.init(bytes);
    while (!names.empty()) _ = try names.vectorMin(u16, 1);
}

pub fn signatureSchemes(body: []const u8) Error!List16 {
    return whole(List16, body, list16In16);
}

pub fn pointFormats(body: []const u8) Error![]const u8 {
    return whole([]const u8, body, bytes8);
}

pub fn cookieValue(body: []const u8) Error![]const u8 {
    return whole([]const u8, body, bytes16);
}

/// Body of renegotiation_info; may hold an empty value.
pub fn renegotiatedConnection(body: []const u8) Error![]const u8 {
    var r = Reader.init(body);
    const out = try r.vector(u8);
    try r.finish();
    return out;
}

pub fn wholeInt(comptime T: type, body: []const u8) Error!T {
    var r = Reader.init(body);
    const out = try r.int(T);
    try r.finish();
    return out;
}

pub const ClientHello = struct {
    legacy_version: u16,
    random: *const [32]u8,
    session_id: []const u8,
    cipher_suites: List16,
    compression_methods: []const u8,
    extensions: Extensions,

    server_name: ?[]const u8 = null,
    supported_groups: ?List16 = null,
    point_formats: ?[]const u8 = null,
    signature_algorithms: ?List16 = null,
    alpn: ?[]const u8 = null,
    supported_versions: ?List16 = null,
    key_shares: ?KeyShares = null,
    psk: ?PskOffer = null,
    psk_modes: ?[]const u8 = null,
    cookie: ?[]const u8 = null,
    early_data: bool = false,
    extended_master_secret: bool = false,
    session_ticket: ?[]const u8 = null,
    renegotiation_info: ?[]const u8 = null,
    transport_parameters: ?[]const u8 = null,

    pub fn parse(body: []const u8) Error!ClientHello {
        var r = Reader.init(body);
        var hello: ClientHello = .{
            .legacy_version = try r.int(u16),
            .random = try r.array(32),
            .session_id = try r.vector(u8),
            .cipher_suites = try r.list16(u16),
            .compression_methods = try r.vectorMin(u8, 1),
            .extensions = .{},
        };
        if (hello.session_id.len > 32) return error.DecodeError;
        // Only a hello without any extension may leave the list out.
        if (!r.empty()) hello.extensions = try .parse(try r.vector(u16), error.DecodeError);
        try r.finish();

        var it = hello.extensions.iterator();
        while (it.next()) |entry| {
            if (hello.psk != null) return error.IllegalParameter; // must be last
            switch (entry.kind) {
                .server_name => hello.server_name = try whole([]const u8, entry.body, serverName),
                .supported_groups => hello.supported_groups = try whole(List16, entry.body, list16In16),
                .ec_point_formats => hello.point_formats = try pointFormats(entry.body),
                .signature_algorithms => hello.signature_algorithms = try signatureSchemes(entry.body),
                .signature_algorithms_cert => _ = try signatureSchemes(entry.body),
                .application_layer_protocol_negotiation => hello.alpn = try protocolNameList(entry.body),
                .supported_versions => hello.supported_versions = try whole(List16, entry.body, list16In8),
                .key_share => hello.key_shares = try whole(KeyShares, entry.body, KeyShares.read),
                .pre_shared_key => hello.psk = try whole(PskOffer, entry.body, PskOffer.read),
                .psk_key_exchange_modes => hello.psk_modes = try whole([]const u8, entry.body, bytes8),
                .cookie => hello.cookie = try cookieValue(entry.body),
                .certificate_authorities => _ = try whole([]const u8, entry.body, distinguishedNames),
                .early_data => {
                    try emptyBody(entry.body);
                    hello.early_data = true;
                },
                .extended_master_secret => {
                    try emptyBody(entry.body);
                    hello.extended_master_secret = true;
                },
                .session_ticket => hello.session_ticket = entry.body,
                .renegotiation_info => hello.renegotiation_info = try renegotiatedConnection(entry.body),
                .quic_transport_parameters => hello.transport_parameters = entry.body,
                else => {},
            }
        }
        return hello;
    }

    pub fn offersSuite(hello: *const ClientHello, suite: u16) bool {
        return hello.cipher_suites.contains(suite);
    }
};

pub const ServerHello = struct {
    legacy_version: u16,
    random: *const [32]u8,
    session_id: []const u8,
    cipher_suite: types.CipherSuite,
    compression_method: u8,
    extensions: Extensions,

    pub fn parse(body: []const u8) Error!ServerHello {
        var r = Reader.init(body);
        var hello: ServerHello = .{
            .legacy_version = try r.int(u16),
            .random = try r.array(32),
            .session_id = try r.vector(u8),
            .cipher_suite = @fromBackingInt(try r.int(u16)),
            .compression_method = try r.int(u8),
            .extensions = .{},
        };
        if (hello.session_id.len > 32) return error.DecodeError;
        if (!r.empty()) {
            const list = try r.vector(u16);
            const modern = (Extensions{ .bytes = list }).find(.supported_versions) != null;
            hello.extensions = try .parse(list, if (modern) error.IllegalParameter else error.DecodeError);
        }
        try r.finish();
        return hello;
    }

    pub fn isHelloRetryRequest(hello: *const ServerHello) bool {
        return std.mem.eql(u8, hello.random, &hello_retry_random);
    }
};

pub fn encryptedExtensions(body: []const u8) Error!Extensions {
    var r = Reader.init(body);
    const list = try r.vector(u16);
    try r.finish();
    return .parse(list, error.DecodeError);
}

pub const ChainBuffer = [types.limits.peer_chain_max][]const u8;

/// Returns the chain. Entries may carry no extension, since the engine never
/// asks for any.
pub fn certificate13(body: []const u8, buffer: *ChainBuffer) Error![]const []const u8 {
    var r = Reader.init(body);
    const context = try r.vector(u8);
    var list = Reader.init(try r.vector(u24));
    try r.finish();
    var count: usize = 0;
    var extended = false;
    while (!list.empty()) : (count += 1) {
        const cert = try list.vectorMin(u24, 1);
        const extensions: Extensions = try .parse(try list.vector(u16), error.IllegalParameter);
        if (extensions.bytes.len != 0) extended = true;
        if (count == buffer.len) return error.BadCertificate;
        buffer[count] = cert;
    }
    // Always empty during the handshake (RFC 8446 section 4.4.2).
    if (context.len != 0) return error.IllegalParameter;
    if (extended) return error.UnsupportedExtension;
    return buffer[0..count];
}

pub fn certificate12(body: []const u8, buffer: *ChainBuffer) Error![]const []const u8 {
    var r = Reader.init(body);
    var list = Reader.init(try r.vector(u24));
    try r.finish();
    var count: usize = 0;
    while (!list.empty()) : (count += 1) {
        const cert = try list.vectorMin(u24, 1);
        if (count == buffer.len) return error.BadCertificate;
        buffer[count] = cert;
    }
    return buffer[0..count];
}

pub const Signature = struct { scheme: types.SignatureScheme, bytes: []const u8 };

fn signature(r: *Reader) Error!Signature {
    const scheme = try r.int(u16);
    return .{ .scheme = @fromBackingInt(scheme), .bytes = try r.vector(u16) };
}

pub fn certificateVerify(body: []const u8) Error!Signature {
    return whole(Signature, body, signature);
}

/// TLS 1.3 CertificateRequest; returns the schemes the server accepts.
pub fn certificateRequest13(body: []const u8) Error!List16 {
    var r = Reader.init(body);
    const context = try r.vector(u8);
    const extensions: Extensions = try .parse(try r.vector(u16), error.IllegalParameter);
    try r.finish();
    if (context.len != 0) return error.IllegalParameter;
    if (extensions.find(.certificate_authorities)) |names| _ = try whole([]const u8, names, distinguishedNames);
    if (extensions.find(.signature_algorithms_cert)) |schemes| _ = try signatureSchemes(schemes);
    return signatureSchemes(extensions.find(.signature_algorithms) orelse return error.MissingExtension);
}

pub const CertificateRequest12 = struct {
    certificate_types: []const u8,
    schemes: List16,

    pub fn parse(body: []const u8) Error!CertificateRequest12 {
        var r = Reader.init(body);
        const kinds = try r.vectorMin(u8, 1);
        const schemes = try r.list16(u16);
        try checkNames(try r.vector(u16));
        try r.finish();
        return .{ .certificate_types = kinds, .schemes = schemes };
    }
};

pub const ServerKeyExchange = struct {
    group: types.NamedGroup,
    public: []const u8,
    /// The part of the message that is signed.
    params: []const u8,
    signature: Signature,

    pub fn parse(body: []const u8) Error!ServerKeyExchange {
        var r = Reader.init(body);
        // Explicit curves are long gone; only named_curve (3) is allowed.
        if (try r.int(u8) != 3) return error.IllegalParameter;
        const group = try r.int(u16);
        const public = try r.vectorMin(u8, 1);
        const params = body[0 .. body.len - r.rest.len];
        const sig = try signature(&r);
        try r.finish();
        return .{ .group = @fromBackingInt(group), .public = public, .params = params, .signature = sig };
    }
};

pub fn clientKeyExchange(body: []const u8) Error![]const u8 {
    return whole([]const u8, body, bytes8);
}

pub const NewSessionTicket13 = struct {
    lifetime_seconds: u32,
    age_add: u32,
    nonce: []const u8,
    ticket: []const u8,

    pub fn parse(body: []const u8) Error!NewSessionTicket13 {
        var r = Reader.init(body);
        const out: NewSessionTicket13 = .{
            .lifetime_seconds = try r.int(u32),
            .age_add = try r.int(u32),
            .nonce = try r.vector(u8),
            .ticket = try r.vectorMin(u16, 1),
        };
        const extensions: Extensions = try .parse(try r.vector(u16), error.IllegalParameter);
        try r.finish();
        if (extensions.find(.early_data)) |max| _ = try wholeInt(u32, max);
        return out;
    }
};

pub const NewSessionTicket12 = struct {
    lifetime_hint: u32,
    ticket: []const u8,

    pub fn parse(body: []const u8) Error!NewSessionTicket12 {
        var r = Reader.init(body);
        const out: NewSessionTicket12 = .{ .lifetime_hint = try r.int(u32), .ticket = try r.vector(u16) };
        try r.finish();
        return out;
    }
};

/// True when the peer wants an update back.
pub fn keyUpdate(body: []const u8) Error!bool {
    return switch (try wholeInt(u8, body)) {
        0 => false,
        1 => true,
        else => error.IllegalParameter,
    };
}

test "extension lists refuse duplicates and bad lengths" {
    try std.testing.expectError(error.IllegalParameter, Extensions.parse(&.{ 0, 10, 0, 0, 0, 23, 0, 0, 0, 10, 0, 0 }, error.IllegalParameter));
    try std.testing.expectError(error.DecodeError, Extensions.parse(&.{ 0, 10, 0, 1 }, error.IllegalParameter));
    try std.testing.expectError(error.DecodeError, Extensions.parse(&.{ 0, 10, 0 }, error.IllegalParameter));
    const list = try Extensions.parse(&.{ 0, 10, 0, 1, 7, 0, 23, 0, 0 }, error.IllegalParameter);
    try std.testing.expectEqualSlices(u8, &.{7}, list.find(.supported_groups).?);
    try std.testing.expect(list.find(.key_share) == null);
}

test "ALPN answers hold exactly one non-empty name" {
    try std.testing.expectEqualStrings("h2", try selectedProtocol(&.{ 0, 3, 2, 'h', '2' }));
    try std.testing.expectError(error.DecodeError, selectedProtocol(&.{ 0, 4, 1, 'a', 1, 'b' }));
    try std.testing.expectError(error.DecodeError, selectedProtocol(&.{ 0, 1, 0 }));
    try std.testing.expectError(error.DecodeError, selectedProtocol(&.{ 0, 2, 0, 0 }));
}

test "duplicate key shares and unmatched binders are refused" {
    var r = Reader.init(&.{ 0, 10, 0, 29, 0, 1, 1, 0, 29, 0, 1, 2 });
    try std.testing.expectError(error.IllegalParameter, KeyShares.read(&r));
    const identity = [_]u8{ 0, 7, 0, 1, 9, 0, 0, 0, 0 };
    const binder = [_]u8{32} ++ @as([32]u8, @splat(1));
    var good = Reader.init(&(identity ++ [_]u8{ 0, 33 } ++ binder));
    const offer = try PskOffer.read(&good);
    try std.testing.expectEqual(@as(usize, 35), offer.binders_length);
    var extra = Reader.init(&(identity ++ [_]u8{ 0, 66 } ++ binder ++ binder));
    try std.testing.expectError(error.IllegalParameter, PskOffer.read(&extra));
}

test "certificate lists refuse empty entries, extensions and overlong chains" {
    var buffer: ChainBuffer = undefined;
    try std.testing.expectError(error.DecodeError, certificate13(&.{ 0, 0, 0, 5, 0, 0, 0, 0, 0 }, &buffer));
    try std.testing.expectError(error.UnsupportedExtension, certificate13(&.{ 0, 0, 0, 10, 0, 0, 1, 7, 0, 4, 0, 5, 0, 0 }, &buffer));
    const one = try certificate13(&.{ 0, 0, 0, 6, 0, 0, 1, 7, 0, 0 }, &buffer);
    try std.testing.expectEqual(@as(usize, 1), one.len);
    const count = types.limits.peer_chain_max + 1;
    var long: [3 + count * 4]u8 = undefined;
    std.mem.writeInt(u24, long[0..3], count * 4, .big);
    for (0..count) |i| long[3 + i * 4 ..][0..4].* = .{ 0, 0, 1, 7 };
    try std.testing.expectError(error.BadCertificate, certificate12(&long, &buffer));
    try std.testing.expectEqual(@as(usize, 0), (try certificate12(&.{ 0, 0, 0 }, &buffer)).len);
}
