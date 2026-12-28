//! Record framing and protection for TLS 1.3 (RFC 8446 section 5) and the
//! TLS 1.2 AEAD suites (RFC 5246 section 6.2.3.3, RFC 5288, RFC 7905).

const std = @import("std");
const types = @import("types.zig");
const aead = @import("aead.zig");
const key_schedule = @import("key_schedule.zig");

const AeadAlgorithm = types.AeadAlgorithm;
const CipherSuite = types.CipherSuite;
const ContentType = types.ContentType;
const Error = types.Error;
const limits = types.limits;

const header_length = limits.record_header;
const tag_length = aead.tag_length;
const record_version: u16 = 0x0303;

pub const Opened = struct {
    content_type: ContentType,
    /// Points into the record that was opened.
    content: []u8,
};

pub const Limit = enum { plaintext, tls12, tls13 };

fn bodyLimit(limit: Limit) usize {
    return limits.plaintext + switch (limit) {
        .plaintext => 0,
        .tls12 => limits.tls12_expansion,
        .tls13 => limits.tls13_expansion,
    };
}

/// Returns the body length.
fn checkHeader(header: *const [header_length]u8, limit: Limit) Error!usize {
    const version = std.mem.readInt(u16, header[1..3], .big);
    // RFC 8446 section 5.1 has receivers ignore the version, and first
    // ClientHellos do come with others. The major version still tells TLS
    // apart from something else entirely.
    const plausible = if (limit == .plaintext) version >> 8 == 3 else version == record_version;
    if (!plausible) return error.WrongVersionNumber;
    switch (@as(ContentType, @fromBackingInt(header[0]))) {
        .change_cipher_spec, .alert, .handshake, .application_data => {},
        _ => return error.UnexpectedRecord,
    }
    const length = std.mem.readInt(u16, header[3..5], .big);
    if (length > bodyLimit(limit)) return error.RecordOverflow;
    return length;
}

/// Bytes still missing from the record that starts at `buf[0]`: first of its
/// header, then of its body. Zero once the record is whole; `buf` may hold
/// more. Type, version and length are checked as soon as the header is there.
/// Whether the type is allowed at this point is for the caller to decide.
pub fn missing(buf: []const u8, limit: Limit) Error!usize {
    if (buf.len < header_length) return header_length - buf.len;
    const length = try checkHeader(buf[0..header_length], limit);
    return header_length + length -| buf.len;
}

/// TLS 1.3 limits for AES-GCM (RFC 8446 section 5.5): 2^24.5 full records keep
/// a safety margin of 2^-57. The sender should rekey well before that.
const gcm_records_max: u64 = 23_726_566;
const gcm_records_rekey: u64 = 1 << 23;
/// ChaCha20-Poly1305 is bounded by the sequence number alone.
const chacha_records_rekey: u64 = 1 << 63;

/// One direction of record protection.
pub const Protection = struct {
    mode: Mode,
    algorithm: AeadAlgorithm,
    key: [aead.key_length_max]u8,
    iv: [aead.nonce_length]u8,
    /// Number of the next record. Public so that tests can set it. The last
    /// value is never used: reaching it means that the numbers are used up.
    sequence: u64,
    /// With a provider the key lives only in `context`, which this struct
    /// owns: move it, never use two copies.
    provider: ?*const aead.Provider = null,
    context: ?*anyopaque = null,

    const Mode = enum { cleartext, tls12, tls13 };

    /// Cleartext records, before any key exists.
    pub const none: Protection = .{
        .mode = .cleartext,
        .algorithm = .aes_128_gcm,
        .key = @splat(0),
        .iv = @splat(0),
        .sequence = 0,
    };

    /// RFC 8446 section 7.3.
    pub fn initTls13(suite: CipherSuite, traffic_secret: []const u8) Protection {
        var p: Protection = .none;
        p.mode = .tls13;
        p.algorithm = suite.aead();
        key_schedule.hkdfExpandLabel(suite.hash(), traffic_secret, "key", "", p.key[0..p.algorithm.keyLength()]);
        key_schedule.hkdfExpandLabel(suite.hash(), traffic_secret, "iv", "", &p.iv);
        return p;
    }

    /// `key` and `fixed_iv` are the key block parts for this direction.
    pub fn initTls12(suite: CipherSuite, key: []const u8, fixed_iv: []const u8) Protection {
        var p: Protection = .none;
        p.mode = .tls12;
        p.algorithm = suite.aead();
        if (key.len != p.algorithm.keyLength() or fixed_iv.len != p.algorithm.tls12FixedIvLength())
            @panic("TLS 1.2 key block part has the wrong length");
        @memcpy(p.key[0..key.len], key);
        @memcpy(p.iv[0..fixed_iv.len], fixed_iv);
        return p;
    }

    /// The same as `initTls13`, but sealing and opening go through `provider`
    /// if there is one. Release the result with `wipe`.
    pub fn createTls13(provider: ?*const aead.Provider, suite: CipherSuite, traffic_secret: []const u8) Error!Protection {
        var p = initTls13(suite, traffic_secret);
        try p.adopt(provider);
        return p;
    }

    /// See `createTls13`.
    pub fn createTls12(provider: ?*const aead.Provider, suite: CipherSuite, key: []const u8, fixed_iv: []const u8) Error!Protection {
        var p = initTls12(suite, key, fixed_iv);
        try p.adopt(provider);
        return p;
    }

    fn adopt(p: *Protection, provider: ?*const aead.Provider) Error!void {
        const chosen = provider orelse return;
        defer std.crypto.secureZero(u8, &p.key);
        p.context = try chosen.createFn(chosen.ptr, p.algorithm, p.key[0..p.algorithm.keyLength()]);
        p.provider = chosen;
    }

    fn encrypt(p: *const Protection, nonce: [aead.nonce_length]u8, additional: []const u8, text: []u8, tag: *[tag_length]u8) Error!void {
        const provider = p.provider orelse return aead.seal(p.algorithm, &p.key, nonce, additional, text, text, tag);
        const context = p.context orelse return error.InternalError;
        provider.sealFn(provider.ptr, context, &nonce, additional, text, text, tag) catch return error.InternalError;
    }

    fn decrypt(p: *const Protection, nonce: [aead.nonce_length]u8, additional: []const u8, text: []u8, tag: *const [tag_length]u8) Error!void {
        const provider = p.provider orelse return aead.open(p.algorithm, &p.key, nonce, additional, text, tag.*, text);
        const context = p.context orelse return error.InternalError;
        provider.openFn(provider.ptr, context, &nonce, additional, text, tag, text) catch return error.BadRecordMac;
    }

    /// Leaves a protection that refuses to seal or open anything. Safe to
    /// repeat.
    pub fn wipe(p: *Protection) void {
        if (p.context) |context| {
            p.context = null;
            p.provider.?.destroyFn(p.provider.?.ptr, context);
        }
        std.crypto.secureZero(u8, &p.key);
        std.crypto.secureZero(u8, &p.iv);
        p.sequence = std.math.maxInt(u64);
    }

    pub fn sealedLength(p: *const Protection, content_length: usize) usize {
        return header_length + content_length + switch (p.mode) {
            .cleartext => 0,
            .tls12 => p.algorithm.tls12ExplicitNonceLength() + tag_length,
            .tls13 => 1 + tag_length,
        };
    }

    /// Writes one whole record to `out` and returns its length. `content` must
    /// not overlap `out`, and has at most 2^14 bytes.
    pub fn seal(p: *Protection, content_type: ContentType, content: []const u8, out: []u8) Error!usize {
        if (content.len > limits.plaintext) return error.InternalError;
        const total = p.sealedLength(content.len);
        if (out.len < total) return error.InternalError;
        try p.checkSequence();
        if (p.mode == .tls13 and p.algorithm != .chacha20_poly1305 and p.sequence >= gcm_records_max)
            return error.KeyLimitReached;

        const record = out[0..total];
        const outer_type: ContentType = if (p.mode == .tls13) .application_data else content_type;
        record[0] = @backingInt(outer_type);
        std.mem.writeInt(u16, record[1..3], record_version, .big);
        // At most 2^14 + 24 bytes.
        std.mem.writeInt(u16, record[3..5], @intCast(total - header_length), .big);
        const body = record[header_length..];

        switch (p.mode) {
            .cleartext => @memcpy(body, content),
            .tls13 => {
                const inner = body[0 .. content.len + 1];
                @memcpy(inner[0..content.len], content);
                inner[content.len] = @backingInt(content_type);
                try p.encrypt(p.xorNonce(), record[0..header_length], inner, body[inner.len..][0..tag_length]);
            },
            .tls12 => {
                const explicit = p.algorithm.tls12ExplicitNonceLength();
                // The sequence number is a nonce that never repeats
                // (RFC 5288 section 3).
                if (explicit != 0) std.mem.writeInt(u64, body[0..8], p.sequence, .big);
                const ciphertext = body[explicit..][0..content.len];
                @memcpy(ciphertext, content);
                const additional = p.additionalData12(content_type, content.len);
                try p.encrypt(p.nonce12(body), &additional, ciphertext, body[explicit + content.len ..][0..tag_length]);
            },
        }
        p.sequence += 1;
        return total;
    }

    /// Decrypts one whole record in place. TLS 1.3 strips padding and returns
    /// the inner type; its cleartext change_cipher_spec records are not for
    /// this function. After an error the record holds nothing of use.
    pub fn open(p: *Protection, record: []u8) Error!Opened {
        if (record.len < header_length) return error.DecodeError;
        const length = try checkHeader(record[0..header_length], switch (p.mode) {
            .cleartext => .plaintext,
            .tls12 => .tls12,
            .tls13 => .tls13,
        });
        if (record.len - header_length != length) return error.DecodeError;
        const outer_type: ContentType = @fromBackingInt(record[0]);
        const body = record[header_length..];
        try p.checkSequence();

        const opened: Opened = switch (p.mode) {
            .cleartext => .{ .content_type = outer_type, .content = body },
            .tls13 => blk: {
                if (outer_type != .application_data) return error.WrongOuterRecord;
                if (body.len < tag_length) return error.BadRecordMac;
                const inner = body[0 .. body.len - tag_length];
                try p.decrypt(p.xorNonce(), record[0..header_length], inner, body[inner.len..][0..tag_length]);
                break :blk try parseInner(inner);
            },
            .tls12 => blk: {
                const explicit = p.algorithm.tls12ExplicitNonceLength();
                if (body.len < explicit + tag_length) return error.BadRecordMac;
                const content = body[explicit .. body.len - tag_length];
                const additional = p.additionalData12(outer_type, content.len);
                try p.decrypt(p.nonce12(body), &additional, content, body[body.len - tag_length ..][0..tag_length]);
                if (content.len > limits.plaintext) return error.PlaintextTooLong;
                break :blk .{ .content_type = outer_type, .content = content };
            },
        };
        p.sequence += 1;
        return opened;
    }

    /// True once this direction's sender must move to new keys. Always false
    /// for TLS 1.2, which has no KeyUpdate: a connection with that much
    /// traffic must be replaced instead.
    pub fn needsKeyUpdate(p: *const Protection) bool {
        if (p.mode != .tls13) return false;
        return p.sequence >= switch (p.algorithm) {
            .aes_128_gcm, .aes_256_gcm => gcm_records_rekey,
            .chacha20_poly1305 => chacha_records_rekey,
        };
    }

    // Runs before a nonce is made, so no nonce is ever used twice.
    fn checkSequence(p: *const Protection) Error!void {
        if (p.sequence == std.math.maxInt(u64)) return error.KeyLimitReached;
    }

    /// RFC 8446 section 5.3 and RFC 7905 section 2.
    fn xorNonce(p: *const Protection) [aead.nonce_length]u8 {
        var nonce = p.iv;
        var number: [8]u8 = undefined;
        std.mem.writeInt(u64, &number, p.sequence, .big);
        for (nonce[4..], number) |*byte, x| byte.* ^= x;
        return nonce;
    }

    /// `body` starts with the explicit nonce part when the AEAD has one, and
    /// the caller has checked that it is there.
    fn nonce12(p: *const Protection, body: []const u8) [aead.nonce_length]u8 {
        if (p.algorithm == .chacha20_poly1305) return p.xorNonce();
        return p.iv[0..4].* ++ body[0..8].*;
    }

    fn additionalData12(p: *const Protection, content_type: ContentType, content_length: usize) [13]u8 {
        var out: [13]u8 = undefined;
        std.mem.writeInt(u64, out[0..8], p.sequence, .big);
        out[8] = @backingInt(content_type);
        std.mem.writeInt(u16, out[9..11], record_version, .big);
        // The record length limit was checked before.
        std.mem.writeInt(u16, out[11..13], @intCast(content_length), .big);
        return out;
    }
};

/// Splits TLSInnerPlaintext into content, type and zero padding
/// (RFC 8446 section 5.4).
fn parseInner(inner: []u8) Error!Opened {
    // The limit counts the padding too (section 5.2).
    if (inner.len > limits.plaintext + 1) return error.PlaintextTooLong;
    var end = inner.len;
    while (end > 0 and inner[end - 1] == 0) end -= 1;
    if (end == 0) return error.UnexpectedMessage;
    const content_type: ContentType = @fromBackingInt(inner[end - 1]);
    const content = inner[0 .. end - 1];
    switch (content_type) {
        .application_data => {},
        // These may not be empty (section 5.4).
        .handshake, .alert => if (content.len == 0) return error.UnexpectedMessage,
        // A protected change_cipher_spec is not allowed (section 5).
        .change_cipher_spec, _ => return error.UnexpectedRecord,
    }
    return .{ .content_type = content_type, .content = content };
}
