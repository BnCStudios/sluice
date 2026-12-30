//! Certificate revocation lists (RFC 5280 section 5): complete version 2 lists,
//! signed by the CA that issued the certificates. Delta and indirect lists and
//! those with a limited scope have critical extensions, which are refused.
//! Borrows the DER it was read from, and a lookup walks it.

const std = @import("std");
const der = @import("der.zig");
const time = @import("time.zig");
const extensions = @import("extensions.zig");
const certificate = @import("certificate.zig");

const Tag = der.Tag;
const Certificate = certificate.Certificate;

pub const len_max = 16 * 1024 * 1024;

pub const Crl = struct {
    der: []const u8,
    signed: certificate.Signed,
    issuer: certificate.Name,
    this_update: i64,
    next_update: i64,
    /// The entries, checked by `parse`.
    revoked: []const u8,
    authority_key_id: ?[]const u8,
    /// A critical extension in the list or an entry that is not known here.
    unhandled: bool,

    pub fn parse(bytes: []const u8) der.Error!Crl {
        if (bytes.len > len_max) return error.Malformed;
        const signed: certificate.Signed = try .parse(bytes);
        var fields: der.Reader = .init(signed.contents);
        if (try fields.small() != 1) return error.Malformed;
        if (!std.mem.eql(u8, try certificate.readAlgorithm(&fields), signed.algorithm)) return error.Malformed;
        const issuer: certificate.Name = try .read(&fields);
        if (issuer.isEmpty()) return error.Malformed;
        const this_update = try time.read(&fields);
        const next_update = try time.read(&fields);
        if (this_update > next_update) return error.Malformed;
        var self: Crl = .{
            .der = bytes,
            .signed = signed,
            .issuer = issuer,
            .this_update = this_update,
            .next_update = next_update,
            .revoked = "",
            .authority_key_id = null,
            .unhandled = false,
        };
        if (fields.peek(Tag.sequence)) {
            self.revoked = try fields.take(Tag.sequence);
            if (self.revoked.len == 0) return error.Malformed; // left out when there are none
            var list: Entries = .{ .r = .init(self.revoked) };
            while (try list.read()) |entry| self.unhandled = self.unhandled or entry.unhandled;
        }
        var it: extensions.Iterator = try .init(try fields.take(Tag.constructed(0)));
        try fields.finish();
        var numbered = false;
        while (try it.next()) |ext| {
            const id = ext.standard() orelse {
                self.unhandled = self.unhandled or ext.critical;
                continue;
            };
            switch (id) {
                extensions.Id.crl_number => {
                    var r: der.Reader = .init(ext.value);
                    _ = try r.unsigned(certificate.serial_len_max);
                    try r.finish();
                    if (ext.critical) return error.Malformed;
                    numbered = true;
                },
                extensions.Id.authority_key_id => {
                    var r: der.Reader = .init(try der.single(ext.value, Tag.sequence));
                    self.authority_key_id = try r.optional(Tag.primitive(0));
                    self.unhandled = self.unhandled or ext.critical;
                },
                // A delta list, or one with a limited scope: not the whole truth,
                // also when the extension is not critical as it should be.
                27, 28 => self.unhandled = true,
                else => self.unhandled = self.unhandled or ext.critical,
            }
        }
        if (!numbered) return error.Malformed; // RFC 5280 section 5.2.3
        return self;
    }

    pub const Entry = struct {
        serial: []const u8,
        revoked_at: i64,
        unhandled: bool,
    };

    pub const Entries = struct {
        r: der.Reader,

        fn read(it: *Entries) der.Error!?Entry {
            if (it.r.isEmpty()) return null;
            var fields = try it.r.enter(Tag.sequence);
            var entry: Entry = .{
                .serial = try fields.unsigned(certificate.serial_len_max),
                .revoked_at = try time.read(&fields),
                .unhandled = false,
            };
            if (!fields.isEmpty()) {
                var it2: extensions.Iterator = try .init((try fields.takeElement(Tag.sequence)).encoded);
                while (try it2.next()) |ext| entry.unhandled = entry.unhandled or ext.critical;
            }
            try fields.finish();
            return entry;
        }

        pub fn next(it: *Entries) ?Entry {
            return it.read() catch unreachable; // checked by `parse`
        }
    };

    pub fn entries(crl: *const Crl) Entries {
        return .{ .r = .init(crl.revoked) };
    }

    /// Checks that `issuer` made this list and that it is current at `now`. The
    /// caller has already compared the names.
    pub fn verify(crl: *const Crl, issuer: *const Certificate, now: i64) error{InvalidCrl}!void {
        if (crl.unhandled or !crl.issuer.eql(issuer.subject)) return error.InvalidCrl;
        if (now < crl.this_update or now > crl.next_update) return error.InvalidCrl;
        if (issuer.ext.key_usage) |usage| if (!usage.has(extensions.KeyUsage.crl_sign)) return error.InvalidCrl;
        if (crl.authority_key_id) |wanted| if (issuer.ext.subject_key_id) |id| {
            if (!std.mem.eql(u8, wanted, id.bytes)) return error.InvalidCrl;
        };
        crl.signed.verifyWith(issuer.spki) catch return error.InvalidCrl;
    }

    /// Any entry counts, whatever its date or reason is.
    pub fn isRevoked(crl: *const Crl, serial: []const u8) bool {
        var it = crl.entries();
        while (it.next()) |entry| if (std.mem.eql(u8, entry.serial, serial)) return true;
        return false;
    }
};
