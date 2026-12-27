//! Test peers: deterministic randomness and clock, software signing keys with
//! self-signed certificates, a ticket sealer, and an in-memory transport.

const std = @import("std");
const types = @import("types.zig");
const aead = @import("aead.zig");
const config = @import("config.zig");
const codec = @import("codec.zig");
const connection = @import("connection.zig");
const handshake = @import("handshake.zig");
const session_file = @import("session.zig");

const Connection = connection.Connection;
const Error = types.Error;
const Session = session_file.Session;
const Ed25519 = std.crypto.sign.Ed25519;
const P256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const P384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
const gpa = std.testing.allocator;

/// A private key and a certificate for it. Must not move once `credential`
/// has been called.
pub const Identity = struct {
    key: Key,
    der_bytes: [640]u8 = undefined,
    der_length: usize = 0,
    chain: [1][]const u8 = undefined,
    credential: config.Credential = undefined,
    /// Makes the next signatures wrong.
    corrupt: bool = false,
    /// Lets a P-384 key sign with SHA-256, as TLS 1.2 allows.
    short_hash: bool = false,

    const Key = union(enum) { ed25519: Ed25519.KeyPair, p256: P256.KeyPair, p384: P384.KeyPair };

    pub fn create(kind: std.meta.Tag(Key), name: []const u8) !*Identity {
        const id = try gpa.create(Identity);
        errdefer gpa.destroy(id);
        id.* = .{ .key = switch (kind) {
            .ed25519 => .{ .ed25519 = try .generateDeterministic(@splat(7)) },
            .p256 => .{ .p256 = try .generateDeterministic(@splat(8)) },
            .p384 => .{ .p384 = try .generateDeterministic(@splat(9)) },
        } };
        try id.buildCertificate(name);
        id.chain = .{id.der_bytes[0..id.der_length]};
        id.credential = .{
            .chain = &id.chain,
            .key_type = switch (kind) {
                .ed25519 => .ed25519,
                .p256 => .ecdsa_p256,
                .p384 => .ecdsa_p384,
            },
            .ptr = id,
            .signFn = signHook,
        };
        return id;
    }

    pub fn destroy(id: *Identity) void {
        gpa.destroy(id);
    }

    fn rawSign(id: *Identity, scheme: ?types.SignatureScheme, message: []const u8, out: []u8) !usize {
        switch (id.key) {
            .ed25519 => |pair| {
                const sig = (try pair.sign(message, null)).toBytes();
                @memcpy(out[0..sig.len], &sig);
                return sig.len;
            },
            inline .p256, .p384 => |pair, tag| {
                if (tag == .p384 and (id.short_hash or scheme == .ecdsa_secp256r1_sha256)) {
                    const Mixed = std.crypto.sign.ecdsa.Ecdsa(std.crypto.ecc.P384, std.crypto.hash.sha2.Sha256);
                    const mixed: Mixed.KeyPair = try .fromSecretKey(try .fromBytes(pair.secret_key.toBytes()));
                    var bytes: [Mixed.Signature.der_encoded_length_max]u8 = undefined;
                    const sig = (try mixed.sign(message, null)).toDer(&bytes);
                    @memcpy(out[0..sig.len], sig);
                    return sig.len;
                }
                if (tag == .p256 and scheme == .ecdsa_secp384r1_sha384) {
                    const Mixed = std.crypto.sign.ecdsa.Ecdsa(std.crypto.ecc.P256, std.crypto.hash.sha2.Sha384);
                    const mixed: Mixed.KeyPair = try .fromSecretKey(try .fromBytes(pair.secret_key.toBytes()));
                    var bytes: [Mixed.Signature.der_encoded_length_max]u8 = undefined;
                    const sig = (try mixed.sign(message, null)).toDer(&bytes);
                    @memcpy(out[0..sig.len], sig);
                    return sig.len;
                }
                const Scheme = if (tag == .p256) P256 else P384;
                var buffer: [Scheme.Signature.der_encoded_length_max]u8 = undefined;
                const der = (try pair.sign(message, null)).toDer(&buffer);
                @memcpy(out[0..der.len], der);
                return der.len;
            },
        }
    }

    fn signHook(ptr: *anyopaque, scheme: types.SignatureScheme, message: []const u8, out: []u8) Error!usize {
        const id: *Identity = @ptrCast(@alignCast(ptr));
        const length = id.rawSign(scheme, message, out) catch return error.InternalError;
        if (id.corrupt) out[length - 1] ^= 1;
        return length;
    }

    fn buildCertificate(id: *Identity, name: []const u8) !void {
        var tbs: Der = .{};
        const outer = tbs.open(0x30);
        tbs.put(&.{ 0xa0, 3, 2, 1, 2 }); // version 3
        tbs.put(&.{ 2, 1, 1 }); // serial number
        id.putAlgorithm(&tbs);
        for (0..2) |i| {
            const rdns = tbs.open(0x30);
            const set = tbs.open(0x31);
            const pair = tbs.open(0x30);
            tbs.put(&.{ 6, 3, 0x55, 4, 3 }); // commonName
            const text = tbs.open(0x0c);
            tbs.put(name);
            tbs.close(text);
            tbs.close(pair);
            tbs.close(set);
            tbs.close(rdns);
            if (i == 0) {
                const validity = tbs.open(0x30);
                tbs.put(&.{ 0x17, 13 });
                tbs.put("200101000000Z");
                tbs.put(&.{ 0x17, 13 });
                tbs.put("491231235959Z");
                tbs.close(validity);
            }
        }
        const spki = tbs.open(0x30);
        switch (id.key) {
            .ed25519 => |pair| {
                tbs.put(&.{ 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 33, 0 });
                tbs.put(&pair.public_key.toBytes());
            },
            .p256 => |pair| {
                tbs.put(&.{ 0x30, 0x13, 6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7, 3, 66, 0 });
                tbs.put(&pair.public_key.toUncompressedSec1());
            },
            .p384 => |pair| {
                tbs.put(&.{ 0x30, 0x10, 6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 6, 5, 0x2b, 0x81, 4, 0, 0x22, 3, 98, 0 });
                tbs.put(&pair.public_key.toUncompressedSec1());
            },
        }
        tbs.close(spki);
        tbs.close(outer);

        var sig: [128]u8 = undefined;
        const sig_length = try id.rawSign(null, tbs.bytes[0..tbs.length], &sig);
        var cert: Der = .{};
        const whole = cert.open(0x30);
        cert.put(tbs.bytes[0..tbs.length]);
        id.putAlgorithm(&cert);
        const bits = cert.open(3);
        cert.put(&.{0});
        cert.put(sig[0..sig_length]);
        cert.close(bits);
        cert.close(whole);
        @memcpy(id.der_bytes[0..cert.length], cert.bytes[0..cert.length]);
        id.der_length = cert.length;
    }

    fn putAlgorithm(id: *const Identity, d: *Der) void {
        d.put(switch (id.key) {
            .ed25519 => &.{ 0x30, 5, 6, 3, 0x2b, 0x65, 0x70 },
            .p256 => &.{ 0x30, 10, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2 },
            .p384 => &.{ 0x30, 10, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 3 },
        });
    }
};

/// Writes DER with fixed two-byte long-form lengths moved into place.
const Der = struct {
    bytes: [640]u8 = undefined,
    length: usize = 0,

    fn put(d: *Der, data: []const u8) void {
        @memcpy(d.bytes[d.length..][0..data.len], data);
        d.length += data.len;
    }

    fn open(d: *Der, tag: u8) usize {
        d.put(&.{tag});
        return d.length;
    }

    fn close(d: *Der, start: usize) void {
        const size = d.length - start;
        const extra: usize = if (size < 128) 1 else if (size < 256) 2 else 3;
        std.mem.copyBackwards(u8, d.bytes[start + extra ..][0..size], d.bytes[start..][0..size]);
        switch (extra) {
            1 => d.bytes[start] = @intCast(size),
            2 => d.bytes[start..][0..2].* = .{ 0x81, @intCast(size) },
            else => d.bytes[start..][0..3].* = .{ 0x82, @intCast(size >> 8), @truncate(size) },
        }
        d.length += extra;
    }
};

/// Everything the hooks of one endpoint need.
pub const Side = struct {
    prng: std.Random.DefaultPrng,
    now_ms: i64 = 1_800_000_000_000,
    chain_result: Error!config.Verdict = .verified,
    chain_calls: usize = 0,
    /// Name the server picks when offered.
    alpn: ?[]const u8 = null,
    hello_error: ?Error = null,
    acknowledge_name: bool = false,
    ca_names: []const []const u8 = &.{},
    /// Settings that changed after the first ClientHello was answered.
    late_auth: ?config.ClientAuth = null,
    late_credential: ?*const config.Credential = null,
    seen_name: [64]u8 = undefined,
    seen_name_length: usize = 0,
    sessions: std.ArrayList(Session) = .empty,
    key_log: std.ArrayList(u8) = .empty,
    /// Every logged secret on its own.
    secrets: std.ArrayList([32]u8) = .empty,

    pub fn init(seed: u64) Side {
        return .{ .prng = .init(seed) };
    }

    pub fn deinit(s: *Side) void {
        for (s.sessions.items) |*session| session.free(gpa);
        s.sessions.deinit(gpa);
        s.key_log.deinit(gpa);
        s.secrets.deinit(gpa);
    }

    pub fn hooks(s: *Side) config.Hooks {
        return .{
            .ptr = s,
            .randomFn = randomHook,
            .nowMsFn = nowHook,
            .verifyChainFn = chainHook,
            .onClientHelloFn = helloHook,
            .updateSelectionFn = updateHook,
            .selectAlpnFn = alpnHook,
            .sealTicketFn = sealHook,
            .openTicketFn = openHook,
            .onNewSessionFn = sessionHook,
            .keyLogFn = keyLogHook,
        };
    }

    fn from(ptr: *anyopaque) *Side {
        return @ptrCast(@alignCast(ptr));
    }

    fn randomHook(ptr: *anyopaque, out: []u8) void {
        from(ptr).prng.random().bytes(out);
    }

    fn nowHook(ptr: *anyopaque) i64 {
        return from(ptr).now_ms;
    }

    fn chainHook(ptr: *anyopaque, chain: []const []const u8) Error!config.Verdict {
        const s = from(ptr);
        s.chain_calls += 1;
        if (chain.len == 0) return error.InternalError;
        return s.chain_result;
    }

    fn helloHook(ptr: *anyopaque, hello: *const config.ClientHelloView, name: ?[]const u8, selection: *config.ServerSelection) Error!void {
        const s = from(ptr);
        if (hello.random.len != 32 or hello.cipher_suites.len == 0) return error.InternalError;
        if (name) |text| {
            s.seen_name_length = @min(text.len, s.seen_name.len);
            @memcpy(s.seen_name[0..s.seen_name_length], text[0..s.seen_name_length]);
        }
        selection.acknowledge_server_name = s.acknowledge_name;
        if (s.ca_names.len != 0) selection.client_ca_names = s.ca_names;
        if (s.hello_error) |err| return err;
    }

    fn updateHook(ptr: *anyopaque, hello: ?*const config.ClientHelloView, selection: *config.ServerSelection) Error!void {
        const s = from(ptr);
        if (s.late_auth) |auth| selection.client_auth = auth;
        if (hello != null) if (s.late_credential) |credential| {
            selection.credential = credential;
        };
    }

    fn alpnHook(ptr: *anyopaque, offered: []const u8) Error!?[]const u8 {
        const wanted = from(ptr).alpn orelse return null;
        if (!@import("messages.zig").offersProtocol(offered, wanted)) return error.NoApplicationProtocol;
        return wanted;
    }

    const ticket_key: [32]u8 = @splat(0x42);
    const Mac = std.crypto.auth.hmac.sha2.HmacSha256;

    fn sealHook(_: *anyopaque, plaintext: []const u8, out: []u8) ?usize {
        if (out.len < plaintext.len + 32) return null;
        for (out[0..plaintext.len], plaintext) |*to, byte| to.* = byte ^ 0x5a;
        Mac.create(out[plaintext.len..][0..32], out[0..plaintext.len], &ticket_key);
        return plaintext.len + 32;
    }

    fn openHook(_: *anyopaque, ticket: []const u8, out: []u8) ?usize {
        if (ticket.len < 32) return null;
        const length = ticket.len - 32;
        var tag: [32]u8 = undefined;
        Mac.create(&tag, ticket[0..length], &ticket_key);
        if (!std.mem.eql(u8, &tag, ticket[length..])) return null;
        for (out[0..length], ticket[0..length]) |*to, byte| to.* = byte ^ 0x5a;
        return length;
    }

    fn sessionHook(ptr: *anyopaque, session: *const Session) void {
        var copy = session.clone(gpa) catch return;
        from(ptr).sessions.append(gpa, copy) catch copy.free(gpa);
    }

    fn keyLogHook(ptr: *anyopaque, label: []const u8, _: *const [32]u8, secret: []const u8) void {
        const s = from(ptr);
        s.key_log.appendSlice(gpa, label) catch return;
        s.key_log.appendSlice(gpa, secret) catch return;
        s.secrets.append(gpa, secret[0..32].*) catch return;
    }
};

pub const test_groups = [_]types.NamedGroup{.x25519};
pub const test_schemes = [_]types.SignatureScheme{ .ed25519, .ecdsa_secp256r1_sha256, .ecdsa_secp384r1_sha384 };

/// A client and a server joined by memory. `chunk` limits how many bytes move
/// at a time.
pub const Pair = struct {
    client_side: Side,
    server_side: Side,
    client_config: config.Config,
    server_config: config.Config,
    client: Connection = undefined,
    server: Connection = undefined,
    started: bool = false,
    chunk: usize = std.math.maxInt(usize),
    allocator: std.mem.Allocator = gpa,

    /// Defaults: TLS 1.3, X25519, `identity` for the server.
    pub fn create(identity: *const Identity) !*Pair {
        const p = try gpa.create(Pair);
        p.* = .{ .client_side = .init(1), .server_side = .init(2), .client_config = undefined, .server_config = undefined };
        p.client_config = .{
            .role = .client,
            .hooks = p.client_side.hooks(),
            .groups = &test_groups,
            .verify_schemes = &test_schemes,
            .server_name = "example.com",
        };
        p.server_config = .{
            .role = .server,
            .hooks = p.server_side.hooks(),
            .groups = &test_groups,
            .verify_schemes = &test_schemes,
            .credential = &identity.credential,
        };
        return p;
    }

    pub fn destroy(p: *Pair) void {
        p.stop();
        p.client_side.deinit();
        p.server_side.deinit();
        gpa.destroy(p);
    }

    pub fn setVersion(p: *Pair, version: types.ProtocolVersion) void {
        for ([_]*config.Config{ &p.client_config, &p.server_config }) |cfg| {
            cfg.min_version = version;
            cfg.max_version = version;
        }
    }

    pub fn stop(p: *Pair) void {
        if (!p.started) return;
        p.client.deinit();
        p.server.deinit();
        p.started = false;
    }

    pub fn start(p: *Pair) !void {
        p.stop();
        try p.client.init(p.allocator, &p.client_config);
        errdefer p.client.deinit();
        try p.server.init(p.allocator, &p.server_config);
        p.started = true;
    }

    /// Moves output of `from` into `to`. True if anything moved.
    pub fn move(p: *Pair, from: *Connection, to: *Connection) bool {
        const out = from.output();
        // A dead engine reads nothing more, but the transport still drains.
        if (to.info().failure != null or to.info().close_notify_received) {
            from.outputConsume(out.len);
            return out.len != 0;
        }
        const taken = to.feed(out[0..@min(out.len, p.chunk)]);
        from.outputConsume(taken);
        return taken != 0;
    }

    pub const Outcome = struct { client: ?Error = null, server: ?Error = null };

    /// Runs both sides until nothing moves any more.
    pub fn run(p: *Pair) Outcome {
        var out: Outcome = .{};
        while (true) {
            if (out.client == null) _ = p.client.handshake() catch |err| {
                out.client = err;
            };
            if (out.server == null) _ = p.server.handshake() catch |err| {
                out.server = err;
            };
            const a = p.move(&p.client, &p.server);
            const b = p.move(&p.server, &p.client);
            if (!a and !b) return out;
        }
    }

    pub fn connect(p: *Pair) !void {
        try p.start();
        const out = p.run();
        if (out.client) |err| return err;
        if (out.server) |err| return err;
        try std.testing.expect(p.client.info().handshake_complete);
        try std.testing.expect(p.server.info().handshake_complete);
    }

    /// Sends `data` one way and checks what comes out.
    pub fn exchange(p: *Pair, from: *Connection, to: *Connection, data: []const u8) !void {
        const got = try gpa.alloc(u8, data.len);
        defer gpa.free(got);
        var sent: usize = 0;
        var received: usize = 0;
        var idle: usize = 0;
        while (received < data.len) {
            if (sent < data.len) switch (try from.write(data[sent..])) {
                .bytes => |count| sent += count,
                else => {},
            };
            const moved = p.move(from, to);
            while (true) switch (try to.read(got[received..])) {
                .bytes => |count| {
                    received += count;
                    if (received == data.len) break;
                },
                else => break,
            };
            idle = if (moved) 0 else idle + 1;
            if (idle > 3) return error.TestStalled;
        }
        try std.testing.expectEqualSlices(u8, data, got);
    }

    /// Lets the client read the tickets that follow the handshake.
    pub fn drainTickets(p: *Pair) !void {
        var none: [1]u8 = undefined;
        while (true) {
            _ = try p.client.read(&none);
            if (!p.move(&p.server, &p.client)) break;
        }
        _ = try p.client.read(&none);
    }

    /// Runs a full handshake and leaves the client with its last ticket.
    pub fn obtainSession(p: *Pair) !*const Session {
        try p.connect();
        try p.drainTickets();
        const sessions = p.client_side.sessions.items;
        if (sessions.len == 0) return error.TestNoSession;
        return &sessions[sessions.len - 1];
    }
};

// A scripted peer.

/// Where the extension list, length prefix included, starts in a message.
fn extensionsOffset(message: []const u8) !usize {
    var r = codec.Reader.init(message);
    const kind: types.HandshakeType = @fromBackingInt(try r.int(u8));
    _ = try r.int(u24);
    switch (kind) {
        .client_hello => {
            _ = try r.take(34);
            _ = try r.vector(u8);
            _ = try r.vector(u16);
            _ = try r.vector(u8);
        },
        .server_hello => {
            _ = try r.take(34);
            _ = try r.vector(u8);
            _ = try r.take(3);
        },
        .certificate_request => _ = try r.vector(u8),
        .encrypted_extensions => {},
        else => return error.InternalError,
    }
    return message.len - r.rest.len;
}

fn fixLength(message: []u8) void {
    std.mem.writeInt(u24, message[1..4], @intCast(message.len - 4), .big);
}

pub const Edit = union(enum) {
    drop,
    duplicate,
    /// Sent before the original.
    insert: []const u8,
    /// Sent after the original.
    append: []const u8,
    replace: []const u8,
    /// Cuts the body to this length and corrects the header.
    truncate: usize,
    flip: usize,
    /// Extra bytes inside the message, at its end.
    trailing: []const u8,
    /// Overwrites bytes of the message, header included.
    patch: struct { offset: usize, bytes: []const u8 },
    extension: struct { kind: types.ExtensionType, change: union(enum) { remove, duplicate, set: []const u8 } },
};

/// Applies one edit to the n-th outgoing message of a kind. Null means any
/// kind.
pub const Script = struct {
    kind: ?types.HandshakeType,
    skip: usize = 0,
    edit: Edit,
    hits: usize = 0,
    /// Length of the message that was edited.
    seen_length: usize = 0,

    pub fn tamper(s: *Script, hash_original: bool) handshake.Tamper {
        return .{ .ptr = s, .rewriteFn = rewrite, .hash_original = hash_original };
    }

    fn rewrite(ptr: *anyopaque, original: []const u8, out: *codec.Writer) Error!void {
        const s: *Script = @ptrCast(@alignCast(ptr));
        if (s.kind) |kind| if (original[0] != @backingInt(kind)) return out.bytes(original);
        s.hits += 1;
        if (s.hits != s.skip + 1) return out.bytes(original);
        s.seen_length = original.len;
        const start = out.written().len;
        switch (s.edit) {
            .drop => {},
            .duplicate => {
                try out.bytes(original);
                try out.bytes(original);
            },
            .insert => |bytes| {
                try out.bytes(bytes);
                try out.bytes(original);
            },
            .append => |bytes| {
                try out.bytes(original);
                try out.bytes(bytes);
            },
            .replace => |bytes| try out.bytes(bytes),
            .truncate => |length| {
                try out.bytes(original[0..@min(original.len, 4 + length)]);
                fixLength(out.written()[start..]);
            },
            .flip => |offset| {
                try out.bytes(original);
                if (offset < original.len) out.written()[start + offset] ^= 0x01;
            },
            .trailing => |bytes| {
                try out.bytes(original);
                try out.bytes(bytes);
                fixLength(out.written()[start..]);
            },
            .patch => |p| {
                try out.bytes(original);
                @memcpy(out.written()[start + p.offset ..][0..p.bytes.len], p.bytes);
            },
            .extension => |e| {
                const at = try extensionsOffset(original);
                try out.bytes(original[0..at]);
                const list = try out.open(u16);
                var it: @import("messages.zig").Extensions.Iterator = .{ .rest = original[at + 2 ..] };
                var found = false;
                while (it.next()) |entry| {
                    const hit = entry.kind == e.kind;
                    if (hit) found = true;
                    if (hit and e.change == .remove) continue;
                    const body = if (hit and e.change == .set) e.change.set else entry.body;
                    for (0..if (hit and e.change == .duplicate) 2 else 1) |_| {
                        try out.int(u16, @backingInt(entry.kind));
                        try out.vector(u16, body);
                    }
                }
                if (!found) {
                    if (e.change != .set) return error.InternalError;
                    try out.int(u16, @backingInt(e.kind));
                    try out.vector(u16, e.change.set);
                }
                try list.close(out);
                fixLength(out.written()[start..]);
            },
        }
    }
};

/// Wraps std's AEADs in contexts on the heap and keeps count of them.
pub const CountingAead = struct {
    allocator: std.mem.Allocator = gpa,
    created: usize = 0,
    destroyed: usize = 0,
    /// The creation with this number fails.
    fail_create: usize = std.math.maxInt(usize),
    fail_seal: bool = false,
    fail_open: bool = false,

    const Context = struct { algorithm: types.AeadAlgorithm, key: [aead.key_length_max]u8 };

    pub fn provider(a: *CountingAead) aead.Provider {
        return .{ .ptr = a, .createFn = create, .destroyFn = destroy, .sealFn = seal, .openFn = open };
    }

    pub fn live(a: *const CountingAead) usize {
        return a.created - a.destroyed;
    }

    fn create(ptr: *anyopaque, algorithm: types.AeadAlgorithm, key: []const u8) Error!*anyopaque {
        const a: *CountingAead = @ptrCast(@alignCast(ptr));
        if (key.len != algorithm.keyLength()) return error.InternalError;
        if (a.created == a.fail_create) return error.InternalError;
        const context = try a.allocator.create(Context);
        context.* = .{ .algorithm = algorithm, .key = @splat(0) };
        @memcpy(context.key[0..key.len], key);
        a.created += 1;
        return context;
    }

    fn destroy(ptr: *anyopaque, context: *anyopaque) void {
        const a: *CountingAead = @ptrCast(@alignCast(ptr));
        const c: *Context = @ptrCast(@alignCast(context));
        std.crypto.secureZero(u8, &c.key);
        a.allocator.destroy(c);
        a.destroyed += 1;
    }

    fn seal(ptr: *anyopaque, context: *anyopaque, nonce: *const [12]u8, additional: []const u8, plaintext: []const u8, ciphertext: []u8, tag: *[16]u8) Error!void {
        const a: *CountingAead = @ptrCast(@alignCast(ptr));
        const c: *Context = @ptrCast(@alignCast(context));
        if (a.fail_seal) return error.AccessDenied;
        return aead.seal(c.algorithm, &c.key, nonce.*, additional, plaintext, ciphertext, tag);
    }

    fn open(ptr: *anyopaque, context: *anyopaque, nonce: *const [12]u8, additional: []const u8, ciphertext: []const u8, tag: *const [16]u8, plaintext: []u8) Error!void {
        const a: *CountingAead = @ptrCast(@alignCast(ptr));
        const c: *Context = @ptrCast(@alignCast(context));
        if (a.fail_open) return error.AccessDenied;
        return aead.open(c.algorithm, &c.key, nonce.*, additional, ciphertext, tag.*, plaintext);
    }
};
