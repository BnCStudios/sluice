//! Single-threaded throughput of one TLS connection in memory, per cipher
//! suite, and the rate of full handshakes. usage: zig-tls-bench [MiB]

const std = @import("std");
const c = @import("harness_c");
const tls_ctx = @import("tls_ctx");

const Suite = struct { name: [:0]const u8, tls13: bool };

const all_suites = [_]Suite{
    .{ .name = "TLS_AES_128_GCM_SHA256", .tls13 = true },
    .{ .name = "TLS_AES_256_GCM_SHA384", .tls13 = true },
    .{ .name = "TLS_CHACHA20_POLY1305_SHA256", .tls13 = true },
    .{ .name = "ECDHE-ECDSA-AES128-GCM-SHA256", .tls13 = false },
    .{ .name = "ECDHE-ECDSA-AES256-GCM-SHA384", .tls13 = false },
    .{ .name = "ECDHE-ECDSA-CHACHA20-POLY1305", .tls13 = false },
};

fn check(result: anytype) void {
    if (result == 1) return;
    c.printErrors();
    std.debug.print("bench: a call failed\n", .{});
    std.process.exit(1);
}

fn nowNs() u64 {
    var time: c.struct_timespec = undefined;
    check(@as(c_int, @intFromBool(c.clock_gettime(c.CLOCK_MONOTONIC, &time) == 0)));
    return @as(u64, @intCast(time.tv_sec)) * std.time.ns_per_s + @as(u64, @intCast(time.tv_nsec));
}

fn setUpServer(ctx: *c.SSL_CTX) void {
    const key = c.EVP_PKEY_new();
    const ec = c.EC_KEY_new_by_curve_name(c.NID_X9_62_prime256v1);
    check(c.EC_KEY_generate_key(ec));
    check(c.EVP_PKEY_assign_EC_KEY(key, ec));
    const x509 = c.X509_new();
    check(c.X509_set_version(x509, c.X509_VERSION_3));
    _ = c.X509_gmtime_adj(c.X509_getm_notBefore(x509), 0);
    _ = c.X509_gmtime_adj(c.X509_getm_notAfter(x509), 3600);
    check(c.X509_set_pubkey(x509, key));
    if (c.X509_sign(x509, key, c.EVP_sha256()) == 0) check(@as(c_int, 0));
    check(c.SSL_CTX_use_certificate(ctx, x509));
    check(c.SSL_CTX_use_PrivateKey(ctx, key));
    c.X509_free(x509);
    c.EVP_PKEY_free(key);
}

const Pair = struct {
    client: *c.SSL,
    server: *c.SSL,

    fn connect(client_ctx: *c.SSL_CTX, server_ctx: *c.SSL_CTX, suite: Suite) Pair {
        const pair: Pair = .{ .client = c.SSL_new(client_ctx).?, .server = c.SSL_new(server_ctx).? };
        const version: u16 = if (suite.tls13) c.TLS1_3_VERSION else c.TLS1_2_VERSION;
        check(c.SSL_set_min_proto_version(pair.client, version));
        check(c.SSL_set_max_proto_version(pair.client, version));
        c.SSL_set_connect_state(pair.client);
        c.SSL_set_accept_state(pair.server);
        var near: ?*c.BIO = null;
        var far: ?*c.BIO = null;
        check(c.BIO_new_bio_pair(&near, 1 << 17, &far, 1 << 17));
        c.SSL_set_bio(pair.client, near, near);
        c.SSL_set_bio(pair.server, far, far);
        var left: u32 = 20;
        while (true) : (left -= 1) {
            const a = c.SSL_do_handshake(pair.client);
            const b = c.SSL_do_handshake(pair.server);
            if (a == 1 and b == 1) return pair;
            if (left == 0) check(@as(c_int, 0));
            c.ERR_clear_error();
        }
    }

    fn free(pair: Pair) void {
        c.SSL_free(pair.client);
        c.SSL_free(pair.server);
    }
};

pub export fn main(argc: c_int, argv: [*]const [*:0]const u8) c_int {
    const mib = if (argc > 1) std.fmt.parseInt(usize, std.mem.span(argv[1]), 10) catch 256 else 256;
    std.debug.print("AES in hardware: {}\n", .{c.EVP_has_aes_hardware() == 1});
    var block: [16384]u8 = @splat(0x5a);
    for (all_suites) |suite| {
        const server_ctx: *c.SSL_CTX = @ptrCast(tls_ctx.createServerCtx(.{ .min_version = .tls1_2 }) catch return 1);
        const client_ctx: *c.SSL_CTX = @ptrCast(tls_ctx.createClientCtx(.{
            .min_version = .tls1_2,
            .verify_peer = false,
            .insecure_skip_verify = true,
            .use_default_verify_paths = false,
        }) catch return 1);
        defer c.SSL_CTX_free(server_ctx);
        defer c.SSL_CTX_free(client_ctx);
        setUpServer(server_ctx);
        if (suite.tls13)
            check(c.SSL_CTX_set_ciphersuites(client_ctx, suite.name.ptr))
        else
            check(c.SSL_CTX_set_cipher_list(client_ctx, suite.name.ptr));

        const handshakes = 100;
        var start = nowNs();
        for (0..handshakes) |_| Pair.connect(client_ctx, server_ctx, suite).free();
        const handshake_us = (nowNs() - start) / handshakes / 1000;

        const pair = Pair.connect(client_ctx, server_ctx, suite);
        defer pair.free();
        start = nowNs();
        for (0..mib * 64) |_| {
            check(@as(c_int, @intFromBool(c.SSL_write(pair.server, &block, block.len) == block.len)));
            var got: usize = 0;
            while (got < block.len) {
                const n = c.SSL_read(pair.client, &block, block.len);
                if (n <= 0) check(@as(c_int, 0));
                got += @intCast(n);
            }
        }
        const ns = nowNs() - start;
        std.debug.print("{s}: {d} MiB/s, {d} us per handshake\n", .{ suite.name, mib * std.time.ns_per_s / ns, handshake_us });
    }
    return 0;
}
