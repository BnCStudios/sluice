//! Checks that a separate package can depend on sluice and use its public API.
//! `zig build audit` in the repository root runs these tests.

const std = @import("std");
const sluice = @import("sluice");

fn hello(ctx: *const sluice.RequestContext) sluice.Response {
    return .{ .status = 200, .body = .{ .slice = ctx.param("name") orelse "world" } };
}

const App = sluice.Server(.{
    .routes = &.{
        .{ .method = .GET, .path = "/hello/:name", .handler = hello },
    },
});

test "a downstream server dispatches a routed request" {
    var app: App = .{};
    const found = app.dispatchRaw("GET /hello/consumer HTTP/1.1\r\nHost: example.test\r\n\r\n", null, 0);
    try std.testing.expectEqual(@as(u16, 200), found.status);
    try std.testing.expectEqualStrings("consumer", found.body.slice);

    const missing = app.dispatchRaw("GET /missing HTTP/1.1\r\nHost: example.test\r\n\r\n", null, 0);
    try std.testing.expectEqual(@as(u16, 404), missing.status);
}

test "a downstream client parses a URL" {
    var path_buf: [64]u8 = undefined;
    const url = try sluice.Url.parse("https://example.test/path", &path_buf);
    try std.testing.expectEqualStrings("example.test", url.host);
}
