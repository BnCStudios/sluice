//! Seeded damage to DER and PEM for the fuzz tests and the comparisons with
//! libcrypto. Half of the changes keep the lengths of enclosing elements
//! right, so that they reach the code behind the DER reader.

const std = @import("std");
const der = @import("der.zig");

/// Changes the first `len` bytes of `buffer` and returns the new length.
pub fn bytes(random: std.Random, buffer: []u8, len: usize) usize {
    var n = len;
    for (0..random.intRangeAtMost(usize, 1, 3)) |_| {
        if (n == 0) return 0;
        switch (random.uintLessThan(u8, 12)) {
            0, 1, 2 => buffer[random.uintLessThan(usize, n)] ^= @as(u8, 1) << random.int(u3),
            3, 4 => {
                const interesting = [_]u8{ 0, 1, 2, 3, 4, 5, 6, 0x0c, 0x17, 0x18, 0x30, 0x31, 0x7f, 0x80, 0x81, 0x82, 0x83, 0x84, 0xa0, 0xa3, 0xff, '-', '\n', '=' };
                buffer[random.uintLessThan(usize, n)] = interesting[random.uintLessThan(usize, interesting.len)];
            },
            5 => n = random.uintAtMost(usize, n),
            6 => {
                const more = random.uintAtMost(usize, @min(16, buffer.len - n));
                random.bytes(buffer[n..][0..more]);
                n += more;
            },
            7 => {
                const from = random.uintLessThan(usize, n);
                const to = random.uintLessThan(usize, n);
                const count = random.uintAtMost(usize, @min(16, n - @max(from, to)));
                @memmove(buffer[to..][0..count], buffer[from..][0..count]);
            },
            else => n = element(random, buffer, n),
        }
    }
    return n;
}

const depth_max = 16;

/// Finds a random element and removes, repeats, empties, retags or fills it,
/// then writes the lengths of all elements around it again.
fn element(random: std.Random, buffer: []u8, n: usize) usize {
    // Offsets of the headers from the outermost element to the chosen one.
    var headers: [depth_max]usize = undefined;
    var depth: usize = 0;
    var start: usize = 0;
    var end = n;
    while (depth < depth_max) {
        var r: der.Reader = .init(buffer[start..end]);
        var count: usize = 0;
        while (r.next()) |_| count += 1 else |_| {}
        if (count == 0) break;
        const chosen = random.uintLessThan(usize, count);
        r = .init(buffer[start..end]);
        for (0..chosen) |_| _ = r.next() catch unreachable;
        const at = end - r.rest.len;
        const found = r.next() catch unreachable;
        headers[depth] = at;
        depth += 1;
        end = at + found.encoded.len;
        start = end - found.value.len;
        const nested = found.tag & 0x20 != 0 or found.tag == der.Tag.octet_string;
        if (!nested or random.uintLessThan(u8, 6) == 0) break;
    }
    if (depth == 0) return n;
    const at = headers[depth - 1];
    var total = n;
    switch (random.uintLessThan(u8, 5)) {
        0 => { // remove
            @memmove(buffer[at..][0 .. total - end], buffer[end..total]);
            total -= end - at;
            depth -= 1;
        },
        1 => { // repeat
            const size = end - at;
            if (size > buffer.len - total) return n;
            @memmove(buffer[end + size ..][0 .. total - end], buffer[end..total]);
            @memcpy(buffer[end..][0..size], buffer[at..end]);
            total += size;
            depth -= 1;
        },
        2 => { // empty
            @memmove(buffer[start..][0 .. total - end], buffer[end..total]);
            total -= end - start;
        },
        3 => buffer[at] = switch (random.uintLessThan(u8, 3)) {
            0 => buffer[at] ^ 0x20,
            1 => random.int(u8),
            else => 0x80 | @as(u8, random.int(u5)),
        },
        else => for (0..random.intRangeAtMost(usize, 1, 3)) |_| {
            if (start == end) break;
            buffer[start + random.uintLessThan(usize, end - start)] = random.int(u8);
        },
    }
    const change = @as(isize, @intCast(total)) - @as(isize, @intCast(n));
    var i = depth;
    var adjust = change;
    while (i > 0) {
        i -= 1;
        adjust = resize(buffer, &total, headers[i], adjust) orelse return total;
    }
    return total;
}

/// Adds `change` to the length of the element at `at`. Returns by how much the
/// whole element grew, or null if it does not fit.
fn resize(buffer: []u8, total: *usize, at: usize, change: isize) ?isize {
    const first = buffer[at + 1];
    const old_count: usize = if (first < 0x80) 0 else first & 0x7f;
    var old: usize = if (first < 0x80) first else 0;
    for (buffer[at + 2 ..][0..old_count]) |byte| old = old << 8 | byte;
    const new: usize = @intCast(@as(isize, @intCast(old)) + change);
    const new_count: usize = if (new < 0x80) 0 else if (new <= 0xff) 1 else if (new <= 0xffff) 2 else 3;
    const contents = at + 2 + old_count;
    const moved = at + 2 + new_count;
    if (total.* + new_count > buffer.len + old_count) return null;
    @memmove(buffer[moved..][0 .. total.* - contents], buffer[contents..total.*]);
    total.* = total.* + new_count - old_count;
    buffer[at + 1] = if (new_count == 0) @intCast(new) else 0x80 | @as(u8, @intCast(new_count));
    for (0..new_count) |i| buffer[at + 2 + i] = @truncate(new >> @intCast(8 * (new_count - 1 - i)));
    return change + @as(isize, @intCast(new_count)) - @as(isize, @intCast(old_count));
}

test "changes stay inside the buffer and often stay well-formed" {
    var prng: std.Random.DefaultPrng = .init(1);
    const seed = "\x30\x0c\x30\x05\x02\x01\x05\x04\x00\x04\x03abc";
    var well_formed: usize = 0;
    for (0..20_000) |_| {
        var buffer: [24]u8 = undefined;
        @memcpy(buffer[0..seed.len], seed);
        const n = bytes(prng.random(), &buffer, seed.len);
        try std.testing.expect(n <= buffer.len);
        if (der.single(buffer[0..n], der.Tag.sequence)) |_| well_formed += 1 else |_| {}
    }
    try std.testing.expect(well_formed > 5_000);
}
