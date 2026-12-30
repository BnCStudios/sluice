//! The AES key schedule (FIPS 197 section 5.2) on little-endian words. The
//! S-box comes from the caller: AES instructions or the bitsliced circuit, so
//! no table is ever indexed by key bytes.

const std = @import("std");

pub const words_max = 60;

/// Fills four words per round key and returns the number of rounds.
pub fn expand(key: []const u8, words: *[words_max]u32, comptime subWord: fn (u32) callconv(.@"inline") u32) u32 {
    const key_words = key.len / 4;
    std.debug.assert(key.len == 16 or key.len == 32);
    const rounds: u32 = @intCast(key_words + 6);
    for (0..key_words) |i| words[i] = std.mem.readInt(u32, key[4 * i ..][0..4], .little);
    var constant: u32 = 1;
    for (key_words..4 * (rounds + 1)) |i| {
        var t = words[i - 1];
        if (i % key_words == 0) {
            t = subWord(std.math.rotr(u32, t, 8)) ^ constant;
            // Doubling in the field of AES; it wraps once, for AES-128.
            constant = if (constant == 0x80) 0x1b else constant << 1;
        } else if (key_words == 8 and i % 8 == 4) {
            t = subWord(t);
        }
        words[i] = words[i - key_words] ^ t;
    }
    return rounds;
}
