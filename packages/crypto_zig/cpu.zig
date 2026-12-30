//! Picks the AES implementation that this CPU can run. std decides when it is
//! compiled, so a build for a baseline CPU would never use AES instructions.

const std = @import("std");
const builtin = @import("builtin");
const abi = @import("abi.zig");

const arch = builtin.cpu.arch;

pub const Implementation = enum(u8) {
    /// Bitsliced AES and GHASH by integer multiplication, on any CPU.
    software,
    /// AES-NI, PCLMULQDQ and SSE4.1.
    aesni,
    /// VAES and VPCLMULQDQ on 256-bit registers.
    vaes,
    /// ARMv8 AES and PMULL.
    armv8,
};

/// 0 until the CPU was asked. Two threads that ask at once get the same answer.
var cached: std.atomic.Value(u8) = .init(0);

/// The fastest implementation that runs here.
pub fn best() Implementation {
    const known = cached.load(.monotonic);
    if (known != 0) return @fromBackingInt(known - 1);
    const found = detect();
    cached.store(@backingInt(found) + 1, .monotonic);
    return found;
}

pub fn supports(implementation: Implementation) bool {
    return switch (implementation) {
        .software => true,
        // A CPU with VAES has everything the smaller kernel needs.
        .aesni => best() == .aesni or best() == .vaes,
        .vaes, .armv8 => best() == implementation,
    };
}

pub fn hasAesHardware() bool {
    return best() != .software;
}

fn detect() Implementation {
    return switch (arch) {
        .x86_64 => fromCpuid(readCpuid()),
        .aarch64 => if (armHasAes()) .armv8 else .software,
        else => .software,
    };
}

/// The registers that say what the CPU can do and what the system saves.
const X86 = struct {
    max_leaf: u32,
    /// Leaf 1, ECX.
    leaf1: u32,
    /// Leaf 7, subleaf 0, EBX and ECX. Zero if there is no such leaf.
    leaf7_b: u32,
    leaf7_c: u32,
    /// Low half of XCR0. Zero without OSXSAVE, when it cannot be read.
    xcr0: u32,
};

const pclmulqdq = 1 << 1;
const ssse3 = 1 << 9;
const sse4_1 = 1 << 19;
const aes = 1 << 25;
const osxsave = 1 << 27;
const avx = 1 << 28;
const avx2 = 1 << 5;
const vaes = 1 << 9;
const vpclmulqdq = 1 << 10;
/// XMM and YMM state. Without it a system switches threads and loses the
/// upper halves, even on a CPU that has AVX.
const ymm_state = 0b110;

fn all(value: u32, bits: u32) bool {
    return value & bits == bits;
}

fn fromCpuid(x: X86) Implementation {
    // A hypervisor can hide each feature on its own, so every one is checked.
    if (x.max_leaf < 1 or !all(x.leaf1, pclmulqdq | ssse3 | sse4_1 | aes)) return .software;
    if (x.max_leaf < 7 or !all(x.leaf1, osxsave | avx) or !all(x.xcr0, ymm_state)) return .aesni;
    if (!all(x.leaf7_b, avx2) or !all(x.leaf7_c, vaes | vpclmulqdq)) return .aesni;
    return .vaes;
}

fn readCpuid() X86 {
    const max_leaf = cpuid(0)[0];
    const leaf1 = if (max_leaf >= 1) cpuid(1)[2] else 0;
    const leaf7: [4]u32 = if (max_leaf >= 7) cpuid(7) else @splat(0);
    return .{
        .max_leaf = max_leaf,
        .leaf1 = leaf1,
        .leaf7_b = leaf7[1],
        .leaf7_c = leaf7[2],
        .xcr0 = if (all(leaf1, osxsave)) xgetbv() else 0,
    };
}

/// EAX, EBX, ECX and EDX of subleaf 0.
fn cpuid(leaf: u32) [4]u32 {
    var a: u32 = undefined;
    var b: u32 = undefined;
    var c: u32 = undefined;
    var d: u32 = undefined;
    asm volatile ("cpuid"
        : [_] "={eax}" (a),
          [_] "={ebx}" (b),
          [_] "={ecx}" (c),
          [_] "={edx}" (d),
        : [_] "{eax}" (leaf),
          [_] "{ecx}" (@as(u32, 0)),
    );
    return .{ a, b, c, d };
}

fn xgetbv() u32 {
    return asm volatile (
        \\ xorl %%ecx, %%ecx
        \\ xgetbv
        : [_] "={eax}" (-> u32),
        :
        : .{ .edx = true, .ecx = true });
}

fn armHasAes() bool {
    // Set by the target: all Apple CPUs, and builds for a CPU that has it.
    if (comptime builtin.cpu.has(.aarch64, .aes)) return true;
    switch (builtin.os.tag) {
        .linux => {
            const linux = std.os.linux;
            const capabilities = if (builtin.link_libc) std.c.getauxval(std.elf.AT.HWCAP) else linux.getauxval(std.elf.AT.HWCAP);
            return capabilities & linux.HWCAP.AES != 0 and capabilities & linux.HWCAP.PMULL != 0;
        },
        .windows => return std.os.windows.IsProcessorFeaturePresent(.ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE),
        else => return false,
    }
}

test "every feature bit counts" {
    const everything: X86 = .{
        .max_leaf = 7,
        .leaf1 = pclmulqdq | ssse3 | sse4_1 | aes | osxsave | avx,
        .leaf7_b = avx2,
        .leaf7_c = vaes | vpclmulqdq,
        .xcr0 = ymm_state | 1,
    };
    try std.testing.expectEqual(.vaes, fromCpuid(everything));
    for ([_]u32{ pclmulqdq, ssse3, sse4_1, aes }) |bit| {
        var x = everything;
        x.leaf1 &= ~bit;
        try std.testing.expectEqual(.software, fromCpuid(x));
    }
    for ([_]u32{ osxsave, avx }) |bit| {
        var x = everything;
        x.leaf1 &= ~bit;
        try std.testing.expectEqual(.aesni, fromCpuid(x));
    }
    for ([_]u32{ vaes, vpclmulqdq }) |bit| {
        var x = everything;
        x.leaf7_c &= ~bit;
        try std.testing.expectEqual(.aesni, fromCpuid(x));
    }
    var x = everything;
    x.leaf7_b = 0;
    try std.testing.expectEqual(.aesni, fromCpuid(x));
    // The system saves only the lower halves, or nothing.
    for ([_]u32{ 0, 1, 0b011, 0b101 }) |xcr0| {
        x = everything;
        x.xcr0 = xcr0;
        try std.testing.expectEqual(.aesni, fromCpuid(x));
    }
    x = everything;
    x.max_leaf = 6;
    try std.testing.expectEqual(.aesni, fromCpuid(x));
    x.max_leaf = 0;
    try std.testing.expectEqual(.software, fromCpuid(x));
}

test "the choice agrees with what std reads from this CPU" {
    // std looks at the CPU in its own way.
    const native = try std.zig.system.resolveTargetQuery(std.testing.io, .{});
    const expected: Implementation = switch (arch) {
        .x86_64 => choice: {
            for ([_]std.Target.x86.Feature{ .aes, .pclmul, .ssse3, .sse4_1 }) |feature|
                if (!native.cpu.has(.x86, feature)) break :choice .software;
            for ([_]std.Target.x86.Feature{ .avx2, .vaes, .vpclmulqdq }) |feature|
                if (!native.cpu.has(.x86, feature)) break :choice .aesni;
            break :choice .vaes;
        },
        .aarch64 => if (native.cpu.has(.aarch64, .aes)) .armv8 else .software,
        else => .software,
    };
    try std.testing.expectEqual(expected, best());
    try std.testing.expectEqual(best(), best());
    try std.testing.expect(supports(best()) and supports(.software));
}
