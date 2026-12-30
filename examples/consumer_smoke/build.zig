const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // No `.profile`: this checks the default that a new consumer gets.
    const sluice_dep = b.dependency("sluice", .{
        .target = target,
        .optimize = optimize,
    });

    const unit_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "sluice", .module = sluice_dep.module("sluice") },
            },
        }),
    });
    const test_step = b.step("test", "Use the public sluice module as a downstream package");
    test_step.dependOn(&b.addRunArtifact(unit_tests).step);
}
