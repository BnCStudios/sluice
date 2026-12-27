const std = @import("std");

pub const Upload = struct {
    reader: *std.Io.Reader,
    length: u64,
};

/// A streaming writer invokes this probe when the peer becomes readable.
/// Propagate its errors to stop the upload without sending the remaining bytes.
pub const ResponseProbe = struct {
    ctx: *anyopaque,
    checkFn: *const fn (*anyopaque) anyerror!void,
    /// True once the probe reads no more. The writer then waits for room only:
    /// unread input would end every wait at once.
    satisfied: ?*const bool = null,

    pub fn wantsInput(self: ResponseProbe) bool {
        return if (self.satisfied) |flag| !flag.* else true;
    }

    pub fn check(self: ResponseProbe) !void {
        try self.checkFn(self.ctx);
    }
};
