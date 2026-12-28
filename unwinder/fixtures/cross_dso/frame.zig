//! The Zig counterpart of frame.c: one frame that Rust panics unwind through.
//! The addition after the call keeps it from becoming a tail call.
export fn crabc_unwind_call_through(callback: *const fn (?*anyopaque) callconv(.c) c_int, argument: ?*anyopaque) c_int {
    return callback(argument) + 1;
}
