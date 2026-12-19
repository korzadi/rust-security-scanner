pub fn dereference(pointer: *const u8) -> u8 {
    // SAFETY: caller must provide a valid pointer.
    unsafe { *pointer }
}
