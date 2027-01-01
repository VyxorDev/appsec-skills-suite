pub fn peek(ptr: *const u8) -> u8 {
    unsafe {
        *ptr
    }
}
