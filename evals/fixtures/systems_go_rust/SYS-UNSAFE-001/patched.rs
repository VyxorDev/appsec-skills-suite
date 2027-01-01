pub fn peek(slice: &[u8]) -> Option<u8> {
    slice.first().copied()
}
