// avoid unsafe { ... } blocks
pub fn safe_get(s: &[u8]) -> Option<&u8> { s.first() }
