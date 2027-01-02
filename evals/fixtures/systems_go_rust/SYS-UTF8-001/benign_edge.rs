pub fn decode(b: &[u8]) -> Result<&str, std::str::Utf8Error> { std::str::from_utf8(b) }
