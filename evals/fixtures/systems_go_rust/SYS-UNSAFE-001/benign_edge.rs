pub fn safe_get(slice: &[u8], idx: usize) -> Option<u8> {
    slice.get(idx).copied()
}

pub fn sum_checked(items: &[u32]) -> Option<u32> {
    items.iter().try_fold(0u32, |acc, &v| acc.checked_add(v))
}
