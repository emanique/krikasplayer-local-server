//! Films that do not fit on the disk. Only a part of the file is downloaded at a time, from where
//! it is being watched, and that part gives its place to the next one.

use parking_lot::RwLock;
use std::collections::HashMap;
use std::ops::Range;
use std::sync::LazyLock;

/// What is downloaded now of each such film, in bytes of its file, by info hash.
static PARTS: LazyLock<RwLock<HashMap<String, (usize, Range<u64>)>>> = LazyLock::new(Default::default);

pub fn set(info_hash: &str, file_idx: usize, part: Range<u64>) {
    PARTS.write().insert(info_hash.to_lowercase(), (file_idx, part));
}

pub fn part(info_hash: &str) -> Option<(usize, Range<u64>)> {
    PARTS.read().get(&info_hash.to_lowercase()).cloned()
}

pub fn clear(info_hash: &str) {
    PARTS.write().remove(&info_hash.to_lowercase());
}

/// First and last piece of `part`, for a file that starts at `file_offset` of the torrent.
pub(crate) fn pieces(part: &Range<u64>, file_offset: u64, piece_length: u64) -> Option<(i32, i32)> {
    if piece_length == 0 || part.is_empty() {
        return None;
    }
    let piece = |byte: u64| ((file_offset + byte) / piece_length) as i32;
    Some((piece(part.start), piece(part.end - 1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_part_is_the_pieces_that_hold_it() {
        assert_eq!(pieces(&(0..10), 0, 10), Some((0, 0)));
        assert_eq!(pieces(&(0..11), 0, 10), Some((0, 1)));
        assert_eq!(pieces(&(20..40), 5, 10), Some((2, 4)));
        assert_eq!(pieces(&(5..5), 0, 10), None);
    }
}
