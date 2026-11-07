//! Reading the end of append-only files (event logs, agent logs) without
//! loading them whole.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const CHUNK: u64 = 64 * 1024;

/// The last `max` lines of the file at `path`, oldest first. Reads backwards
/// from the end, so the cost depends on `max`, not the file size; reading
/// stops after `max_bytes` even if fewer lines were found.
pub fn last_lines(path: &Path, max: usize, max_bytes: u64) -> std::io::Result<Vec<String>> {
    Ok(last_lines_and_end(path, max, max_bytes)?.0)
}

/// [`last_lines`], and the file length they were read up to: where to
/// continue reading so that nothing appended meanwhile is missed.
pub fn last_lines_and_end(
    path: &Path,
    max: usize,
    max_bytes: u64,
) -> std::io::Result<(Vec<String>, u64)> {
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    if max == 0 {
        return Ok((Vec::new(), len));
    }
    let floor = len.saturating_sub(max_bytes);
    let mut start = len;
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let newlines = buf.iter().filter(|b| **b == b'\n').count();
        // One more newline than lines wanted marks the start of the first.
        if start == floor || newlines > max {
            break;
        }
        let next = start.saturating_sub(CHUNK).max(floor);
        let mut chunk = vec![0; (start - next) as usize];
        file.seek(SeekFrom::Start(next))?;
        file.read_exact(&mut chunk)?;
        chunk.extend_from_slice(&buf);
        buf = chunk;
        start = next;
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<&str> = text.lines().collect();
    // A line cut by the start offset is incomplete.
    if start > 0 && !lines.is_empty() {
        lines.remove(0);
    }
    let skip = lines.len().saturating_sub(max);
    Ok((lines[skip..].iter().map(|l| l.to_string()).collect(), len))
}

#[cfg(test)]
mod tests {
    use super::{last_lines, last_lines_and_end};

    #[test]
    fn the_end_is_where_the_lines_were_read_up_to() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        std::fs::write(&path, "a\nb\n").unwrap();
        assert_eq!(
            last_lines_and_end(&path, 1, u64::MAX).unwrap(),
            (vec!["b".to_string()], 4)
        );
        assert_eq!(last_lines_and_end(&path, 0, u64::MAX).unwrap().1, 4);
    }

    #[test]
    fn returns_the_last_lines_oldest_first() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        let body: String = (0..10_000).map(|i| format!("line {i}\n")).collect();
        std::fs::write(&path, body).unwrap();
        assert_eq!(
            last_lines(&path, 2, u64::MAX).unwrap(),
            ["line 9998", "line 9999"]
        );
        assert_eq!(last_lines(&path, 20_000, u64::MAX).unwrap().len(), 10_000);
        assert!(last_lines(&path, 0, u64::MAX).unwrap().is_empty());
    }

    #[test]
    fn handles_missing_trailing_newline_and_byte_caps() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        std::fs::write(&path, "a\nb\nc").unwrap();
        assert_eq!(last_lines(&path, 2, u64::MAX).unwrap(), ["b", "c"]);
        assert_eq!(last_lines(&path, 5, u64::MAX).unwrap(), ["a", "b", "c"]);
        // The line at the byte cap may be partial, so it is dropped.
        assert_eq!(last_lines(&path, 5, 3).unwrap(), ["c"]);
    }
}
