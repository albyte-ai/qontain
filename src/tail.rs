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
mod tests;
