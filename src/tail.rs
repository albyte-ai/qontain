//! Reading the end of append-only files (event logs, agent logs) without
//! loading them whole.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// How much is read at a time, walking back from the end.
const CHUNK_BYTES: u64 = 64 * 1024;

/// The last `max` lines of the file at `path`, oldest first, including a
/// final line still being written. Reads backwards from the end, so the
/// cost depends on `max`, not the file size; reading stops after
/// `max_bytes` even if fewer lines were found.
pub fn last_lines(path: &Path, max: usize, max_bytes: u64) -> std::io::Result<Vec<String>> {
    let tail = read_tail(path, max, max_bytes)?;
    let mut lines = tail.lines;
    if let Some(unterminated) = tail.unterminated
        && max > 0
    {
        if lines.len() == max {
            lines.remove(0);
        }
        lines.push(unterminated);
    }
    Ok(lines)
}

/// The last `max` complete lines, and the offset just past them: where to
/// continue reading so that nothing appended meanwhile is missed and a
/// line still being written is read whole.
pub fn last_lines_and_end(
    path: &Path,
    max: usize,
    max_bytes: u64,
) -> std::io::Result<(Vec<String>, u64)> {
    let tail = read_tail(path, max, max_bytes)?;
    Ok((tail.lines, tail.end))
}

struct Tail {
    /// The last complete lines, oldest first.
    lines: Vec<String>,
    /// A final line with no newline yet.
    unterminated: Option<String>,
    /// Where the bytes after `lines` start.
    end: u64,
}

fn read_tail(path: &Path, max: usize, max_bytes: u64) -> std::io::Result<Tail> {
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    if max == 0 {
        return Ok(Tail {
            lines: Vec::new(),
            unterminated: None,
            end: len,
        });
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
        let next = start.saturating_sub(CHUNK_BYTES).max(floor);
        let mut chunk = vec![0; (start - next) as usize];
        file.seek(SeekFrom::Start(next))?;
        file.read_exact(&mut chunk)?;
        chunk.extend_from_slice(&buf);
        buf = chunk;
        start = next;
    }
    let complete = buf.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    let (terminated, rest) = buf.split_at(complete);
    // Bytes before `start` were not read, so text before the first newline
    // read may be the end of a longer line.
    let cut_at_start = start > 0;
    let unterminated = (!rest.is_empty() && (complete > 0 || !cut_at_start))
        .then(|| String::from_utf8_lossy(rest).into_owned());
    let text = String::from_utf8_lossy(terminated);
    let mut lines: Vec<&str> = text.lines().collect();
    if cut_at_start && !lines.is_empty() {
        lines.remove(0);
    }
    let skip = lines.len().saturating_sub(max);
    let end = if unterminated.is_some() {
        start + complete as u64
    } else {
        len
    };
    Ok(Tail {
        lines: lines[skip..].iter().map(|l| l.to_string()).collect(),
        unterminated,
        end,
    })
}

#[cfg(test)]
mod tests;
