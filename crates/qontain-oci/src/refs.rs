//! Reference index: one file per canonical image reference, named by the
//! reference's sha256 so no two references can share a file, holding the
//! reference itself next to the value.

use crate::ImageReference;
use crate::digest::sha256_hex;
use anyhow::Result;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};

pub(crate) struct RefIndex {
    dir: PathBuf,
}

#[derive(Serialize, Deserialize)]
struct Record<T> {
    reference: String,
    #[serde(flatten)]
    value: T,
}

impl RefIndex {
    pub fn new(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }

    fn path(&self, canonical: &str) -> PathBuf {
        self.dir
            .join(format!("{}.json", sha256_hex(canonical.as_bytes())))
    }

    pub fn get<T: DeserializeOwned>(&self, reference: &ImageReference) -> Option<T> {
        let canonical = reference.canonical();
        let raw = std::fs::read(self.path(&canonical)).ok()?;
        let record: Record<T> = serde_json::from_slice(&raw).ok()?;
        (record.reference == canonical).then_some(record.value)
    }

    pub fn set<T: Serialize>(&self, reference: &ImageReference, value: T) -> Result<()> {
        let canonical = reference.canonical();
        let record = Record {
            reference: canonical.clone(),
            value,
        };
        write_atomic(&self.path(&canonical), &serde_json::to_vec(&record)?)
    }

    /// Every entry, sorted by reference.
    pub fn list<T: DeserializeOwned>(&self) -> Result<Vec<(String, T)>> {
        let mut entries = Vec::new();
        for entry in std::fs::read_dir(&self.dir)? {
            let path = entry?.path();
            if path.extension().is_none_or(|e| e != "json") {
                continue;
            }
            let Ok(raw) = std::fs::read(&path) else {
                continue;
            };
            if let Ok(record) = serde_json::from_slice::<Record<T>>(&raw)
                && path == self.path(&record.reference)
            {
                entries.push((record.reference, record.value));
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(entries)
    }
}

pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(data)?;
    file.persist(path).map_err(|e| e.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct V {
        n: u32,
    }

    #[test]
    fn references_never_collide_and_aliases_share_an_entry() {
        let dir = tempfile::tempdir().unwrap();
        let index = RefIndex::new(dir.path()).unwrap();
        let parse = |s| ImageReference::parse(s).unwrap();
        let get = |s| index.get::<V>(&parse(s)).map(|v| v.n);
        index.set(&parse("a/b:c"), V { n: 1 }).unwrap();
        index.set(&parse("a/b_c"), V { n: 2 }).unwrap();
        index.set(&parse("a_b:c"), V { n: 3 }).unwrap();
        assert_eq!(get("a/b:c"), Some(1));
        assert_eq!(get("a/b_c"), Some(2));
        assert_eq!(get("a_b:c"), Some(3));

        index.set(&parse("alpine"), V { n: 4 }).unwrap();
        assert_eq!(get("alpine:latest"), Some(4));
        assert_eq!(get("docker.io/library/alpine"), Some(4));
        assert_eq!(index.list::<V>().unwrap().len(), 4);
        assert_eq!(
            fs_names(dir.path())
                .iter()
                .filter(|n| n.contains(".tmp"))
                .count(),
            0,
            "no temp files left"
        );
    }

    fn fs_names(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    }
}
