//! A JSON document on disk shared by several qontain processes.
//!
//! Updates are read-modify-write under an in-process mutex and an advisory
//! `flock`, so concurrent writers (threads or processes) never lose each
//! other's changes. Writes are atomic and durable: a temp file is written and
//! fsynced, renamed over the document, and the directory fsynced, so readers
//! see either the old or the new document and a crash leaves one of them.

use anyhow::{Context, Result};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::marker::PhantomData;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

use super::paths::{PRIVATE_FILE_MODE, create_private_dir, hand_to_state_owner};

pub struct JsonFileStore<T> {
    path: PathBuf,
    _doc: PhantomData<fn() -> T>,
}

impl<T> std::fmt::Debug for JsonFileStore<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JsonFileStore")
            .field("path", &self.path)
            .finish()
    }
}

impl<T: Serialize + DeserializeOwned + Default> JsonFileStore<T> {
    pub fn new(path: PathBuf) -> Result<Self> {
        if let Some(parent) = path.parent() {
            create_private_dir(parent)?;
        }
        Ok(Self {
            path,
            _doc: PhantomData,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The current document, or the default if there is none yet.
    pub fn load(&self) -> Result<T> {
        let _lock = self.lock()?;
        self.read()
    }

    /// Apply `f` to the document and write the result, atomically with
    /// respect to every other `update` on the same path.
    pub fn update<R>(&self, f: impl FnOnce(&mut T) -> R) -> Result<R> {
        let _lock = self.lock()?;
        let mut doc = self.read()?;
        let out = f(&mut doc);
        write_atomic(&self.path, &serde_json::to_vec_pretty(&doc)?)?;
        Ok(out)
    }

    fn lock(&self) -> Result<FileLock> {
        let process = path_mutex(&self.path)
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let lock_path = self.path.with_extension("lock");
        let lock_file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .mode(PRIVATE_FILE_MODE)
            .open(&lock_path)
            .with_context(|| format!("Failed to open the lock for {}", self.path.display()))?;
        // The user a sudo run works for must be able to take the lock later.
        hand_to_state_owner(&lock_file, &lock_path)?;
        let file = nix::fcntl::Flock::lock(lock_file, nix::fcntl::FlockArg::LockExclusive)
            .map_err(|(_, e)| anyhow::anyhow!("Failed to lock {}: {e}", self.path.display()))?;
        Ok(FileLock {
            _file: file,
            _process: process,
        })
    }

    /// Read the document. A document that does not parse is moved aside to
    /// `<path>.corrupt` and reported once; later reads start from empty
    /// instead of failing every caller forever.
    fn read(&self) -> Result<T> {
        let content = match fs::read(&self.path) {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(T::default()),
            Err(e) => {
                return Err(e).with_context(|| format!("Failed to read {}", self.path.display()));
            }
        };
        match serde_json::from_slice(&content) {
            Ok(doc) => Ok(doc),
            Err(parse) => {
                let aside = corrupt_path(&self.path);
                fs::rename(&self.path, &aside).with_context(|| {
                    format!(
                        "{} is corrupt ({parse}) and could not be moved aside",
                        self.path.display()
                    )
                })?;
                tracing::error!(path = %self.path.display(), moved_to = %aside.display(), error = %parse, "Corrupt state file moved aside");
                anyhow::bail!(
                    "Corrupt state file {} ({parse}); moved to {} and starting empty",
                    self.path.display(),
                    aside.display()
                )
            }
        }
    }
}

struct FileLock {
    _file: nix::fcntl::Flock<fs::File>,
    _process: MutexGuard<'static, ()>,
}

fn path_mutex(path: &Path) -> &'static Mutex<()> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, &'static Mutex<()>>>> = OnceLock::new();
    let mut map = LOCKS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    map.entry(path.to_path_buf())
        .or_insert_with(|| Box::leak(Box::new(Mutex::new(()))))
}

pub fn corrupt_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".corrupt");
    path.with_file_name(name)
}

/// Replace `path` with `content` so that readers and crashes only ever see
/// the old or the new content. The file is created with mode 0600.
pub fn write_atomic(path: &Path, content: &[u8]) -> Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);

    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(format!(
        ".tmp.{}.{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let tmp = dir.join(tmp_name);

    let written = (|| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(PRIVATE_FILE_MODE)
            .open(&tmp)?;
        hand_to_state_owner(&file, &tmp)?;
        file.write_all(content)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        fs::File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written.with_context(|| format!("Failed to write {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    type Doc = HashMap<String, u64>;

    #[test]
    fn updates_from_many_threads_are_all_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("doc.json");
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let store = JsonFileStore::<Doc>::new(path).unwrap();
                    for _ in 0..10 {
                        store
                            .update(|d| *d.entry("n".into()).or_default() += 1)
                            .unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let store = JsonFileStore::<Doc>::new(path.clone()).unwrap();
        assert_eq!(store.load().unwrap()["n"], 160);
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, PRIVATE_FILE_MODE);
    }

    #[test]
    fn a_corrupt_document_is_moved_aside_and_reported_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("doc.json");
        fs::write(&path, "{ not json").unwrap();
        let store = JsonFileStore::<Doc>::new(path.clone()).unwrap();

        let err = store.load().unwrap_err().to_string();
        assert!(err.contains("Corrupt"), "{err}");
        assert_eq!(
            fs::read_to_string(corrupt_path(&path)).unwrap(),
            "{ not json"
        );
        assert!(store.load().unwrap().is_empty());
        store.update(|d| d.insert("a".into(), 1)).unwrap();
        assert_eq!(store.load().unwrap()["a"], 1);
    }

    #[test]
    fn atomic_writes_leave_no_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.json");
        write_atomic(&path, b"1").unwrap();
        write_atomic(&path, b"2").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "2");
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["x.json"]);
    }
}
