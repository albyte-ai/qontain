//! Layer extraction into a rootfs directory.
//!
//! Extraction runs as root on the host, so it never resolves a path through
//! the host's filesystem. Every operation goes through a directory fd opened
//! beneath the root one component at a time with `O_NOFOLLOW`. A symlink met
//! as a *parent* component resolves as it would inside the guest, the way
//! Docker and containerd do: an absolute target restarts at the root and
//! `..` stops at the root, so `var/run -> /run` reaches `<root>/run` and
//! nothing reaches the host. App layers ([`ExtractOptions::app`]) refuse
//! such symlinks instead. The final component of an entry is never
//! followed: an existing entry there is unlinked (or a directory removed
//! without following anything inside it) and replaced.
//!
//! Symlinks are written with the target the image gives them, absolute ones
//! included, because they are meaningful inside the guest. Host code that
//! later touches a rootfs must not use plain `std::fs` paths into it; use
//! [`Rootfs::open_beneath`] and [`Rootfs::write_file_beneath`].

use crate::error::{OciError, invalid};
use anyhow::{Context, Result, bail};
use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags, RawMode, Timespec, Timestamps};
use rustix::io::Errno;
use std::cell::Cell;
use std::collections::{BTreeSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, BufRead, Read};
use std::ops::Bound;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use tar::EntryType;

/// Default cap on the bytes extracted for one image, across all its layers.
pub const MAX_EXTRACTED_BYTES: u64 = 32 << 30;
/// Default cap on tar entries for one image, across all its layers.
pub const MAX_ENTRIES: u64 = 1_000_000;
/// Symlinks followed while resolving one path, as Linux's `MAXSYMLINKS`.
const MAX_SYMLINK_HOPS: usize = 40;
/// Decompressed bytes allowed between two entries for the next one's
/// headers, GNU long names and PAX records; real images use well under 1 KiB.
const MAX_ENTRY_METADATA_BYTES: u64 = 1 << 20;
const TAR_BLOCK_BYTES: u64 = 512;
/// Permission bits kept from the archive: sticky and rwx, never setuid/setgid.
const MODE_MASK: u32 = 0o1777;
/// Mode of a directory being extracted, until its own mode is applied.
const NEW_DIR_MODE: RawMode = 0o700;
/// Mode of a missing parent directory created on the way to an entry.
const PARENT_DIR_MODE: RawMode = 0o755;
/// Mode of a regular file being extracted, until its own mode is applied.
const NEW_FILE_MODE: RawMode = 0o600;
const WHITEOUT_PREFIX: &[u8] = b".wh.";
/// A directory the host names, such as the root itself.
const OPEN_DIR: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);
/// A directory inside the image: a symlink there is not a directory.
const OPEN_DIR_NOFOLLOW: OFlags = OPEN_DIR.union(OFlags::NOFOLLOW);
/// A file inside the image, for reading: a symlink there fails with ELOOP.
const OPEN_FILE_NOFOLLOW: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
/// A new file inside the image: anything already there, a symlink
/// included, fails with EEXIST instead of being written through.
const CREATE_NEW_FILE: OFlags = OFlags::WRONLY
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
/// What follows [`WHITEOUT_PREFIX`] in an opaque whiteout's name.
const OPAQUE_WHITEOUT: &str = ".wh..opq";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compression {
    None,
    Gzip,
    Zstd,
}

impl Compression {
    pub fn from_media_type(media_type: &str) -> Result<Self> {
        match media_type {
            "application/vnd.oci.image.layer.v1.tar"
            | "application/vnd.docker.image.rootfs.diff.tar" => Ok(Self::None),
            "application/vnd.oci.image.layer.v1.tar+gzip"
            | "application/vnd.docker.image.rootfs.diff.tar.gzip" => Ok(Self::Gzip),
            "application/vnd.oci.image.layer.v1.tar+zstd" => Ok(Self::Zstd),
            other => Err(invalid(format!("unsupported layer media type {other:?}"))),
        }
    }

    fn decoder<'a>(self, reader: impl BufRead + 'a) -> Box<dyn Read + 'a> {
        match self {
            Self::None => Box::new(reader),
            Self::Gzip => Box::new(flate2::bufread::MultiGzDecoder::new(reader)),
            Self::Zstd => Box::new(ZstdFrames::new(reader)),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ExtractOptions {
    pub max_bytes: u64,
    pub max_entries: u64,
    /// Apply OCI whiteouts; when false a whiteout entry fails the layer.
    pub whiteouts: bool,
    /// Allow symlinks whose target is absolute or leaves the root.
    pub external_symlinks: bool,
}

impl ExtractOptions {
    /// Container image layers.
    pub fn image() -> Self {
        Self {
            max_bytes: MAX_EXTRACTED_BYTES,
            max_entries: MAX_ENTRIES,
            whiteouts: true,
            external_symlinks: true,
        }
    }

    /// An agent image's app directory, which the host mounts as is: no
    /// whiteouts and no symlinks pointing out of it.
    pub fn app() -> Self {
        Self {
            whiteouts: false,
            external_symlinks: false,
            ..Self::image()
        }
    }
}

/// Applies layers in order to one root, counting bytes and entries
/// against the limits across all of them.
pub struct Extractor {
    root: Rootfs,
    options: ExtractOptions,
    bytes: u64,
    entries: u64,
}

/// Extract one gzipped layer into `target_dir` with the image limits.
pub fn extract_rootfs(layer: impl BufRead, target_dir: &Path) -> Result<()> {
    std::fs::create_dir_all(target_dir)
        .with_context(|| format!("cannot create {}", target_dir.display()))?;
    Extractor::new(target_dir, ExtractOptions::image())?.apply_layer(layer, Compression::Gzip)
}

impl Extractor {
    pub fn new(root: &Path, options: ExtractOptions) -> Result<Self> {
        Ok(Self {
            root: Rootfs {
                confined: !options.external_symlinks,
                ..Rootfs::open(root)?
            },
            options,
            bytes: 0,
            entries: 0,
        })
    }

    /// Apply one layer. Directory modes and times are set once the whole
    /// layer is written, deepest first, so a read-only directory can still
    /// receive the entries below it.
    pub fn apply_layer(&mut self, layer: impl BufRead, compression: Compression) -> Result<()> {
        let meter = Rc::new(Meter::default());
        let reader = MeteredReader {
            inner: compression.decoder(layer),
            meter: meter.clone(),
        };
        let mut archive = tar::Archive::new(reader);
        let mut entries = archive.entries()?;
        let mut written = BTreeSet::new();
        let mut dirs = Vec::new();
        loop {
            meter.allow_metadata();
            let mut entry = match entries.next() {
                None => break,
                Some(entry) => entry.map_err(|e| meter.explain(e.into()))?,
            };
            meter.allow_data(entry.size());
            self.count_entry()?;
            let path = entry.path()?.into_owned();
            let applied = self
                .apply_entry(&mut entry, &path, &written)
                .map_err(|e| meter.explain(e))
                .with_context(|| format!("layer entry {}", path.display()))?;
            match applied {
                Applied::Nothing => {}
                Applied::Entry(rel) => {
                    written.insert(rel);
                }
                Applied::Dir(dir) => {
                    written.insert(dir.parent.iter().chain([&dir.name]).collect());
                    dirs.push(dir);
                }
            }
        }
        for dir in dirs.into_iter().rev() {
            self.finish_dir(&dir)?;
        }
        Ok(())
    }

    fn count_entry(&mut self) -> Result<()> {
        self.entries += 1;
        if self.entries > self.options.max_entries {
            return Err(invalid(format!(
                "image has more than {} entries",
                self.options.max_entries
            )));
        }
        Ok(())
    }

    fn remaining_bytes(&self) -> u64 {
        self.options.max_bytes.saturating_sub(self.bytes)
    }

    /// Count `size` bytes against the image's byte limit.
    fn charge(&mut self, size: u64) -> Result<()> {
        if size > self.remaining_bytes() {
            return Err(self.too_big());
        }
        self.bytes += size;
        Ok(())
    }

    fn apply_entry<R: Read>(
        &mut self,
        entry: &mut tar::Entry<'_, R>,
        path: &Path,
        written: &BTreeSet<PathBuf>,
    ) -> Result<Applied> {
        let kind = entry.header().entry_type();
        if !is_file_data(kind) {
            // Never written out, but still decompressed on the way to the
            // next entry, so it counts against the limit like file data.
            self.charge(entry.size())?;
        }
        let parts = archive_parts(path)?;
        let Some((name, parent)) = parts.split_last() else {
            return Ok(Applied::Nothing);
        };
        if let Some(hidden) = name.as_bytes().strip_prefix(WHITEOUT_PREFIX) {
            if !self.options.whiteouts {
                return Err(invalid("whiteouts are not allowed in this layer"));
            }
            self.whiteout(parent, OsStr::from_bytes(hidden), written)?;
            return Ok(Applied::Nothing);
        }
        if !is_file_data(kind)
            && !matches!(
                kind,
                EntryType::Directory | EntryType::Symlink | EntryType::Link
            )
        {
            tracing::debug!(path = %path.display(), ?kind, "skipping layer entry");
            return Ok(Applied::Nothing);
        }
        let header = entry.header();
        let mode = header.mode()? & MODE_MASK;
        let mtime = header.mtime().unwrap_or(0);
        let rel: PathBuf = parts.iter().collect();
        let dir = self.root.create_dir(parent)?;
        match kind {
            EntryType::Directory => {
                if !replace(dir.as_fd(), name, true)? {
                    rustix::fs::mkdirat(&dir, name.as_os_str(), Mode::from_raw_mode(NEW_DIR_MODE))?;
                }
                return Ok(Applied::Dir(DirEntry {
                    parent: parent.to_vec(),
                    name: name.clone(),
                    mode,
                    mtime,
                }));
            }
            EntryType::Symlink => {
                self.write_symlink(entry, dir.as_fd(), name, parent.len(), mtime)?;
            }
            EntryType::Link => self.write_hard_link(entry, dir.as_fd(), name)?,
            _ => self.write_file(entry, dir.as_fd(), name, mode, mtime)?,
        }
        Ok(Applied::Entry(rel))
    }

    fn write_file<R: Read>(
        &mut self,
        entry: &mut tar::Entry<'_, R>,
        dir: BorrowedFd<'_>,
        name: &OsStr,
        mode: u32,
        mtime: u64,
    ) -> Result<()> {
        let remaining = self.remaining_bytes();
        if entry.size() > remaining {
            return Err(self.too_big());
        }
        replace(dir, name, false)?;
        let mut file = create_file(dir, name)?;
        let copied = io::copy(&mut entry.take(remaining.saturating_add(1)), &mut file)?;
        self.charge(copied)?;
        rustix::fs::fchmod(&file, mode_of(mode))?;
        rustix::fs::futimens(&file, &timestamps(mtime))?;
        Ok(())
    }

    fn write_symlink<R: Read>(
        &self,
        entry: &tar::Entry<'_, R>,
        dir: BorrowedFd<'_>,
        name: &OsStr,
        depth: usize,
        mtime: u64,
    ) -> Result<()> {
        let target = entry.link_name()?.context("symlink has no target")?;
        if !self.options.external_symlinks && escapes(depth, &target) {
            return Err(invalid(format!(
                "symlink to {} leaves the root",
                target.display()
            )));
        }
        replace(dir, name, false)?;
        rustix::fs::symlinkat(target.as_os_str(), dir, name)?;
        rustix::fs::utimensat(dir, name, &timestamps(mtime), AtFlags::SYMLINK_NOFOLLOW)?;
        Ok(())
    }

    fn write_hard_link<R: Read>(
        &self,
        entry: &tar::Entry<'_, R>,
        dir: BorrowedFd<'_>,
        name: &OsStr,
    ) -> Result<()> {
        let target = entry.link_name()?.context("hard link has no target")?;
        let target_parts = archive_parts(&target)?;
        let (target_name, target_parent) =
            target_parts.split_last().context("hard link to the root")?;
        let source = self
            .root
            .dir(target_parent)?
            .with_context(|| format!("hard link target {} missing", target.display()))?;
        if kind_at(source.as_fd(), target_name)? == Some(FileType::Directory) {
            return Err(invalid("hard link to a directory"));
        }
        replace(dir, name, false)?;
        rustix::fs::linkat(
            &source,
            target_name.as_os_str(),
            dir,
            name,
            AtFlags::empty(),
        )
        .with_context(|| format!("hard link to {}", target.display()))?;
        Ok(())
    }

    /// Apply a directory entry's mode and mtime, unless a later entry of
    /// the layer replaced the directory with something else.
    fn finish_dir(&self, dir: &DirEntry) -> Result<()> {
        let Some(parent) = self.root.dir(&dir.parent)? else {
            return Ok(());
        };
        let fd = match open_dir_nofollow(parent.as_fd(), &dir.name) {
            Ok(fd) => fd,
            Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        rustix::fs::fchmod(&fd, mode_of(dir.mode))?;
        rustix::fs::futimens(&fd, &timestamps(dir.mtime))?;
        Ok(())
    }

    /// A whiteout hides lower-layer entries only, so anything this layer
    /// already wrote survives it.
    fn whiteout(
        &self,
        parent: &[OsString],
        hidden: &OsStr,
        written: &BTreeSet<PathBuf>,
    ) -> Result<()> {
        let opaque = hidden == OPAQUE_WHITEOUT;
        if !opaque && hidden.as_bytes().starts_with(WHITEOUT_PREFIX) {
            return Ok(());
        }
        if !opaque && (hidden.is_empty() || hidden == "." || hidden == "..") {
            return Err(invalid(format!("invalid whiteout name {hidden:?}")));
        }
        let Some(dir) = self.root.dir(parent)? else {
            return Ok(());
        };
        let rel: PathBuf = parent.iter().collect();
        if opaque {
            return prune(dir.as_fd(), &rel, written);
        }
        if written.contains(&rel.join(hidden)) {
            return Ok(());
        }
        remove_entry(dir.as_fd(), hidden)
    }

    fn too_big(&self) -> anyhow::Error {
        invalid(format!(
            "image expands to more than {} bytes",
            self.options.max_bytes
        ))
    }
}

/// Entry types whose data is written out as a regular file.
fn is_file_data(kind: EntryType) -> bool {
    matches!(
        kind,
        EntryType::Regular | EntryType::Continuous | EntryType::GNUSparse
    )
}

/// A directory this layer wrote, whose mode and mtime are applied last.
struct DirEntry {
    parent: Vec<OsString>,
    name: OsString,
    mode: u32,
    mtime: u64,
}

enum Applied {
    Nothing,
    Entry(PathBuf),
    Dir(DirEntry),
}

/// How far into the decompressed layer the tar reader may read before it
/// has to return the next entry.
#[derive(Default)]
struct Meter {
    consumed: Cell<u64>,
    limit: Cell<u64>,
    tripped: Cell<bool>,
}

impl Meter {
    /// Up to the next entry: its headers, GNU long names and PAX records,
    /// which the tar crate reads into memory.
    fn allow_metadata(&self) {
        self.limit
            .set(self.consumed.get().saturating_add(MAX_ENTRY_METADATA_BYTES));
    }

    /// The entry just returned: its data padded to whole blocks, then the
    /// next entry's metadata.
    fn allow_data(&self, size: u64) {
        let padded = size
            .div_ceil(TAR_BLOCK_BYTES)
            .saturating_mul(TAR_BLOCK_BYTES);
        self.limit.set(
            self.consumed
                .get()
                .saturating_add(padded)
                .saturating_add(MAX_ENTRY_METADATA_BYTES),
        );
    }

    /// `error`, or the limit that caused it.
    fn explain(&self, error: anyhow::Error) -> anyhow::Error {
        if self.tripped.get() {
            return invalid(format!(
                "layer entry metadata is larger than {MAX_ENTRY_METADATA_BYTES} bytes"
            ));
        }
        error
    }
}

struct MeteredReader<R> {
    inner: R,
    meter: Rc<Meter>,
}

impl<R: Read> Read for MeteredReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let consumed = self.meter.consumed.get();
        let allowed = self.meter.limit.get().saturating_sub(consumed);
        if allowed == 0 {
            self.meter.tripped.set(true);
            return Err(io::Error::other("layer entry metadata over the limit"));
        }
        let len = buf
            .len()
            .min(usize::try_from(allowed).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..len])?;
        self.meter.consumed.set(consumed + n as u64);
        Ok(n)
    }
}

/// A directory host code can write into without following the image's
/// symlinks out of it.
pub struct Rootfs {
    fd: OwnedFd,
    /// Refuse parent symlinks that are absolute or climb above the root,
    /// instead of resolving them inside it.
    confined: bool,
}

impl Rootfs {
    pub fn open(path: &Path) -> Result<Self> {
        let fd = rustix::fs::openat(CWD, path, OPEN_DIR, Mode::empty())
            .with_context(|| format!("cannot open {}", path.display()))?;
        Ok(Self {
            fd,
            confined: false,
        })
    }

    /// Open `path` (relative to the root; a leading `/` means the root) for
    /// reading. Parent symlinks resolve inside the root; a symlink as the
    /// final component is refused.
    pub fn open_beneath(&self, path: impl AsRef<Path>) -> Result<File> {
        let path = path.as_ref();
        let parts = rooted_parts(path)?;
        let (name, parent) = parts.split_last().context("cannot open the root itself")?;
        let dir = self
            .dir(parent)?
            .with_context(|| format!("{} does not exist", path.display()))?;
        let fd = rustix::fs::openat(&dir, name.as_os_str(), OPEN_FILE_NOFOLLOW, Mode::empty())
            .with_context(|| format!("cannot open {}", path.display()))?;
        Ok(File::from(fd))
    }

    /// Create or replace the file at `path` (relative to the root; a leading
    /// `/` means the root), creating missing parents. Whatever was at `path`
    /// is replaced, never written through; setuid/setgid bits are dropped.
    pub fn write_file_beneath(
        &self,
        path: impl AsRef<Path>,
        contents: &mut impl Read,
        mode: u32,
    ) -> Result<()> {
        let path = path.as_ref();
        let parts = rooted_parts(path)?;
        let (name, parent) = parts
            .split_last()
            .context("cannot replace the root itself")?;
        let dir = self.create_dir(parent)?;
        replace(dir.as_fd(), name, false)?;
        let mut file = create_file(dir.as_fd(), name)?;
        io::copy(contents, &mut file)?;
        rustix::fs::fchmod(&file, mode_of(mode & MODE_MASK))?;
        Ok(())
    }

    /// Create the directory at `path` (relative to the root; a leading `/`
    /// means the root) and its missing parents, 0755. Symlinks resolve as
    /// they would with this root as `/`.
    pub fn create_dir_beneath(&self, path: impl AsRef<Path>) -> Result<()> {
        let parts = rooted_parts(path.as_ref())?;
        self.create_dir(&parts)?;
        Ok(())
    }

    /// The directory at `parts` beneath the root, creating missing ones
    /// (0755) when `create`; `None` when one is missing and not `create`.
    /// Symlinks resolve as they would with this root as `/`: absolute
    /// targets restart at the root and `..` stops there (unless confined,
    /// where both are errors).
    fn dir(&self, parts: &[OsString]) -> Result<Option<OwnedFd>> {
        self.walk(parts, false)
    }

    /// The directory at `parts` beneath the root, creating missing ones.
    fn create_dir(&self, parts: &[OsString]) -> Result<OwnedFd> {
        Ok(self
            .walk(parts, true)?
            .expect("walk creates every missing directory"))
    }

    fn walk(&self, parts: &[OsString], create: bool) -> Result<Option<OwnedFd>> {
        let mut stack = vec![rustix::fs::openat(&self.fd, ".", OPEN_DIR, Mode::empty())?];
        let mut pending: VecDeque<OsString> = parts.iter().cloned().collect();
        let mut hops = 0;
        while let Some(name) = pending.pop_front() {
            if name == ".." {
                if stack.len() > 1 {
                    stack.pop();
                } else if self.confined {
                    bail!(OciError::Invalid("a symlink leads out of the root".into()));
                }
                continue;
            }
            let top = stack.last().expect("root stays on the stack");
            match kind_at(top.as_fd(), &name)? {
                None if create => {
                    match rustix::fs::mkdirat(
                        top,
                        name.as_os_str(),
                        Mode::from_raw_mode(PARENT_DIR_MODE),
                    ) {
                        Ok(()) | Err(Errno::EXIST) => {}
                        Err(e) => return Err(e.into()),
                    }
                }
                None => return Ok(None),
                Some(FileType::Directory) => {}
                Some(FileType::Symlink) => {
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        bail!(OciError::Invalid("too many levels of symlinks".into()));
                    }
                    let target = rustix::fs::readlinkat(top, name.as_os_str(), Vec::new())?;
                    let target = Path::new(OsStr::from_bytes(target.as_bytes()));
                    if target.is_absolute() {
                        if self.confined {
                            bail!(OciError::Invalid(format!(
                                "{name:?} is a symlink to the absolute path {}",
                                target.display()
                            )));
                        }
                        stack.truncate(1);
                    }
                    for component in target.components().rev() {
                        match component {
                            Component::Normal(part) => pending.push_front(part.to_os_string()),
                            Component::ParentDir => pending.push_front("..".into()),
                            _ => {}
                        }
                    }
                    continue;
                }
                Some(_) => bail!(OciError::Invalid(format!("{name:?} is not a directory"))),
            }
            let next = open_dir_nofollow(top.as_fd(), &name)?;
            stack.push(next);
        }
        Ok(stack.pop())
    }
}

fn open_dir_nofollow(dir: BorrowedFd<'_>, name: &OsStr) -> rustix::io::Result<OwnedFd> {
    rustix::fs::openat(dir, name, OPEN_DIR_NOFOLLOW, Mode::empty())
}

fn kind_at(dir: BorrowedFd<'_>, name: &OsStr) -> Result<Option<FileType>> {
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(FileType::from_raw_mode(stat.st_mode as RawMode))),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Clear `name` for a new entry. Returns true, leaving it, when it is a
/// directory and `keep_dir`.
fn replace(dir: BorrowedFd<'_>, name: &OsStr, keep_dir: bool) -> Result<bool> {
    match kind_at(dir, name)? {
        None => Ok(false),
        Some(FileType::Directory) if keep_dir => Ok(true),
        Some(_) => {
            remove_entry(dir, name)?;
            Ok(false)
        }
    }
}

fn create_file(dir: BorrowedFd<'_>, name: &OsStr) -> Result<File> {
    let fd = rustix::fs::openat(
        dir,
        name,
        CREATE_NEW_FILE,
        Mode::from_raw_mode(NEW_FILE_MODE),
    )?;
    Ok(File::from(fd))
}

/// Remove `name` from `dir`; a directory is emptied through fds opened with
/// `O_NOFOLLOW`, so nothing outside it is touched.
fn remove_entry(dir: BorrowedFd<'_>, name: &OsStr) -> Result<()> {
    match kind_at(dir, name)? {
        None => Ok(()),
        Some(FileType::Directory) => {
            let child = open_dir_nofollow(dir, name)?;
            let _ = rustix::fs::fchmod(&child, Mode::from_raw_mode(NEW_DIR_MODE));
            for grandchild in list(child.as_fd())? {
                remove_entry(child.as_fd(), &grandchild)?;
            }
            rustix::fs::unlinkat(dir, name, AtFlags::REMOVEDIR)?;
            Ok(())
        }
        Some(_) => match rustix::fs::unlinkat(dir, name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(e) => Err(e.into()),
        },
    }
}

/// Opaque whiteout: remove everything under `dir` this layer did not write.
fn prune(dir: BorrowedFd<'_>, rel: &Path, written: &BTreeSet<PathBuf>) -> Result<()> {
    for name in list(dir)? {
        let child = rel.join(&name);
        let has_written_below = written
            .range((Bound::Excluded(child.clone()), Bound::Unbounded))
            .next()
            .is_some_and(|p| p.starts_with(&child));
        if !written.contains(&child) && !has_written_below {
            remove_entry(dir, &name)?;
        } else if kind_at(dir, &name)? == Some(FileType::Directory) {
            let sub = open_dir_nofollow(dir, &name)?;
            prune(sub.as_fd(), &child, written)?;
        }
    }
    Ok(())
}

fn list(dir: BorrowedFd<'_>) -> Result<Vec<OsString>> {
    let mut names = Vec::new();
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            names.push(OsStr::from_bytes(name).to_os_string());
        }
    }
    Ok(names)
}

/// Components of an archive path, refusing absolute paths and `..`.
fn archive_parts(path: &Path) -> Result<Vec<OsString>> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(name) => parts.push(name.to_os_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(invalid(format!(
                    "refusing path with '..': {}",
                    path.display()
                )));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(invalid(format!(
                    "refusing absolute path: {}",
                    path.display()
                )));
            }
        }
    }
    Ok(parts)
}

fn rooted_parts(path: &Path) -> Result<Vec<OsString>> {
    archive_parts(path.strip_prefix("/").unwrap_or(path))
}

/// Whether a symlink at `link` (relative to the root) pointing at `target`
/// resolves outside the root, judged lexically.
pub(crate) fn symlink_escapes(link: &Path, target: &Path) -> bool {
    escapes(link.parent().map_or(0, |p| p.components().count()), target)
}

fn escapes(mut depth: usize, target: &Path) -> bool {
    if target.is_absolute() {
        return true;
    }
    for component in target.components() {
        match component {
            Component::ParentDir if depth == 0 => return true,
            Component::ParentDir => depth -= 1,
            Component::Normal(_) => depth += 1,
            _ => {}
        }
    }
    false
}

fn mode_of(mode: u32) -> Mode {
    Mode::from_raw_mode(mode as RawMode)
}

fn timestamps(mtime: u64) -> Timestamps {
    let time = Timespec {
        tv_sec: i64::try_from(mtime).unwrap_or(0),
        tv_nsec: 0,
    };
    Timestamps {
        last_access: time,
        last_modification: time,
    }
}

#[cfg(test)]
mod tests;

/// All frames of a zstd stream, skipping skippable frames.
struct ZstdFrames<R> {
    source: R,
    decoder: ruzstd::decoding::FrameDecoder,
    in_frame: bool,
}

impl<R: BufRead> ZstdFrames<R> {
    fn new(source: R) -> Self {
        Self {
            source,
            decoder: ruzstd::decoding::FrameDecoder::new(),
            in_frame: false,
        }
    }
}

impl<R: BufRead> Read for ZstdFrames<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if !self.in_frame {
                if self.source.fill_buf()?.is_empty() {
                    return Ok(0);
                }
                match self.decoder.init(&mut self.source) {
                    Ok(()) => self.in_frame = true,
                    Err(FrameDecoderError::ReadFrameHeaderError(
                        ReadFrameHeaderError::SkipFrame { length, .. },
                    )) => {
                        io::copy(
                            &mut (&mut self.source).take(u64::from(length)),
                            &mut io::sink(),
                        )?;
                        continue;
                    }
                    Err(e) => return Err(io::Error::other(e)),
                }
            }
            let decoder = &mut self.decoder;
            while decoder.can_collect() < buf.len() && !decoder.is_finished() {
                let wanted = buf.len() - decoder.can_collect();
                decoder
                    .decode_blocks(
                        &mut self.source,
                        ruzstd::decoding::BlockDecodingStrategy::UptoBytes(wanted),
                    )
                    .map_err(io::Error::other)?;
            }
            let n = decoder.read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            self.in_frame = false;
        }
    }
}
