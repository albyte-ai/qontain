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
use std::collections::{BTreeSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, BufRead, Read};
use std::ops::Bound;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

/// Default cap on the bytes extracted for one image, across all its layers.
pub const MAX_EXTRACTED_BYTES: u64 = 32 << 30;
/// Default cap on tar entries for one image, across all its layers.
pub const MAX_ENTRIES: u64 = 1_000_000;
const MAX_SYMLINK_HOPS: usize = 40;
/// Permission bits kept from the archive: sticky and rwx, never setuid/setgid.
const MODE_MASK: u32 = 0o1777;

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
    std::fs::create_dir_all(target_dir)?;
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

    pub fn apply_layer(&mut self, layer: impl BufRead, compression: Compression) -> Result<()> {
        let mut archive = tar::Archive::new(compression.decoder(layer));
        let mut written = BTreeSet::new();
        let mut dirs = Vec::new();
        for entry in archive.entries()? {
            let mut entry = entry?;
            self.entries += 1;
            if self.entries > self.options.max_entries {
                return Err(invalid(format!(
                    "image has more than {} entries",
                    self.options.max_entries
                )));
            }
            let path = entry.path()?.into_owned();
            let applied = self
                .apply_entry(&mut entry, &path, &written)
                .with_context(|| format!("layer entry {}", path.display()))?;
            match applied {
                Applied::Nothing => {}
                Applied::Entry(rel) => {
                    written.insert(rel);
                }
                Applied::Dir(rel, mode, mtime) => {
                    written.insert(rel.clone());
                    dirs.push((rel, mode, mtime));
                }
            }
        }
        for (rel, mode, mtime) in dirs.into_iter().rev() {
            let parts: Vec<OsString> = rel.iter().map(OsStr::to_os_string).collect();
            if let Some(dir) = self.root.dir(&parts, false)? {
                rustix::fs::fchmod(&dir, mode_of(mode))?;
                rustix::fs::futimens(&dir, &timestamps(mtime))?;
            }
        }
        Ok(())
    }

    fn apply_entry<R: Read>(
        &mut self,
        entry: &mut tar::Entry<'_, R>,
        path: &Path,
        written: &BTreeSet<PathBuf>,
    ) -> Result<Applied> {
        let parts = archive_parts(path)?;
        let Some((name, parent)) = parts.split_last() else {
            return Ok(Applied::Nothing);
        };
        if let Some(hidden) = name.as_bytes().strip_prefix(b".wh.") {
            if !self.options.whiteouts {
                return Err(invalid("whiteouts are not allowed in this layer"));
            }
            self.whiteout(parent, OsStr::from_bytes(hidden), written)?;
            return Ok(Applied::Nothing);
        }
        let header = entry.header();
        let kind = header.entry_type();
        use tar::EntryType::{Continuous, Directory, GNUSparse, Link, Regular, Symlink};
        if !matches!(
            kind,
            Directory | Regular | Continuous | GNUSparse | Symlink | Link
        ) {
            tracing::debug!(path = %path.display(), ?kind, "skipping layer entry");
            return Ok(Applied::Nothing);
        }
        let mode = header.mode()? & MODE_MASK;
        let mtime = header.mtime().unwrap_or(0);
        let rel: PathBuf = parts.iter().collect();
        let dir = self
            .root
            .dir(parent, true)?
            .context("parent directory vanished")?;
        match kind {
            tar::EntryType::Directory => {
                if !replace(dir.as_fd(), name, true)? {
                    rustix::fs::mkdirat(&dir, name.as_os_str(), Mode::from_raw_mode(0o700))?;
                }
                return Ok(Applied::Dir(rel, mode, mtime));
            }
            tar::EntryType::Regular | tar::EntryType::Continuous | tar::EntryType::GNUSparse => {
                let remaining = self.options.max_bytes - self.bytes;
                if entry.size() > remaining {
                    return Err(self.too_big());
                }
                replace(dir.as_fd(), name, false)?;
                let mut file = create_file(dir.as_fd(), name)?;
                let copied = io::copy(&mut entry.take(remaining + 1), &mut file)?;
                if copied > remaining {
                    return Err(self.too_big());
                }
                self.bytes += copied;
                rustix::fs::fchmod(&file, mode_of(mode))?;
                rustix::fs::futimens(&file, &timestamps(mtime))?;
            }
            tar::EntryType::Symlink => {
                let target = entry.link_name()?.context("symlink has no target")?;
                if !self.options.external_symlinks && escapes(parent.len(), &target) {
                    return Err(invalid(format!(
                        "symlink to {} leaves the root",
                        target.display()
                    )));
                }
                replace(dir.as_fd(), name, false)?;
                rustix::fs::symlinkat(target.as_os_str(), &dir, name.as_os_str())?;
                rustix::fs::utimensat(
                    &dir,
                    name.as_os_str(),
                    &timestamps(mtime),
                    AtFlags::SYMLINK_NOFOLLOW,
                )?;
            }
            tar::EntryType::Link => {
                let target = entry.link_name()?.context("hard link has no target")?;
                let target_parts = archive_parts(&target)?;
                let (target_name, target_parent) =
                    target_parts.split_last().context("hard link to the root")?;
                let source = self
                    .root
                    .dir(target_parent, false)?
                    .with_context(|| format!("hard link target {} missing", target.display()))?;
                if kind_at(source.as_fd(), target_name)? == Some(FileType::Directory) {
                    return Err(invalid("hard link to a directory"));
                }
                replace(dir.as_fd(), name, false)?;
                rustix::fs::linkat(
                    &source,
                    target_name.as_os_str(),
                    &dir,
                    name.as_os_str(),
                    AtFlags::empty(),
                )
                .with_context(|| format!("hard link to {}", target.display()))?;
            }
            _ => return Ok(Applied::Nothing),
        }
        Ok(Applied::Entry(rel))
    }

    /// A whiteout hides lower-layer entries only, so anything this layer
    /// already wrote survives it.
    fn whiteout(
        &self,
        parent: &[OsString],
        hidden: &OsStr,
        written: &BTreeSet<PathBuf>,
    ) -> Result<()> {
        let opaque = hidden == ".wh..opq";
        if !opaque && hidden.as_bytes().starts_with(b".wh.") {
            return Ok(());
        }
        if !opaque
            && (hidden.is_empty()
                || hidden == "."
                || hidden == ".."
                || hidden.as_bytes().contains(&b'/'))
        {
            return Err(invalid(format!("invalid whiteout name {hidden:?}")));
        }
        let Some(dir) = self.root.dir(parent, false)? else {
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

enum Applied {
    Nothing,
    Entry(PathBuf),
    Dir(PathBuf, u32, u64),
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
        let fd = rustix::fs::openat(
            CWD,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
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
            .dir(parent, false)?
            .with_context(|| format!("{} does not exist", path.display()))?;
        let fd = rustix::fs::openat(
            &dir,
            name.as_os_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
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
        let dir = self
            .dir(parent, true)?
            .context("parent directory vanished")?;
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
        self.dir(&parts, true)?.context("directory vanished")?;
        Ok(())
    }

    /// The directory at `parts` beneath the root, creating missing ones
    /// (0755) when `create`; `None` when one is missing and not `create`.
    /// Symlinks resolve as they would with this root as `/`: absolute
    /// targets restart at the root and `..` stops there (unless confined,
    /// where both are errors).
    fn dir(&self, parts: &[OsString], create: bool) -> Result<Option<OwnedFd>> {
        let mut stack = vec![rustix::fs::openat(
            &self.fd,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?];
        let mut pending: VecDeque<OsString> = parts.iter().cloned().collect();
        let mut hops = 0;
        while let Some(name) = pending.pop_front() {
            if name.is_empty() || name == "." {
                continue;
            }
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
                    match rustix::fs::mkdirat(top, name.as_os_str(), Mode::from_raw_mode(0o755)) {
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
            let next = rustix::fs::openat(
                top,
                name.as_os_str(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            stack.push(next);
        }
        Ok(stack.pop())
    }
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
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )?;
    Ok(File::from(fd))
}

/// Remove `name` from `dir`; a directory is emptied through fds opened with
/// `O_NOFOLLOW`, so nothing outside it is touched.
fn remove_entry(dir: BorrowedFd<'_>, name: &OsStr) -> Result<()> {
    match kind_at(dir, name)? {
        None => Ok(()),
        Some(FileType::Directory) => {
            let child = rustix::fs::openat(
                dir,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            let _ = rustix::fs::fchmod(&child, Mode::from_raw_mode(0o700));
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
            let sub = rustix::fs::openat(
                dir,
                name.as_os_str(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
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
