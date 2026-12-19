// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5

//! A ZIP or `.zip.age` saved as numbered volumes: `NAME.001`, `NAME.002`, …
//! Every volume except the last holds exactly `size` bytes. Joined in order,
//! the volumes are the ordinary archive, which 7-Zip also opens from `.001`.
//! The ZIP and age writers see one seekable stream of size-limited files.
use anyhow::{Context, Result, ensure};
use std::{
    cell::{Cell, RefCell},
    ffi::OsString,
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

/// `base` plus a three-digit (or longer) volume number starting at `.001`.
pub fn part_path(base: &Path, index: usize) -> PathBuf {
    let mut name = base.as_os_str().to_owned();
    name.push(format!(".{:03}", index + 1));
    PathBuf::from(name)
}

/// The first volume is always `.001`, even when there are 1,000 or more.
fn first_volume_base(path: &Path) -> Option<PathBuf> {
    (path.extension()? == "001").then(|| path.with_extension(""))
}

/// Look at all numbered siblings, including files beyond a gap. Use the same
/// case-insensitive name check when reserving output and validating input.
fn for_each_volume(base: &Path, mut visit: impl FnMut(&Path, &str) -> Result<()>) -> Result<()> {
    let name = base
        .file_name()
        .context("Expected a ZIP filename")?
        .to_string_lossy()
        .to_lowercase();
    let parent = base
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let entries = match fs::read_dir(parent) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).context("Checking ZIP volume names"),
    };
    for entry in entries {
        let entry = entry?;
        let other = entry.file_name().to_string_lossy().to_lowercase();
        if let Some(number) = other
            .strip_prefix(&name)
            .and_then(|rest| rest.strip_prefix('.'))
            && !number.is_empty()
            && number.bytes().all(|b| b.is_ascii_digit())
        {
            visit(&entry.path(), number)?;
        }
    }
    Ok(())
}

/// Refuse an output whose name, or any `NAME.<digits>` volume, already exists.
/// A partial set from an earlier run must not mix with a new one.
pub fn check_destination(base: &Path) -> Result<()> {
    super::check_destination(base)?;
    for_each_volume(base, |path, _| {
        anyhow::bail!("ZIP volume already exists: {}", path.display())
    })
}

fn volume_count(base: &Path) -> Result<usize> {
    let mut numbers = Vec::new();
    for_each_volume(base, |path, number| {
        let n = number
            .parse::<usize>()
            .context("Invalid ZIP volume number")?;
        ensure!(
            n > 0 && number == format!("{n:03}"),
            "Invalid ZIP volume name: {}",
            path.display()
        );
        numbers.push(n);
        Ok(())
    })?;
    ensure!(
        !numbers.is_empty(),
        "Missing ZIP volume {}",
        part_path(base, 0).display()
    );
    numbers.sort_unstable();
    for (index, &n) in numbers.iter().enumerate() {
        ensure!(
            n > index,
            "Duplicate ZIP volume {}",
            part_path(base, n - 1).display()
        );
        ensure!(
            n == index + 1,
            "Missing ZIP volume {} before {}",
            part_path(base, index).display(),
            part_path(base, n - 1).display()
        );
    }
    Ok(numbers.len())
}

// Keep just the current volume open. Even a collection with thousands of parts
// consumes a bounded number of file handles, including during readback.
// ZipWriter::get_ref only gives us a shared reference when aborting a member.
pub struct Parts {
    base: PathBuf,
    size: u64,
    writable: bool,
    current: RefCell<(usize, File)>,
    count: Cell<usize>,
    pos: u64,
    len: Cell<u64>,
    // Drop the open file before removing a temporary encrypted member.
    scratch: Option<tempfile::TempDir>,
}

fn create_part(path: &Path) -> io::Result<File> {
    let mut options = File::options();
    options.create_new(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Reopening a part must never follow a replacement symlink.
fn open_part(path: &Path, write: bool, expected: u64) -> io::Result<File> {
    let mut options = File::options();
    options.read(true).write(write);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes()
            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
            != 0
        {
            return Err(io::Error::other("Unexpected reparse point in ZIP volumes"));
        }
    }
    if !meta.is_file() {
        return Err(io::Error::other("Expected a regular ZIP volume file"));
    }
    if meta.len() != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("ZIP volume size changed: {}", path.display()),
        ));
    }
    Ok(file)
}

impl Parts {
    /// Start a new set with an empty first volume.
    pub fn create(base: &Path, size: u64) -> Result<Self> {
        ensure!(size > 0, "ZIP volume size must be positive");
        let first = create_part(&part_path(base, 0))
            .with_context(|| format!("Creating {}", part_path(base, 0).display()))?;
        Ok(Self {
            base: base.to_owned(),
            size,
            writable: true,
            current: RefCell::new((0, first)),
            count: Cell::new(1),
            pos: 0,
            len: Cell::new(0),
            scratch: None,
        })
    }

    pub fn temporary(parent: &Path, size: u64) -> Result<Self> {
        let scratch = tempfile::Builder::new()
            .prefix("member-")
            .tempdir_in(parent)?;
        let mut parts = Self::create(&scratch.path().join("member.age"), size)?;
        parts.scratch = Some(scratch);
        Ok(parts)
    }

    /// Reopen a complete set written with the same volume size.
    pub fn open(base: &Path, size: u64, write: bool) -> Result<Self> {
        ensure!(size > 0, "ZIP volume size must be positive");
        let count = volume_count(base)?;
        let mut len = 0u64;
        for index in 0..count {
            let path = part_path(base, index);
            let meta = path
                .symlink_metadata()
                .with_context(|| format!("Checking {}", path.display()))?;
            ensure!(
                meta.is_file(),
                "Expected a ZIP volume file: {}",
                path.display()
            );
            let part = meta.len();
            ensure!(
                part > 0 && part <= size && (part == size || index + 1 == count),
                "ZIP volumes have inconsistent sizes: {}",
                path.display()
            );
            len = len
                .checked_add(part)
                .context("ZIP volume set is too large")?;
        }
        let first = open_part(&part_path(base, 0), write, size.min(len))?;
        Ok(Self {
            base: base.to_owned(),
            size,
            writable: write,
            current: RefCell::new((0, first)),
            count: Cell::new(count),
            pos: 0,
            len: Cell::new(len),
            scratch: None,
        })
    }

    pub fn paths(&self) -> Vec<PathBuf> {
        (0..self.count.get())
            .map(|i| part_path(&self.base, i))
            .collect()
    }

    pub fn len(&self) -> u64 {
        self.len.get()
    }

    pub fn position(&self) -> u64 {
        self.pos
    }

    fn part(&self, index: usize) -> io::Result<std::cell::RefMut<'_, File>> {
        let mut current = self.current.borrow_mut();
        if current.0 != index {
            let path = part_path(&self.base, index);
            let expected = (self.len() - index as u64 * self.size).min(self.size);
            let file = open_part(&path, self.writable, expected).map_err(|e| {
                io::Error::new(e.kind(), format!("Opening {}: {e}", path.display()))
            })?;
            *current = (index, file);
        }
        Ok(std::cell::RefMut::map(current, |(_, file)| file))
    }

    fn append_part(&self) -> io::Result<()> {
        let index = self.count.get();
        let count = index
            .checked_add(1)
            .ok_or_else(|| io::Error::other("Too many ZIP volumes"))?;
        let file = create_part(&part_path(&self.base, index))?;
        *self.current.borrow_mut() = (index, file);
        self.count.set(count);
        Ok(())
    }

    pub fn sync_all(&self) -> io::Result<()> {
        for index in 0..self.count.get() {
            self.part(index)?.sync_all()?;
        }
        Ok(())
    }

    /// Only the tail changes. Never resize all preceding volumes on append.
    pub fn set_len(&self, len: u64) -> io::Result<()> {
        if !self.writable {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let count = usize::try_from(len.div_ceil(self.size).max(1))
            .map_err(|_| io::Error::other("Too many ZIP volumes"))?;
        if count < self.count.get() {
            // Close the current handle before deleting any volumes.
            drop(self.part(count - 1)?);
            while self.count.get() > count {
                let index = self.count.get() - 1;
                fs::remove_file(part_path(&self.base, index))?;
                self.count.set(index);
                self.len.set(index as u64 * self.size);
            }
        }
        while self.count.get() < count {
            let end = self.count.get() as u64 * self.size;
            if self.len() < end {
                self.part(self.count.get() - 1)?.set_len(self.size)?;
                self.len.set(end);
            }
            self.append_part()?;
        }
        if self.len() != len {
            self.part(count - 1)?
                .set_len(len - (count as u64 - 1) * self.size)?;
            self.len.set(len);
        }
        Ok(())
    }
}

impl Read for Parts {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let (pos, len) = (self.pos, self.len());
        if buf.is_empty() || pos >= len {
            return Ok(0);
        }
        let offset = pos % self.size;
        let want = (buf.len() as u64).min(self.size - offset).min(len - pos) as usize;
        let mut file = self.part((pos / self.size) as usize)?;
        file.seek(SeekFrom::Start(offset))?;
        let n = file.read(&mut buf[..want])?;
        drop(file);
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "ZIP volume truncated while reading",
            ));
        }
        self.pos += n as u64;
        Ok(n)
    }
}

impl Parts {
    fn write_once(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.writable {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let pos = self.pos;
        pos.checked_add(buf.len() as u64)
            .ok_or_else(|| io::Error::other("ZIP volume set is too large"))?;
        if pos > self.len() {
            self.set_len(pos)?;
        }
        let index = (pos / self.size) as usize;
        if index == self.count.get() {
            self.append_part()?;
        }
        let offset = pos % self.size;
        let want = (buf.len() as u64).min(self.size - offset) as usize;
        let mut file = self.part(index)?;
        file.seek(SeekFrom::Start(offset))?;
        let n = file.write(&buf[..want])?;
        drop(file);
        self.pos += n as u64;
        self.len.set(self.len().max(self.pos));
        Ok(n)
    }
}

impl Write for Parts {
    // Continue across volume boundaries. Some writers, such as age's header
    // writer, treat a short write as an error rather than retrying.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut written = 0;
        while written < buf.len() {
            match self.write_once(&buf[written..]) {
                Ok(0) => break,
                Ok(n) => written += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if written == 0 => return Err(e),
                Err(_) => break,
            }
        }
        Ok(written)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.current.get_mut().1.flush()
    }
}

impl Seek for Parts {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let target = match pos {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(n) => self.len.get().checked_add_signed(n),
            SeekFrom::Current(n) => self.pos.checked_add_signed(n),
        };
        let target = target.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "Invalid ZIP volume seek")
        })?;
        self.pos = target;
        Ok(target)
    }
}

/// Infer the volume size from the exact first file selected by the analyst.
pub fn open_existing(first: &Path) -> Result<Parts> {
    let base = first_volume_base(first).context("Select the first ZIP volume ending in .001")?;
    let size = first
        .symlink_metadata()
        .with_context(|| format!("Checking {}", first.display()))?
        .len();
    Parts::open(&base, size, false)
}

/// Move staged volumes to `NAME.001`, `NAME.002`, … without replacing anything.
pub fn publish(staged: &[PathBuf], output: &Path) -> Result<Vec<PathBuf>> {
    check_destination(output)?;
    let mut published = Vec::with_capacity(staged.len());
    for (index, from) in staged.iter().enumerate() {
        let to = part_path(output, index);
        crate::collect::commit_payload(from, &to).with_context(|| {
            format!(
                "Publishing {} (published so far: {})",
                to.display(),
                published.len()
            )
        })?;
        published.push(to);
    }
    Ok(published)
}

/// The display name for a published set, such as `case.zip.001 … case.zip.004`.
pub fn describe(paths: &[PathBuf]) -> OsString {
    let mut text = paths
        .first()
        .map(|p| p.as_os_str().to_owned())
        .unwrap_or_default();
    if let Some(last) = paths.get(1..).and_then(<[_]>::last) {
        text.push(" … ");
        text.push(last.file_name().unwrap_or_default());
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volumes_behave_like_one_seekable_file_and_truncate_cleanly() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let base = dir.path().join("case.zip");
        let mut parts = Parts::create(&base, 4)?;
        parts.write_all(b"0123456789")?;
        assert_eq!(parts.len(), 10);
        assert_eq!(parts.paths().len(), 3);
        for (i, expected) in [&b"0123"[..], b"4567", b"89"].iter().enumerate() {
            assert_eq!(fs::read(part_path(&base, i))?, *expected);
        }
        // Overwrite across a boundary, then read everything back.
        parts.seek(SeekFrom::Start(3))?;
        parts.write_all(b"ab")?;
        let mut all = Vec::new();
        parts.seek(SeekFrom::Start(0))?;
        parts.read_to_end(&mut all)?;
        assert_eq!(all, b"012ab56789");
        parts.seek(SeekFrom::End(-2))?;
        let mut tail = String::new();
        parts.read_to_string(&mut tail)?;
        assert_eq!(tail, "89");
        // Truncating to a boundary removes the empty volume.
        parts.set_len(8)?;
        assert!(!part_path(&base, 2).exists());
        parts.seek(SeekFrom::End(0))?;
        parts.write_all(b"XYZ")?;
        parts.sync_all()?;
        drop(parts);
        let mut reopened = Parts::open(&base, 4, false)?;
        let mut all = Vec::new();
        reopened.read_to_end(&mut all)?;
        assert_eq!(all, b"012ab567XYZ");
        let mut stream = open_existing(&part_path(&base, 0))?;
        assert_eq!((stream.paths().len(), stream.len()), (3, 11));
        let mut joined = Vec::new();
        stream.read_to_end(&mut joined)?;
        assert_eq!(joined, all);
        Ok(())
    }

    #[test]
    fn a_split_archive_can_grow_after_seek_and_shrink_to_zero() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let base = dir.path().join("evidence.zip");
        let mut parts = Parts::create(&base, 4)?;
        parts.write_all(b"abc")?;
        parts.seek(SeekFrom::Start(11))?;
        parts.write_all(b"de")?;
        parts.rewind()?;
        let mut bytes = Vec::new();
        parts.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"abc\0\0\0\0\0\0\0\0de");
        parts.set_len(0)?;
        assert_eq!(parts.paths(), [part_path(&base, 0)]);
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        parts.rewind()?;
        parts.write_all(b"done")?;
        drop(parts);
        let mut read = open_existing(&part_path(&base, 0))?;
        assert!(read.set_len(0).is_err());
        assert!(read.write_all(b"edit").is_err());
        assert_eq!(fs::read(part_path(&base, 0))?, b"done");
        Ok(())
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn many_volumes_use_a_bounded_number_of_file_handles() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        let base = root.join("many.zip");
        let open_files = || -> io::Result<usize> {
            Ok(fs::read_dir("/proc/self/fd")?
                .flatten()
                .filter_map(|entry| fs::read_link(entry.path()).ok())
                .filter(|path| path.starts_with(&root))
                .count())
        };
        // Also exercise numeric ordering through the .999 -> .1000 boundary.
        let data = (0..1003u32).flat_map(u32::to_le_bytes).collect::<Vec<_>>();
        let mut output = Parts::create(&base, 4)?;
        output.write_all(&data)?;
        assert_eq!(open_files()?, 1);
        drop(output);
        let mut input = open_existing(&part_path(&base, 0))?;
        assert_eq!(open_files()?, 1);
        let mut joined = Vec::new();
        input.read_to_end(&mut joined)?;
        assert_eq!(open_files()?, 1);
        assert_eq!(joined, data);
        Ok(())
    }

    #[test]
    fn all_numbered_siblings_are_checked_before_readback_or_publication() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let base = dir.path().join("日本語.zip.age");
        let first = part_path(&base, 0);
        fs::write(&first, b"1234")?;
        for other in [
            "日本語.zip.age.004",
            "日本語.zip.age.1000",
            "日本語.zip.age.0001",
            "日本語.zip.age.000",
        ] {
            let extra = dir.path().join(other);
            fs::write(&extra, b"1234")?;
            assert!(open_existing(&first).is_err(), "{other}");
            assert!(Parts::open(&base, 4, true).is_err(), "{other}");
            fs::remove_file(extra)?;
        }
        // Unrelated names have no effect.
        fs::write(dir.path().join("日本語.zip.age.001.sha256"), b"checksum")?;
        fs::write(dir.path().join("日本語.zip.age-b.004"), b"other")?;
        assert_eq!(open_existing(&first)?.len(), 4);
        fs::write(part_path(&base, 1), b"")?;
        assert!(open_existing(&first).is_err());
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn reopening_does_not_follow_a_replaced_volume() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let base = dir.path().join("case.zip");
        let other = dir.path().join("other");
        fs::write(&other, b"safe")?;
        let mut output = Parts::create(&base, 4)?;
        output.write_all(b"01234567")?;
        let first = part_path(&base, 0);
        fs::remove_file(&first)?;
        std::os::unix::fs::symlink(&other, &first)?;
        output.rewind()?;
        assert!(output.write_all(b"oops").is_err());
        assert_eq!(fs::read(other)?, b"safe");
        Ok(())
    }

    #[test]
    fn volume_sets_refuse_mixing_gaps_and_existing_names() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let base = dir.path().join("case.zip");
        assert_eq!(first_volume_base(&part_path(&base, 0)), Some(base.clone()));
        assert_eq!(first_volume_base(&part_path(&base, 1)), None);
        assert_eq!(part_path(&base, 999).extension().unwrap(), "1000");
        fs::write(part_path(&base, 0), b"1234")?;
        fs::write(part_path(&base, 1), b"12")?;
        fs::write(part_path(&base, 3), b"12")?;
        assert!(open_existing(&part_path(&base, 0)).is_err());
        fs::remove_file(part_path(&base, 3))?;
        assert!(open_existing(&part_path(&base, 0)).is_ok());
        fs::write(part_path(&base, 2), b"123")?;
        assert!(open_existing(&part_path(&base, 0)).is_err());
        // Any existing volume, even with another case, blocks a new set.
        assert!(check_destination(&base).is_err());
        assert!(check_destination(&dir.path().join("CASE.ZIP")).is_err());
        assert!(check_destination(&dir.path().join("other.zip")).is_ok());
        let staged = dir.path().join("stage");
        let mut parts = Parts::create(&staged, 2)?;
        parts.write_all(b"abcde")?;
        let paths = parts.paths();
        drop(parts);
        assert!(publish(&paths, &base).is_err());
        let published = publish(&paths, &dir.path().join("new.zip"))?;
        assert_eq!(published.len(), 3);
        assert_eq!(fs::read(&published[2])?, b"e");
        Ok(())
    }
}
