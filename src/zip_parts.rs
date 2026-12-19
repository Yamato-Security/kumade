// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5

//! A ZIP or `.zip.age` saved as numbered volumes: `NAME.001`, `NAME.002`, …
//! Every volume except the last holds exactly `size` bytes. Joined in order,
//! the volumes are the ordinary archive, which 7-Zip also opens from `.001`.
//! The ZIP and age writers see one seekable file, so no single file on the
//! destination ever exceeds the volume size, not even during collection.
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

/// The base name when `path` names the first volume (`.001`).
pub fn first_volume_base(path: &Path) -> Option<PathBuf> {
    let ext = path.extension()?.to_str()?;
    (ext.len() >= 3 && ext.bytes().all(|b| b.is_ascii_digit()) && ext.parse() == Ok(1u64))
        .then(|| path.with_extension(""))
}

/// Refuse an output whose name, or any `NAME.<digits>` volume, already exists.
/// A partial set from an earlier run must not mix with a new one.
pub fn check_destination(base: &Path) -> Result<()> {
    if base.symlink_metadata().is_ok() {
        anyhow::bail!("ZIP destination already exists: {}", base.display());
    }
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
            anyhow::bail!("ZIP volume already exists: {}", entry.path().display());
        }
    }
    Ok(())
}

// Kumade truncates the archive through ZipWriter::get_ref after discarding a
// member, so truncation works through a shared reference.
pub struct Parts {
    base: PathBuf,
    size: u64,
    files: RefCell<Vec<File>>,
    pos: Cell<u64>,
    len: Cell<u64>,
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

impl Parts {
    /// Start a new set with an empty first volume.
    pub fn create(base: &Path, size: u64) -> Result<Self> {
        ensure!(size > 0, "ZIP volume size must be positive");
        let first = create_part(&part_path(base, 0))
            .with_context(|| format!("Creating {}", part_path(base, 0).display()))?;
        Ok(Self {
            base: base.to_owned(),
            size,
            files: RefCell::new(vec![first]),
            pos: Cell::new(0),
            len: Cell::new(0),
        })
    }

    /// Reopen a complete set written with the same volume size.
    pub fn open(base: &Path, size: u64, write: bool) -> Result<Self> {
        ensure!(size > 0, "ZIP volume size must be positive");
        let mut files = Vec::new();
        let mut len = 0u64;
        loop {
            let path = part_path(base, files.len());
            let file = match File::options().read(true).write(write).open(&path) {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::NotFound && !files.is_empty() => break,
                Err(e) => return Err(e).with_context(|| format!("Opening {}", path.display())),
            };
            let part = file.metadata()?.len();
            ensure!(part <= size, "ZIP volume is too large: {}", path.display());
            if let Some(previous) = files.len().checked_sub(1) {
                ensure!(
                    len == size * (previous as u64 + 1),
                    "ZIP volume is incomplete: {}",
                    part_path(base, previous).display()
                );
            }
            len += part;
            files.push(file);
        }
        Ok(Self {
            base: base.to_owned(),
            size,
            files: RefCell::new(files),
            pos: Cell::new(0),
            len: Cell::new(len),
        })
    }

    pub fn paths(&self) -> Vec<PathBuf> {
        (0..self.files.borrow().len())
            .map(|i| part_path(&self.base, i))
            .collect()
    }

    pub fn len(&self) -> u64 {
        self.len.get()
    }

    pub fn position(&self) -> u64 {
        self.pos.get()
    }

    pub fn sync_all(&self) -> io::Result<()> {
        self.files.borrow().iter().try_for_each(File::sync_all)
    }

    /// Truncate or extend. Volumes past the new end are removed, so a shorter
    /// archive never leaves a stale volume behind.
    pub fn set_len(&self, len: u64) -> io::Result<()> {
        let mut files = self.files.borrow_mut();
        let count = (len.div_ceil(self.size) as usize).max(1);
        while files.len() > count {
            let index = files.len() - 1;
            drop(files.pop());
            fs::remove_file(part_path(&self.base, index))?;
        }
        while files.len() < count {
            let index = files.len();
            files.push(create_part(&part_path(&self.base, index))?);
        }
        for file in &files[..count - 1] {
            file.set_len(self.size)?;
        }
        files[count - 1].set_len(len - (count as u64 - 1) * self.size)?;
        self.len.set(len);
        Ok(())
    }

    fn locate(&self) -> (usize, u64) {
        let pos = self.pos.get();
        ((pos / self.size) as usize, pos % self.size)
    }
}

impl Read for Parts {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let (pos, len) = (self.pos.get(), self.len.get());
        if buf.is_empty() || pos >= len {
            return Ok(0);
        }
        let (index, offset) = self.locate();
        let want = (buf.len() as u64).min(self.size - offset).min(len - pos) as usize;
        let mut files = self.files.borrow_mut();
        let file = &mut files[index];
        file.seek(SeekFrom::Start(offset))?;
        let n = file.read(&mut buf[..want])?;
        self.pos.set(pos + n as u64);
        Ok(n)
    }
}

impl Parts {
    /// Write within the volume that holds the current position.
    fn write_once(&mut self, buf: &[u8]) -> io::Result<usize> {
        let (index, offset) = self.locate();
        if index >= self.files.borrow().len() {
            // The position is at or past the end. Fill the earlier volumes,
            // then open the one that holds this position.
            self.set_len(index as u64 * self.size)?;
            self.files
                .borrow_mut()
                .push(create_part(&part_path(&self.base, index))?);
        }
        let want = (buf.len() as u64).min(self.size - offset) as usize;
        let mut files = self.files.borrow_mut();
        let file = &mut files[index];
        file.seek(SeekFrom::Start(offset))?;
        let n = file.write(&buf[..want])?;
        let pos = self.pos.get() + n as u64;
        self.pos.set(pos);
        self.len.set(self.len.get().max(pos));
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
        self.files
            .borrow_mut()
            .iter_mut()
            .try_for_each(Write::flush)
    }
}

impl Seek for Parts {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let target = match pos {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(n) => self.len.get().checked_add_signed(n),
            SeekFrom::Current(n) => self.pos.get().checked_add_signed(n),
        };
        let target = target.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "Invalid ZIP volume seek")
        })?;
        self.pos.set(target);
        Ok(target)
    }
}

/// An existing volume set for reading, in order. Later volumes must exist
/// without gaps, and every volume except the last must have the same size.
pub fn open_existing(first: &Path) -> Result<(Vec<PathBuf>, u64)> {
    let base = first_volume_base(first).context("Expected the .001 volume")?;
    let mut paths = Vec::new();
    let mut sizes = Vec::new();
    loop {
        let path = part_path(&base, paths.len());
        match fs::metadata(&path) {
            Ok(meta) if meta.is_file() => {
                sizes.push(meta.len());
                paths.push(path);
            }
            Ok(_) => anyhow::bail!("Expected a file: {}", path.display()),
            Err(e) if e.kind() == io::ErrorKind::NotFound && !paths.is_empty() => break,
            Err(e) => return Err(e).with_context(|| format!("Opening {}", path.display())),
        }
    }
    let gap = part_path(&base, paths.len() + 1);
    ensure!(
        !gap.exists(),
        "Missing ZIP volume {} before {}",
        part_path(&base, paths.len()).display(),
        gap.display()
    );
    if let Some((last, rest)) = sizes.split_last()
        && let Some(&size) = rest.first()
    {
        ensure!(
            rest.iter().all(|&s| s == size) && *last <= size && *last > 0,
            "ZIP volumes have inconsistent sizes. Check that every volume belongs to the same archive"
        );
    }
    Ok((paths, sizes.iter().sum()))
}

/// Read a volume set from `.001` onward as one stream.
pub fn chained_reader(paths: &[PathBuf]) -> Result<Box<dyn Read>> {
    let mut reader: Box<dyn Read> = Box::new(io::empty());
    for path in paths {
        let file = File::open(path).with_context(|| format!("Opening {}", path.display()))?;
        reader = Box::new(reader.chain(file));
    }
    Ok(reader)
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
        let (paths, total) = open_existing(&part_path(&base, 0))?;
        assert_eq!((paths.len(), total), (3, 11));
        let mut joined = Vec::new();
        chained_reader(&paths)?.read_to_end(&mut joined)?;
        assert_eq!(joined, all);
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
