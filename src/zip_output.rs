// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5
//
// Unless explicitly acquired and licensed from Licensor under another license, the contents of this
// file are subject to the Reciprocal Public License ("RPL") Version 1.5, or subsequent versions as
// allowed by the RPL, and You may not copy or use this file in either source code or executable
// form, except in compliance with the terms and conditions of the RPL.
//
// All software distributed under the RPL is provided strictly on an "AS IS" basis, WITHOUT WARRANTY
// OF ANY KIND, EITHER EXPRESS OR IMPLIED, AND LICENSOR HEREBY DISCLAIMS ALL SUCH WARRANTIES,
// INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR
// PURPOSE, QUIET ENJOYMENT, OR NON-INFRINGEMENT. See the RPL for specific language governing rights
// and limitations under the RPL.

#[path = "image_zip.rs"]
pub mod image;
#[path = "zip_parts.rs"]
pub(crate) mod parts;

pub use crate::zip_encryption::{Recipient, create_encryption_keys, decrypt};
use crate::{
    collect::{self, Options, hash_reader},
    model::{Plan, PlannedFile, Record, Source, Summary, hex, utc_now},
    paths, platform,
    raw::RawVolume,
    ui,
    zip_encryption::Readback,
};
use anyhow::{Context, Result, ensure};
use chrono::{Datelike, Timelike};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{self, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};
use zip::{CompressionMethod, ZipArchive, ZipWriter, write::SimpleFileOptions};

/// A staged archive: one file, or numbered volumes of at most `split` bytes.
pub(crate) enum Output {
    File(File),
    Parts(parts::Parts),
}

impl Output {
    pub(crate) fn create(path: &Path, split: Option<u64>) -> Result<Self> {
        if let Some(size) = split {
            return Ok(Self::Parts(parts::Parts::create(path, size)?));
        }
        let mut create = File::options();
        create.create_new(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            create.mode(0o600);
        }
        Ok(Self::File(create.open(path)?))
    }

    pub(crate) fn open(path: &Path, split: Option<u64>, write: bool) -> Result<Self> {
        Ok(match split {
            Some(size) => Self::Parts(parts::Parts::open(path, size, write)?),
            None => Self::File(File::options().read(true).write(write).open(path)?),
        })
    }

    /// The staged files, in order.
    pub(crate) fn staged(path: &Path, split: Option<u64>) -> Result<Vec<PathBuf>> {
        Ok(match split {
            Some(size) => parts::Parts::open(path, size, false)?.paths(),
            None => vec![path.to_owned()],
        })
    }

    fn sync_all(&self) -> io::Result<()> {
        match self {
            Self::File(file) => file.sync_all(),
            Self::Parts(parts) => parts.sync_all(),
        }
    }

    fn len(&self) -> io::Result<u64> {
        match self {
            Self::File(file) => Ok(file.metadata()?.len()),
            Self::Parts(parts) => Ok(parts.len()),
        }
    }

    /// Truncate at the writer's current position.
    fn truncate_here(&self) -> io::Result<()> {
        match self {
            Self::File(file) => {
                let mut handle = file;
                file.set_len(handle.stream_position()?)
            }
            Self::Parts(parts) => parts.set_len(parts.position()),
        }
    }
}

impl Read for Output {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::File(file) => file.read(buf),
            Self::Parts(parts) => parts.read(buf),
        }
    }
}

impl Write for Output {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::File(file) => file.write(buf),
            Self::Parts(parts) => parts.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::File(file) => file.flush(),
            Self::Parts(parts) => parts.flush(),
        }
    }
}

impl Seek for Output {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        match self {
            Self::File(file) => file.seek(pos),
            Self::Parts(parts) => parts.seek(pos),
        }
    }
}

/// Publish a staged archive without replacing anything. Returns the final files.
pub(crate) fn publish(staged: &Path, output: &Path, split: Option<u64>) -> Result<Vec<PathBuf>> {
    if split.is_some() {
        return parts::publish(&Output::staged(staged, split)?, output);
    }
    // Same-filesystem, no-replace publication, including a racing collector.
    let mut temp = tempfile::TempPath::try_from_path(staged)?;
    temp.disable_cleanup(true);
    temp.persist_noclobber(output)?;
    Ok(vec![output.to_owned()])
}

/// Print where the archive went: `case.zip` or `case.zip.001 … case.zip.004`.
pub(crate) fn report_saved(
    files: &[PathBuf],
    options: &Options,
    source_used: Option<u64>,
) -> Result<()> {
    let name = parts::describe(files);
    let mut bytes = 0u64;
    if !options.quiet || options.html_summary.is_some() {
        for file in files {
            bytes += fs::metadata(file)?.len();
        }
    }
    if let Some(report) = &options.html_summary {
        report.saved(&name.to_string_lossy(), Some(files.len() as u64), bytes);
    }
    if options.quiet {
        ui::field("ZIP saved", name.to_string_lossy());
        return Ok(());
    }
    let count = if files.len() == 1 {
        "1 file".to_owned()
    } else {
        format!("{} files", ui::count(files.len() as u64))
    };
    ui::field(
        "Results saved",
        format!(
            "{} ( {count} / {} )",
            name.to_string_lossy(),
            crate::collect::human_bytes(bytes)
        ),
    );
    crate::reduction::print(source_used, bytes);
    Ok(())
}

/// Refuse an existing archive, or with `split`, any of its numbered volumes.
pub fn check_output(output: &Path, split: Option<u64>) -> Result<()> {
    match split {
        Some(_) => parts::check_destination(output),
        None => check_destination(output),
    }
}

// Check the reserve against compressed output, including the central directory.
struct DiskFile {
    file: Output,
    parent: PathBuf,
    reserve: u64,
    allowance: u64,
}
impl Write for DiskFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.allowance < buf.len() as u64 {
            self.allowance = fs2::available_space(&self.parent)?.saturating_sub(self.reserve);
            if self.allowance < buf.len() as u64 {
                return Err(io::Error::other(
                    "ZIP destination free-space reserve reached",
                ));
            }
            self.allowance = self.allowance.min(8 * 1024 * 1024);
        }
        let n = self.file.write(buf)?;
        self.allowance = self.allowance.saturating_sub(n as u64);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}
impl Seek for DiskFile {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.file.seek(pos)
    }
}
impl Read for DiskFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read(buf)
    }
}

struct HashWriter<'a> {
    zip: &'a mut dyn Write,
    digest: Sha256,
    bytes: u64,
    write_failed: bool,
}
impl Write for HashWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self
            .zip
            .write(buf)
            .inspect_err(|_| self.write_failed = true)?;
        self.bytes += n as u64;
        self.digest.update(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.zip.flush().inspect_err(|_| self.write_failed = true)
    }
}

fn member_options(modified: Option<&str>, large: bool) -> SimpleFileOptions {
    let mut options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .large_file(large);
    if let Some(t) = modified.and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok()) {
        let t = t.to_utc();
        if (1980..=2107).contains(&t.year())
            && let Ok(time) = zip::DateTime::from_date_and_time(
                t.year() as u16,
                t.month() as u8,
                t.day() as u8,
                t.hour() as u8,
                t.minute() as u8,
                t.second() as u8,
            )
        {
            options = options.last_modified_time(time);
        }
    }
    options
}

fn partial_path(relative: &str, id: &str) -> String {
    let partial = format!("{relative}.{}.partial", paths::encode_component(id));
    if partial.rsplit('/').next().unwrap_or_default().len() > 255 {
        // Leave a portable, extractable leaf even for a long original filename.
        return format!(
            "_KumadePartial/{}.partial",
            crate::model::sha256(id.as_bytes())
        );
    }
    partial
}

fn discard_last_member(zip: &mut ZipWriter<DiskFile>) -> Result<()> {
    // Kumade writes distinct members sequentially. abort_file rewinds the writer,
    // but leaves the old member and any previous central directory on disk.
    // A shorter replacement would leave padding visible to streaming readers.
    zip.abort_file()?;
    zip.get_ref()
        .context("ZIP writer closed")?
        .file
        .truncate_here()?;
    Ok(())
}

/// A ZIP local header precedes the compressed bytes. On a short read, save
/// just that last compressed member in the destination workspace, then replace
/// its header and data. Both sequential and central-directory readers will see
/// the partial name. The source may already have changed or disappeared.
fn preserve_partial(
    mut zip: ZipWriter<DiskFile>,
    original: &str,
    partial: &str,
    split: Option<u64>,
) -> Result<ZipWriter<DiskFile>> {
    let disk = zip.get_ref().context("ZIP writer closed")?;
    let scratch = disk.parent.join("captured-prefix.zip");
    let saved = DiskFile {
        file: Output::create(&scratch, split)?,
        parent: disk.parent.clone(),
        reserve: disk.reserve,
        allowance: 0,
    };
    let mut saved = ZipWriter::new(saved);
    let mut original_archive = zip.finish_into_readable()?;
    let last = original_archive
        .len()
        .checked_sub(1)
        .context("Missing incomplete ZIP member")?;
    let member = original_archive.by_index(last)?;
    ensure!(
        member.name()? == original,
        "Expected incomplete member at the end of the ZIP"
    );
    saved.raw_copy_file_rename(member, partial)?;
    let mut saved = saved.finish_into_readable()?;
    // Keep the scratch archive on destination errors, alongside the checkpoint.
    let mut disk = original_archive.into_inner();
    disk.allowance = 0; // The scratch copy just consumed destination space.
    zip = ZipWriter::new_append(disk)?;
    discard_last_member(&mut zip)?;
    zip.raw_copy_file(saved.by_index(0)?)?;
    // Delete only the files this writer created, after closing the handles.
    let paths = match saved.into_inner().file {
        Output::File(_) => vec![scratch],
        Output::Parts(parts) => parts.paths(),
    };
    for path in paths {
        fs::remove_file(path)?;
    }
    Ok(zip)
}

// age is a forward-only authenticated writer. A ZIP local header must already
// have the final name when we write it, including for an interrupted read.
// Stage one compressed member at a time. Small members stay in memory, and
// only encrypted bytes can spill to a temporary file on the destination.
const MEMORY_LIMIT: usize = 1024 * 1024;
type EncryptedFile = age::stream::StreamWriter<DiskFile>;
type StreamZip<W> = ZipWriter<zip::write::StreamWriter<W>>;
trait ReadSeek: Read + Seek {}
impl<R: Read + Seek> ReadSeek for R {}

struct MemberBuffer<'a> {
    memory: zeroize::Zeroizing<Vec<u8>>,
    spill: Option<(EncryptedFile, Readback)>,
    parent: &'a Path,
    recipient: &'a Recipient,
    split: Option<u64>,
    reserve: u64,
}

impl MemberBuffer<'_> {
    fn open(self) -> Result<ZipArchive<Box<dyn ReadSeek>>> {
        let reader: Box<dyn ReadSeek> = match self.spill {
            Some((writer, readback)) => {
                let disk = writer.finish()?;
                // Budget for copying this compressed member into the final
                // stream before the temporary handle is closed.
                collect::check_destination_space(self.parent, disk.file.len()?, self.reserve)?;
                Box::new(readback.open(disk.file)?)
            }
            None => Box::new(io::Cursor::new(self.memory)),
        };
        Ok(ZipArchive::new(reader)?)
    }
}

impl Write for MemberBuffer<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some((writer, _)) = &mut self.spill {
            return writer.write(buf);
        }
        if buf.len() <= MEMORY_LIMIT - self.memory.len() {
            return self.memory.write(buf);
        }
        let disk = DiskFile {
            file: match self.split {
                Some(size) => Output::Parts(
                    parts::Parts::temporary(self.parent, size).map_err(io::Error::other)?,
                ),
                None => Output::File(tempfile::tempfile_in(self.parent)?),
            },
            parent: self.parent.to_owned(),
            reserve: self.reserve,
            allowance: 0,
        };
        let (mut writer, readback) = self.recipient.encrypt(disk).map_err(io::Error::other)?;
        writer.write_all(&self.memory)?;
        self.memory = Default::default();
        let (writer, _) = self.spill.insert((writer, readback));
        writer.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        if let Some((writer, _)) = &mut self.spill {
            writer.flush()?;
        }
        Ok(())
    }
}

type Digests = HashMap<String, (u64, String)>;
struct Encrypted {
    writer: StreamZip<EncryptedFile>,
    readback: Readback,
    checked: Digests,
}
impl Encrypted {
    // Raw copy writes known sizes up front. This avoids ambiguous ZIP64 data
    // descriptors for readers such as 7-Zip, without ever seeking backwards.
    fn append(
        &mut self,
        staged: StreamZip<MemberBuffer<'_>>,
        name: &str,
        size: u64,
        hash: &str,
    ) -> Result<(u64, String)> {
        let mut part = staged.finish()?.into_inner().open()?;
        ensure!(part.len() == 1, "Expected a single staged ZIP member");
        let digest = hash_reader(part.by_index(0)?)?;
        ensure!(
            digest.0 == size && digest.1 == hash,
            "Staged ZIP payload differs: {name}"
        );
        // Even for a partial read, the source is never opened a second time.
        self.writer
            .raw_copy_file_rename(part.by_index_raw(0)?, name)?;
        Ok(digest)
    }
}
enum Writer {
    Plain(Box<ZipWriter<DiskFile>>),
    Encrypted(Box<Encrypted>),
}

pub(crate) enum Payloads {
    Plain(ZipArchive<Output>),
    Checked(Digests),
}

pub(crate) struct Sink {
    path: PathBuf,
    run: String,
    writer: Mutex<Option<Writer>>,
    recipient: Option<Recipient>,
    split: Option<u64>,
    reserve: u64,
    pending: Mutex<BufWriter<File>>,
}
impl Sink {
    pub(crate) fn checkpoint(&self, row: &Record) -> Result<()> {
        let mut pending = self
            .pending
            .lock()
            .map_err(|_| anyhow::anyhow!("ZIP journal poisoned"))?;
        serde_json::to_writer(&mut *pending, row)?;
        pending.write_all(b"\n")?;
        pending.flush()?;
        pending.get_ref().sync_data()?;
        Ok(())
    }

    fn stage(&self, name: &str, options: SimpleFileOptions) -> Result<StreamZip<MemberBuffer<'_>>> {
        let buffer = MemberBuffer {
            memory: Default::default(),
            spill: None,
            parent: self.path.parent().context("Missing ZIP workspace")?,
            recipient: self.recipient.as_ref().context("Missing ZIP recipient")?,
            split: self.split,
            reserve: self.reserve,
        };
        let mut zip = ZipWriter::new_stream(buffer);
        zip.start_file(name, options)?;
        Ok(zip)
    }

    pub(crate) fn acquire(
        &self,
        mut row: Record,
        source: &Source,
        item: &PlannedFile,
        cache: &mut HashMap<PathBuf, RawVolume>,
        report: Option<&crate::html_summary::Report>,
    ) -> Record {
        let result = (|| -> Result<()> {
            let relative = crate::sftp::relative_payload(item)?;
            let mut lock = self
                .writer
                .lock()
                .map_err(|_| anyhow::anyhow!("ZIP writer poisoned"))?;
            // A destination failure invalidates the archive. A source failure can
            // still leave a useful prefix and must not discard other observations.
            let mut archive = lock
                .take()
                .context("ZIP writer stopped after an output error")?;
            let options = member_options(
                item.before.as_ref().and_then(|b| b.modified_ns.as_deref()),
                true,
            );
            let member_name = format!("{}/{relative}", self.run);
            let mut staged = None;
            let target: &mut dyn Write = match &mut archive {
                Writer::Plain(zip) => {
                    zip.start_file(&member_name, options)?;
                    zip
                }
                Writer::Encrypted(_) => staged.insert(self.stage(&member_name, options)?),
            };
            let mut writer = HashWriter {
                zip: target,
                digest: Sha256::new(),
                bytes: 0,
                write_failed: false,
            };
            let copied = crate::sigma_scan::report::copy(
                report,
                source,
                item,
                cache,
                cfg!(windows),
                &mut row,
                &mut writer,
                |_, _| Ok(()),
            );
            if writer.write_failed {
                return Err(copied
                    .err()
                    .unwrap_or_else(|| anyhow::anyhow!("Writing ZIP member failed")));
            }
            let size = writer.bytes;
            let hash = hex(&writer.digest.finalize());
            let relative = match copied {
                Ok((before, after)) => {
                    row.status = "Acquired".into();
                    collect::note_source_version(&mut row, source, item, &before, &after);
                    relative
                }
                Err(e) if size == 0 => {
                    if let Writer::Plain(zip) = &mut archive {
                        discard_last_member(zip)?;
                    }
                    if item.before.is_none()
                        && crate::raw::is_missing(&e)
                        && source
                            .raw_device
                            .as_ref()
                            .is_none_or(|d| cache.contains_key(d))
                        && source.root.is_dir()
                    {
                        row.status = "NotPresent".into();
                    }
                    row.reason = format!("{e:#}");
                    *lock = Some(archive);
                    return Ok(());
                }
                Err(e) => {
                    let partial = partial_path(&relative, &item.id);
                    if let Writer::Plain(zip) = archive {
                        archive = Writer::Plain(Box::new(preserve_partial(
                            *zip,
                            &member_name,
                            &format!("{}/{partial}", self.run),
                            self.split,
                        )?));
                    }
                    row.reason =
                        format!("{e:#}; retained the first {size} bytes under a .partial name");
                    partial
                }
            };
            if let Writer::Encrypted(out) = &mut archive {
                let part = staged.context("Missing ZIP staging writer")?;
                let digest = out.append(part, &format!("{}/{relative}", self.run), size, &hash)?;
                out.checked.insert(relative.clone(), digest);
            }
            row.relative_output_path = Some(relative);
            row.bytes_read = size;
            row.sha256 = Some(hash);
            *lock = Some(archive);
            Ok(())
        })();
        if let Err(e) = result {
            row.status = "Failed".into();
            row.reason = format!("{e:#}");
        }
        row.finished_utc = utc_now();
        row
    }

    pub(crate) fn finish_payloads(&self) -> Result<Payloads> {
        let mut guard = self
            .writer
            .lock()
            .map_err(|_| anyhow::anyhow!("ZIP writer poisoned"))?;
        match guard
            .take()
            .context("Cannot finalize ZIP after an archive write failure")?
        {
            Writer::Plain(zip) => {
                zip.finish()?.file.sync_all()?;
                Ok(Payloads::Plain(ZipArchive::new(Output::open(
                    &self.path, self.split, false,
                )?)?))
            }
            Writer::Encrypted(mut out) => {
                let checked = std::mem::take(&mut out.checked);
                *guard = Some(Writer::Encrypted(out));
                Ok(Payloads::Checked(checked))
            }
        }
    }

    pub(crate) fn read_digest(
        &self,
        archive: &mut Payloads,
        relative: &str,
    ) -> Result<(u64, String)> {
        match archive {
            Payloads::Plain(zip) => hash_reader(zip.by_name(&format!("{}/{relative}", self.run))?)
                .with_context(|| format!("Reading ZIP member {relative}")),
            Payloads::Checked(digests) => digests
                .remove(relative)
                .with_context(|| format!("Missing checked ZIP member {relative}")),
        }
    }
}

/// Accept either ZIP spelling. An encrypted collection always ends in .zip.age.
pub fn encrypted_destination(input: &Path, run: &str) -> Result<PathBuf> {
    if !input.is_dir()
        && input
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.to_ascii_lowercase().ends_with(".zip.age"))
    {
        return Ok(input.to_owned());
    }
    let mut output = paths::image_destination(input, run, "zip")?.into_os_string();
    output.push(".age");
    Ok(PathBuf::from(output))
}

pub fn check_destination(output: &Path) -> Result<()> {
    match output.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(_) => anyhow::bail!("ZIP destination already exists: {}", output.display()),
        Err(e) => Err(e).with_context(|| format!("Checking ZIP destination {}", output.display())),
    }
}

pub fn collect(plan: &Plan, output: &Path, options: &Options) -> Result<Summary> {
    collect_with_recipient(plan, output, options, None)
}

pub fn collect_with_recipient(
    plan: &Plan,
    output: &Path,
    options: &Options,
    recipient: Option<Recipient>,
) -> Result<Summary> {
    collect_split(plan, output, options, recipient, None)
}

/// With `split`, save `OUTPUT.001`, `OUTPUT.002`, … of at most that many bytes.
pub fn collect_split(
    plan: &Plan,
    output: &Path,
    options: &Options,
    recipient: Option<Recipient>,
    split: Option<u64>,
) -> Result<Summary> {
    check_output(output, split)?;
    let output = paths::resolve_future(output)?;
    for source in &plan.sources {
        ensure!(
            source.permits_output(&output),
            "ZIP destination and source trees must not overlap"
        );
    }
    let parent = output
        .parent()
        .context("ZIP destination requires a parent directory")?;
    // Even an empty ZIP needs its 22-byte end-of-central-directory record.
    // Compressed payload size is checked as it is written.
    collect::check_destination_space(parent, 22, options.reserve_bytes)?;
    fs::create_dir_all(parent)?;
    let work = tempfile::Builder::new()
        .prefix(".kumade-zip-")
        .tempdir_in(parent)?;
    platform::protect_output_root(work.path())?;
    let partial = work.path().join(if recipient.is_some() {
        "collection.zip.age.partial"
    } else {
        "collection.zip.partial"
    });
    let open = |file| DiskFile {
        file,
        parent: work.path().to_owned(),
        reserve: options.reserve_bytes,
        allowance: 0,
    };
    let run = options.case.run_name(
        plan.sources
            .first()
            .map_or("UnknownComputer", |s| &s.computer),
        &plan.created_utc,
    )?;
    let disk = open(Output::create(&partial, split)?);
    let writer = match &recipient {
        Some(key) => {
            let (file, readback) = key.encrypt(disk)?;
            Writer::Encrypted(Box::new(Encrypted {
                // Only raw copies go to the final stream. They have complete
                // local headers already and only need stream_position().
                writer: ZipWriter::new(zip::write::StreamWriter::new(file)),
                readback,
                checked: HashMap::new(),
            }))
        }
        None => Writer::Plain(Box::new(ZipWriter::new(disk))),
    };
    let sink = Sink {
        writer: Mutex::new(Some(writer)),
        recipient,
        split,
        reserve: options.reserve_bytes,
        pending: Mutex::new(BufWriter::new(File::create_new(
            work.path().join("ZipPending.jsonl"),
        )?)),
        path: partial.clone(),
        run,
    };
    let result = (|| -> Result<(Summary, Vec<PathBuf>)> {
        let (root, summary) = collect::collect_into_zip(plan, work.path(), options, &sink)?;
        // A plain ZIP is re-opened for append. The encrypted stream is still
        // open because no plaintext ZIP (or seekable ciphertext) is needed.
        let mut writer = match sink
            .writer
            .lock()
            .map_err(|_| anyhow::anyhow!("ZIP writer poisoned"))?
            .take()
        {
            Some(writer @ Writer::Encrypted(_)) => writer,
            None if sink.recipient.is_none() => {
                let file = Output::open(&partial, split, true)?;
                Writer::Plain(Box::new(ZipWriter::new_append(open(file))?))
            }
            _ => anyhow::bail!("Unfinished ZIP payloads"),
        };
        let sidecars = append_reports(&mut writer, &root, &sink)?;
        let readback = match writer {
            Writer::Encrypted(out) => {
                out.writer
                    .finish()?
                    .into_inner()
                    .finish()?
                    .file
                    .sync_all()?;
                Some(out.readback)
            }
            Writer::Plain(zip) => {
                zip.finish()?.file.sync_all()?;
                None
            }
        };
        if !options.quiet {
            ui::status("Checking the completed ZIP and collection seal…");
        }
        let file = Output::open(&partial, split, false)?;
        match readback {
            Some(key) => verify_archive(key.open(file)?, &root, &sink.run, &sidecars)?,
            None => verify_archive(file, &root, &sink.run, &sidecars)?,
        }
        let published = publish(&partial, &output, split)?;
        Ok((summary, published))
    })();
    drop(sink);
    match result {
        Ok((summary, published)) => {
            work.close()
                .context("ZIP published; removing temporary workspace failed")?;
            report_saved(&published, options, plan.source_volume_used_bytes)?;
            Ok(summary)
        }
        Err(error) => Err(error).with_context(|| {
            format!(
                "ZIP collection incomplete; workspace retained at {}",
                work.keep().display()
            )
        }),
    }
}

fn append_reports(archive: &mut Writer, root: &Path, sink: &Sink) -> Result<Digests> {
    let mut sidecars = HashMap::new();
    for item in walkdir::WalkDir::new(root).follow_links(false) {
        let item = item?;
        ensure!(
            !platform::is_reparse_directory(item.path()),
            "Unexpected reparse point in ZIP workspace"
        );
        if item.file_type().is_dir() {
            continue;
        }
        ensure!(
            item.file_type().is_file(),
            "Unexpected non-file in ZIP workspace"
        );
        let relative = paths::relative_text(item.path().strip_prefix(root)?)?;
        let mut file = File::open(item.path())?;
        let size = file.metadata()?.len();
        let name = format!("{}/{relative}", sink.run);
        let options = member_options(None, size >= 0xf000_0000);
        let mut staged = None;
        let zip: &mut dyn Write = match archive {
            Writer::Plain(zip) => {
                zip.start_file(&name, options)?;
                zip
            }
            Writer::Encrypted(_) => staged.insert(sink.stage(&name, options)?),
        };
        let mut writer = HashWriter {
            zip,
            bytes: 0,
            digest: Sha256::new(),
            write_failed: false,
        };
        ensure!(
            io::copy(&mut file, &mut writer)? == size,
            "Workspace file changed: {relative}"
        );
        let hash = hex(&writer.digest.finalize());
        if let Writer::Encrypted(out) = archive {
            let part = staged.context("Missing ZIP report writer")?;
            out.append(part, &name, size, &hash)?;
        }
        sidecars.insert(relative, (size, hash));
    }
    Ok(sidecars)
}

fn verify_archive<R: Read + Seek>(
    reader: R,
    root: &Path,
    run: &str,
    sidecars: &Digests,
) -> Result<()> {
    let mut archive = ZipArchive::new(reader)?;
    let mut hashes = HashMap::new();
    let mut names = HashSet::new();
    let prefix = format!("{}/", run);
    for i in 0..archive.len() {
        let file = archive.by_index(i)?;
        let relative = file
            .name()?
            .strip_prefix(&prefix)
            .context("Unexpected ZIP root")?
            .to_owned();
        ensure!(
            names.insert(relative.to_lowercase()),
            "Case-insensitive ZIP name collision: {relative}"
        );
        hashes.insert(relative, hash_reader(file)?);
    }
    // A Windows extractor cannot materialize both a file and a child
    // of that file even if the central directory lists both members.
    for name in &names {
        for (i, _) in name.match_indices('/') {
            ensure!(
                !names.contains(&name[..i]),
                "ZIP file/directory collision: {name}"
            );
        }
    }
    for (name, expected) in sidecars {
        ensure!(
            hashes.get(name) == Some(expected),
            "ZIP metadata or staged payload differs: {name}"
        );
    }
    crate::verify::verify_with(root, |r| {
        let path = r
            .relative_output_path
            .as_deref()
            .context("Missing ZIP payload path")?;
        Ok(Some(
            hashes
                .get(path)
                .with_context(|| format!("Missing ZIP member {path}"))?
                .clone(),
        ))
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_member_spill_is_split_and_removed_after_readback() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let key = age::pq::Identity::generate().to_public().to_string();
        let recipient = Recipient::resolve(&key)?;
        let limit = 64 * 1024;
        let mut buffer = MemberBuffer {
            memory: Default::default(),
            spill: None,
            parent: dir.path(),
            recipient: &recipient,
            split: Some(limit),
            reserve: 0,
        };
        let bytes = vec![b'x'; MEMORY_LIMIT + 1];
        buffer.write_all(&bytes)?;
        let (writer, readback) = buffer.spill.take().context("Expected an encrypted spill")?;
        let file = writer.finish()?.file;
        let Output::Parts(parts) = &file else {
            anyhow::bail!("Spilled an unsplit member")
        };
        let paths = parts.paths();
        assert!(paths.len() > 1);
        assert!(fs::read(&paths[0])?.starts_with(b"age-encryption.org/v1"));
        for path in paths {
            assert!(path.metadata()?.len() <= limit);
        }
        let mut restored = Vec::new();
        readback.open(file)?.read_to_end(&mut restored)?;
        assert!(restored == bytes);
        assert_eq!(dir.path().read_dir()?.count(), 0);
        Ok(())
    }

    #[test]
    fn partial_read_scratch_uses_numbered_parts_without_overwriting() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let limit = 4096;
        let scratch = dir.path().join("captured-prefix.zip");
        // A captured prefix from an earlier failure must be left intact.
        let collision = parts::part_path(&scratch, 0);
        fs::write(&collision, b"existing")?;
        let mut zip = ZipWriter::new(DiskFile {
            file: Output::create(&dir.path().join("case.zip"), Some(limit))?,
            parent: dir.path().to_owned(),
            reserve: 0,
            allowance: 0,
        });
        zip.start_file(
            "evidence",
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
        )?;
        zip.write_all(&[42; 16384])?;
        assert!(preserve_partial(zip, "evidence", "evidence.partial", Some(limit)).is_err());
        assert!(!scratch.exists());
        assert_eq!(fs::read(collision)?, b"existing");
        Ok(())
    }

    #[test]
    fn encrypted_zip_uses_unambiguous_names() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        for name in ["case.zip", "case.zip.age"] {
            assert_eq!(
                encrypted_destination(&root.join(name), "HOST").unwrap(),
                root.join("case.zip.age")
            );
        }
        assert_eq!(
            encrypted_destination(root, "HOST").unwrap(),
            root.join("HOST.zip.age")
        );
        assert!(encrypted_destination(&root.join("wrong.age"), "HOST").is_err());
        assert!(paths::image_destination(&root.join("case.zip.age"), "HOST", "zip").is_err());
    }

    #[test]
    fn partial_member_names_fit_windows_and_unix_component_limits() {
        let id = uuid::Uuid::new_v4().to_string();
        assert_eq!(
            partial_path("C/short.dat", &id),
            format!("C/short.dat.{id}.partial")
        );
        let path = partial_path(&format!("C/{}.pf", "x".repeat(230)), &id);
        assert!(path.starts_with("_KumadePartial/") && path.ends_with(".partial"));
        assert!(path.len() < 255);
    }
}
