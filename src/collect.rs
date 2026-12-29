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

use crate::{
    discovery::{different_file_ids, fingerprint, same_version},
    metadata,
    model::*,
    paths, platform,
    raw::RawVolume,
    ui,
};
use anyhow::{Context, Result, bail, ensure};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{self, BufReader, BufWriter, Read, Seek, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Instant,
};

const BUFFER: usize = 1024 * 1024;
#[derive(Clone, Debug)]
pub struct HostReserve {
    pub path: PathBuf,
    pub bytes: u64,
}

#[derive(Clone)]
pub struct Options {
    pub case: crate::case_metadata::CaseOptions,
    /// Optional report for this acquisition only, shared with nested container writers.
    pub html_summary: Option<Arc<crate::html_summary::Report>>,
    pub remote: Option<Arc<crate::sftp::Target>>,
    pub threads: usize,
    /// Scheduling adjustments made before acquisition, if requested.
    pub priority: Option<crate::priority::Adjustments>,
    pub reserve_bytes: u64,
    pub quiet: bool,
    pub verbose: bool,
    pub ntfs_metadata: bool,
    pub host_reserve: Option<HostReserve>,
    pub live_info: Option<crate::live_info::Options>,
    pub process_scan: Option<crate::yara_scan::Options>,
    pub file_scan: Option<crate::yara_scan::files::Settings>,
    pub persistence: Option<crate::persistence::CollectSettings>,
    pub early: Option<Arc<crate::early::Capture>>,
    pub entropy: Option<crate::entropy::Settings>,
    pub unsigned_pe: Option<crate::unsigned_pe::Settings>,
}

pub fn hash_file(path: &Path) -> Result<(u64, String)> {
    hash_reader(BufReader::with_capacity(
        BUFFER,
        platform::open_source(path)?,
    ))
}

/// Count and hash stored bytes as they are read, enforcing the expected stream length.
pub(crate) struct HashedReader<R> {
    inner: R,
    hash: Sha256,
    bytes: u64,
    limit: u64,
}
impl<R: Read> HashedReader<R> {
    pub(crate) fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            limit,
            hash: Sha256::new(),
            bytes: 0,
        }
    }
    pub(crate) fn finish(self) -> Result<(u64, String)> {
        ensure!(self.bytes == self.limit, "Object size or SHA-256 mismatch");
        Ok((self.bytes, hex(&self.hash.finalize())))
    }

    pub(crate) fn check(self, expected: &str) -> Result<()> {
        ensure!(
            self.finish()?.1 == expected,
            "Object size or SHA-256 mismatch"
        );
        Ok(())
    }
}
impl<R: Read> Read for HashedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes = self
            .bytes
            .checked_add(n as u64)
            .filter(|n| *n <= self.limit)
            .ok_or_else(|| std::io::Error::other("Object exceeds declared size"))?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }
}

pub(crate) fn hash_reader(mut file: impl Read) -> Result<(u64, String)> {
    let mut hash = Sha256::new();
    let mut bytes = 0u64;
    let mut buffer = vec![0u8; BUFFER];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
        bytes = bytes
            .checked_add(n as u64)
            .context("Payload size overflow")?;
    }
    Ok((bytes, hex(&hash.finalize())))
}

pub fn write_json_new(path: &Path, value: &impl serde::Serialize) -> Result<()> {
    let file = OpenOptions::new().write(true).create_new(true).open(path)?;
    write_json(file, value)
}

pub(crate) fn write_json(file: File, value: &impl serde::Serialize) -> Result<()> {
    let mut writer = BufWriter::new(file);
    serde_json::to_writer_pretty(&mut writer, value)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    writer.get_ref().sync_all()?;
    Ok(())
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum PlanFormat {
    Json,
    Csv,
}

impl PlanFormat {
    pub fn primary_file(self) -> &'static str {
        match self {
            Self::Json => "Plan.json",
            Self::Csv => "Plan-Files.csv",
        }
    }
}

pub fn save_discovery_plan(output: &Path, plan: &Plan) -> Result<()> {
    save_discovery_plan_as(output, plan, PlanFormat::Json)
}

pub fn save_discovery_plan_as(output: &Path, plan: &Plan, format: PlanFormat) -> Result<()> {
    let output = &paths::check_plan_destination(output, format.primary_file())?;
    let plan_path = output.join(format.primary_file());
    std::fs::create_dir_all(output).with_context(|| {
        format!(
            "Cannot create the output directory for '{}'",
            plan_path.display()
        )
    })?;

    // Stage individual files alongside their targets. Some Windows share providers
    // allow renames but cannot recursively remove a temporary directory.
    let mut pending = Vec::new();
    let mut stage = |name: &str| -> Result<File> {
        let path = output.join(name);
        ensure!(
            !path.is_dir(),
            "Cannot save '{}': the path is a directory",
            path.display()
        );
        let tmp = tempfile::NamedTempFile::new_in(output)
            .with_context(|| format!("Cannot stage '{}'", path.display()))?;
        let file = tmp.as_file().try_clone()?;
        pending.push((tmp, path));
        Ok(file)
    };
    if let Some(report) = &plan.entropy_scan {
        crate::entropy::write_report_with(report, &[], &mut stage).with_context(|| {
            format!("Cannot write entropy reports for '{}'", plan_path.display())
        })?;
    }
    if let Some(report) = &plan.unsigned_pe {
        report.write_reports(&[], &mut stage)?;
    }
    if let Some(report) = &plan.file_scan {
        report.write_reports(&[], &mut stage)?;
    }
    match format {
        PlanFormat::Json => write_json(stage("Plan.json")?, plan),
        PlanFormat::Csv => crate::plan_csv::write(plan, stage),
    }
    .with_context(|| format!("Cannot write '{}'", plan_path.display()))?;

    if pending.len() == 1 {
        let (tmp, path) = pending.pop().expect("one staged report");
        tmp.persist(&path)
            .with_context(|| format!("Cannot save '{}'", path.display()))?;
    } else {
        let _lock = lock_plan_directory(output).with_context(|| {
            format!("Cannot reserve '{}' for plan publication", output.display())
        })?;
        publish_plan_reports(output, pending)?;
    }
    Ok(())
}

// Keep concurrent previews out of the short publication phase. Both operating
// systems release the reservation if the writer exits unexpectedly.
#[cfg(unix)]
fn lock_plan_directory(output: &Path) -> Result<File> {
    let directory = File::open(output)?;
    fs2::FileExt::try_lock_exclusive(&directory)?;
    Ok(directory)
}

#[cfg(windows)]
fn lock_plan_directory(output: &Path) -> Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_DELETE_ON_CLOSE;
    Ok(OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(output.join(".kumade-plan-publishing"))?)
}

/// Publish a group of dry-run reports, restoring the previous reports if a
/// replacement fails (for example, an open CSV on Windows). The summary is last.
fn publish_plan_reports(
    output: &Path,
    pending: Vec<(tempfile::NamedTempFile, PathBuf)>,
) -> Result<()> {
    let mut changed = Vec::new();
    let result = (|| -> Result<()> {
        for (tmp, path) in pending {
            let backup = match fs::symlink_metadata(&path) {
                Ok(meta) => {
                    ensure!(
                        meta.file_type().is_file(),
                        "Cannot replace '{}': expected a regular file",
                        path.display()
                    );
                    let backup = tempfile::Builder::new()
                        .prefix(".kumade-previous-")
                        .suffix(path.file_name().context("Missing report filename")?)
                        .tempfile_in(output)?
                        .into_temp_path();
                    fs::rename(&path, &backup)
                        .with_context(|| format!("Cannot replace '{}'", path.display()))?;
                    Some(backup)
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => {
                    return Err(e).with_context(|| format!("Cannot inspect '{}'", path.display()));
                }
            };
            let result = tmp
                .persist(&path)
                .with_context(|| format!("Cannot save '{}'", path.display()));
            if result.is_ok() || backup.is_some() {
                changed.push((path, backup));
            }
            result?;
        }
        Ok(())
    })();
    if let Err(error) = result {
        let mut recovery = Vec::new();
        for (path, backup) in changed.into_iter().rev() {
            if let Some(backup) = backup {
                if let Err(e) = fs::rename(&backup, &path) {
                    let previous = backup.to_path_buf();
                    let _ = backup.keep();
                    recovery.push(format!(
                        "{}: {e} (previous report: {})",
                        path.display(),
                        previous.display()
                    ));
                }
            } else if let Err(e) = fs::remove_file(&path)
                && e.kind() != io::ErrorKind::NotFound
            {
                recovery.push(format!("{}: {e}", path.display()));
            }
        }
        if !recovery.is_empty() {
            return Err(error).context(format!(
                "Could not restore all plan reports: {}",
                recovery.join(", ")
            ));
        }
        return Err(error);
    }
    Ok(())
}

struct Transfer<'a> {
    file: File,
    root: &'a Path,
    reserve: u64,
    hash: Sha256,
    bytes: u64,
    checked_at: u64,
    sparse: bool,
    host_reserve: Option<&'a HostReserve>,
}
impl Write for Transfer<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.bytes == 0 || self.bytes - self.checked_at >= 16 * 1024 * 1024 {
            let available = fs2::available_space(self.root)?;
            if available < self.reserve.saturating_add(data.len() as u64) {
                return Err(io::Error::other("Destination free-space reserve reached"));
            }
            if let Some(host) = self.host_reserve {
                // Dynamic image allocation needs host space as well as NTFS space.
                // Leave extra headroom for in-flight workers and VHDX block metadata.
                let available = fs2::available_space(&host.path)?;
                if available
                    < host
                        .bytes
                        .saturating_add(64 * 1024 * 1024)
                        .saturating_add(data.len() as u64)
                {
                    return Err(io::Error::other("Physical host free-space reserve reached"));
                }
            }
            self.checked_at = self.bytes;
        }
        let n = if self.sparse && data.len() >= 4096 && data.iter().all(|&b| b == 0) {
            self.file.seek_relative(data.len() as i64)?;
            data.len()
        } else {
            self.file.write(data)?
        };
        self.hash.update(&data[..n]);
        self.bytes = self
            .bytes
            .checked_add(n as u64)
            .ok_or_else(|| io::Error::other("Byte count overflow"))?;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        if self.sparse {
            self.file.set_len(self.bytes)?;
        }
        self.file.flush()
    }
}

fn source_fingerprint(file: &File, capture_identity: bool) -> Result<Fingerprint> {
    let value = fingerprint(&file.metadata()?);
    #[cfg(windows)]
    {
        let mut value = value;
        if capture_identity {
            value.identity = Some(metadata::file_identity(file)?);
        }
        Ok(value)
    }
    #[cfg(not(windows))]
    {
        let _ = capture_identity;
        Ok(value)
    }
}

pub fn acquire_one(
    root: &Path,
    source: &Source,
    item: &PlannedFile,
    reserve: u64,
    raw_cache: &mut HashMap<PathBuf, RawVolume>,
) -> Record {
    acquire_one_inner(
        root,
        source,
        item,
        reserve,
        raw_cache,
        DestinationPolicy::default(),
    )
}

#[derive(Default)]
struct DestinationPolicy<'a> {
    html_summary: Option<&'a crate::html_summary::Report>,
    remote: Option<&'a Arc<crate::sftp::Target>>,
    native_ntfs: bool,
    phased_s3: bool,
    hybrid: Option<&'a crate::s3_phases::hybrid::Disk>,
    zip: Option<&'a crate::zip_output::Sink>,
    source_sparse: bool,
    host_reserve: Option<&'a HostReserve>,
}

fn acquire_one_inner(
    root: &Path,
    source: &Source,
    item: &PlannedFile,
    reserve: u64,
    raw_cache: &mut HashMap<PathBuf, RawVolume>,
    destination: DestinationPolicy<'_>,
) -> Record {
    let native_ntfs = destination.native_ntfs;
    let host_reserve = destination.host_reserve;
    let mut record = Record {
        schema_version: SCHEMA_VERSION,
        observation_id: item.id.clone(),
        computer: source.computer.clone(),
        source_id: source.id.clone(),
        source_path: item.source_path.display().to_string(),
        stream_name: item.stream.clone(),
        artifact_ids: item.artifacts.join(";"),
        relative_output_path: None,
        method: if source.snapshot.is_some() {
            "VssNativeRead"
        } else {
            "NativeRead"
        }
        .into(),
        status: "Failed".into(),
        reason: String::new(),
        started_utc: utc_now(),
        finished_utc: String::new(),
        logical_size: item.before.as_ref().map(|m| m.size),
        bytes_read: 0,
        sha256: None,
        verified: false,
        changed_during_read: false,
        source_read_retries: 0,
        created_utc: None,
        modified_utc: None,
        accessed_utc: None,
        source_file_id: None,
    };
    if source.snapshot.is_some() && crate::vss::omitted_paging_file(&item.relative_path) {
        // Summary, Coverage.csv, Errors.csv and `verify` know Acquired, Partial,
        // Failed and NotPresent. A paging file that exists in the snapshot is a
        // planned file that was not acquired, so the run is Partial; a raw
        // candidate that does not exist on this volume stays a legitimate absence.
        let missing_candidate = item.before.is_none()
            && source
                .root
                .join(&item.relative_path)
                .symlink_metadata()
                .is_err_and(|e| e.kind() == io::ErrorKind::NotFound);
        // A vanished/unreadable snapshot makes every child look missing. That
        // does not establish that this particular file was absent.
        if missing_candidate && !source.root.is_dir() {
            record.status = "Failed".into();
            record.reason =
                "Cannot establish paging-file absence: VSS snapshot root is unavailable or unreadable"
                    .into();
        } else if missing_candidate {
            record.status = "NotPresent".into();
            record.reason = "Not present in the VSS snapshot".into();
        } else {
            record.status = "Failed".into();
            record.reason =
                "VSS omits paging/hibernation contents; no live-file or raw-live fallback was used"
                    .into();
        }
        record.finished_utc = utc_now();
        return record;
    }
    if let Some(zip) = destination.zip {
        return zip.acquire(record, source, item, raw_cache, destination.html_summary);
    }
    if let Some(disk) = destination.hybrid {
        return disk.acquire(record, source, item, raw_cache, destination.html_summary);
    }
    if let Some(target) = destination.remote {
        return crate::sftp::acquire(
            record,
            source,
            item,
            raw_cache,
            target,
            destination.html_summary,
        );
    }
    let outcome = (|| -> Result<()> {
        // Keep explicitly requested streams on reparse records in the same
        // sidecar namespace as ZIP and remote delivery. Leave metadata paths
        // such as $Extend/$UsnJrnl/$J unchanged for existing consumers.
        let reparse_stream = match (&source.image, &item.stream) {
            (Some(image), Some(_)) => image.reparse_stream(item)?,
            _ => false,
        };
        let relative = if let Some(sidecar) = item.alias_output() {
            if native_ntfs {
                let original = metadata::output_relative(&source.id, &item.relative_path, None)?;
                fs::create_dir_all(
                    root.join(original)
                        .parent()
                        .context("Missing alias parent")?,
                )?;
            }
            sidecar
        } else if destination.phased_s3 || reparse_stream {
            PathBuf::from(crate::sftp::relative_payload(item)?)
        } else if native_ntfs {
            metadata::output_relative(&source.id, &item.relative_path, item.stream.as_deref())?
        } else {
            paths::output_relative(&source.id, &item.relative_path, item.stream.as_deref())?
        };
        let output = root.join(&relative);
        fs::create_dir_all(output.parent().context("Missing payload parent")?)?;
        let mut partial = output.clone();
        let original = output
            .file_name()
            .context("Missing payload name")?
            .to_str()
            .context("Unsupported output name")?;
        let direct_stream = native_ntfs && item.stream.is_some();
        if direct_stream {
            // Unnamed payloads finish in phase one. Stream-only NTFS objects
            // need an explicitly empty host file; no data is claimed for it.
            let base = root.join(metadata::output_relative(
                &source.id,
                &item.relative_path,
                None,
            )?);
            match OpenOptions::new().write(true).create_new(true).open(&base) {
                Ok(file) => file.sync_all()?,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    ensure!(
                        base.symlink_metadata()?.is_file()
                            && !platform::is_reparse_directory(&base),
                        "Unsafe ADS host file"
                    );
                }
                Err(error) => return Err(error.into()),
            }
        } else {
            partial.set_file_name(format!("{original}.{}.partial", item.id));
        }
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&partial)?;
        record.relative_output_path = Some(paths::relative_text(partial.strip_prefix(root)?)?);
        let sparse =
            (!native_ntfs || destination.source_sparse) && platform::enable_sparse_output(&file);
        let mut transfer = Transfer {
            file,
            root,
            reserve,
            hash: Sha256::new(),
            bytes: 0,
            checked_at: 0,
            sparse,
            host_reserve,
        };
        let copied = crate::sigma_scan::report::copy(
            destination.html_summary,
            source,
            item,
            raw_cache,
            native_ntfs || destination.phased_s3,
            &mut record,
            &mut transfer,
            |attributes, writer| {
                if native_ntfs && attributes & 0x200 != 0 && !writer.sparse {
                    writer.sparse = platform::enable_sparse_output(&writer.file);
                    ensure!(writer.sparse, "Cannot preserve sparse source stream");
                }
                Ok(())
            },
        );
        record.bytes_read = transfer.bytes;
        transfer.flush()?;
        transfer.file.sync_all()?;
        record.sha256 = Some(hex(&transfer.hash.finalize()));
        drop(transfer.file);
        match copied {
            Ok((before, after)) => {
                if !direct_stream {
                    if output.exists() {
                        bail!("Payload destination collision: {}", output.display());
                    }
                    commit_payload(&partial, &output)?;
                }
                record.relative_output_path = Some(paths::relative_text(&relative)?);
                let (verified_bytes, verified_hash) = hash_file(&output)?;
                ensure!(
                    Some(&verified_hash) == record.sha256.as_ref()
                        && verified_bytes == record.bytes_read,
                    "Stored payload failed hash verification"
                );
                record.verified = true;
                record.status = "Acquired".into();
                note_source_version(&mut record, source, item, &before, &after);
                if item
                    .expected_sha256
                    .as_ref()
                    .is_some_and(|expected| record.sha256.as_ref() != Some(expected))
                {
                    record.status = "Partial".into();
                    record.reason = format!(
                        "Acquired content differs from the {} analysis SHA-256; captured bytes are retained",
                        item.analysis_name()
                    );
                }
                if !native_ntfs
                    && let (Some(atime), Some(mtime)) = (before.accessed_ns, before.modified_ns)
                    && let (Ok(a), Ok(m)) = (
                        chrono::DateTime::parse_from_rfc3339(&atime),
                        chrono::DateTime::parse_from_rfc3339(&mtime),
                    )
                {
                    let times = fs::FileTimes::new()
                        .set_accessed(a.into())
                        .set_modified(m.into());
                    let restored = OpenOptions::new()
                        .write(true)
                        .open(&output)
                        .and_then(|f| f.set_times(times));
                    if let Err(e) = restored {
                        record.status = "Partial".into();
                        record.reason.push_str(&format!(
                            " Destination timestamps could not be restored: {e}"
                        ));
                    }
                }
                Ok(())
            }
            Err(error) => {
                record.relative_output_path =
                    Some(paths::relative_text(partial.strip_prefix(root)?)?);
                // Opening a missing raw device also returns NotFound. Only a
                // successfully opened provider can establish a missing NTFS
                // object/stream; never count provider failure as artifact absence.
                let raw_available = source
                    .raw_device
                    .as_ref()
                    .is_none_or(|device| raw_cache.contains_key(device));
                if item.before.is_none()
                    && crate::raw::is_missing(&error)
                    && record.bytes_read == 0
                    && raw_available
                    && source.root.is_dir()
                {
                    record.status = "NotPresent".into();
                    record.reason = format!("{error:#}");
                    Ok(())
                } else {
                    Err(error)
                }
            }
        }
    })();
    if let Err(error) = outcome {
        record.status = "Failed".into();
        record.reason = format!("{error:#}");
        if let Some(path) = &record.relative_output_path
            && let Ok((bytes, digest)) = hash_file(&root.join(path))
        {
            record.bytes_read = bytes;
            record.sha256 = Some(digest);
        }
    }
    record.finished_utc = utc_now();
    record
}

/// Called only after the selected source extent was read successfully.
pub(crate) fn note_source_version(
    row: &mut Record,
    source: &Source,
    item: &PlannedFile,
    before: &Fingerprint,
    after: &Fingerprint,
) {
    row.logical_size = Some(before.size);
    row.created_utc.clone_from(&before.created_ns);
    row.modified_utc.clone_from(&before.modified_ns);
    row.accessed_utc.clone_from(&before.accessed_ns);
    row.source_file_id.clone_from(&before.identity);
    let planned = item.before.as_ref();
    let replaced = different_file_ids(before, after)
        || planned.is_some_and(|p| different_file_ids(p, before) || different_file_ids(p, after));
    row.changed_during_read = replaced
        || !same_version(before, after)
        || planned.is_some_and(|p| !same_version(p, before));
    if !row.changed_during_read {
        return;
    }
    let reason = if replaced {
        row.status = "Partial".into();
        "Source file identity changed since planning or during acquisition."
    } else if source.is_live_read() {
        "Live source size or timestamps changed since planning or during acquisition."
    } else {
        row.status = "Partial".into();
        "Source metadata changed since planning or during acquisition of offline or snapshot evidence."
    };
    if !row.reason.is_empty() {
        row.reason.push(' ');
    }
    row.reason.push_str(reason);
}

/// Common bounded native/raw read path for local and remote acquisition.
pub(crate) fn copy_source<W: Write>(
    source: &Source,
    item: &PlannedFile,
    raw_cache: &mut HashMap<PathBuf, RawVolume>,
    capture_identity: bool,
    record: &mut Record,
    writer: &mut W,
    mut attributes: impl FnMut(u32, &mut W) -> Result<()>,
) -> Result<(Fingerprint, Fingerprint)> {
    if let Some(image) = &source.image {
        record.method = if item.app_exec_link {
            "ImageAppExecLink"
        } else {
            "ImageNTFS"
        }
        .into();
        return image.copy(item, writer);
    }
    #[cfg(windows)]
    if item.app_exec_link && item.stream.is_none() {
        let input = platform::open_source(&item.source_path)?;
        platform::validate_open_path(&input, &source.root)?;
        let before = source_fingerprint(&input, capture_identity)?;
        ensure!(
            before.size == 0,
            "App execution alias also contains file data; metadata alone is incomplete"
        );
        let data = crate::app_exec_link::read(&input)?;
        let after = source_fingerprint(&input, capture_identity)?;
        ensure!(
            after.size == 0,
            "Alias file data changed during acquisition"
        );
        writer.write_all(&data)?;
        record.method = if source.snapshot.is_some() {
            "VssAppExecLink"
        } else {
            "AppExecLink"
        }
        .into();
        return Ok((before, after));
    }
    #[cfg(not(windows))]
    ensure!(
        !item.app_exec_link,
        "Reading Windows app execution aliases requires Windows"
    );
    let native_path = if let Some(stream) = &item.stream {
        PathBuf::from(format!("{}:{stream}", item.source_path.display()))
    } else {
        item.source_path.clone()
    };
    let retries = &mut record.source_read_retries;
    let seen_live = source.is_live_read() && item.before.is_some();
    let capture_identity =
        capture_identity || item.before.as_ref().is_some_and(|f| f.identity.is_some());
    let (native_error, expected_identity) = match crate::source_retry::open(
        retries,
        seen_live,
        |_| platform::open_source(&native_path),
    ) {
        Ok(mut input) => {
            platform::validate_open_file(&input, &source.root)?;
            let before = crate::source_retry::read(retries, |_| {
                source_fingerprint(&input, capture_identity)
            })?;
            // A live log can grow between planning and acquisition. Copy the
            // length reserved for --max-size instead of dropping the file.
            let live = source.is_live_read();
            ensure!(
                live || item.max_bytes.is_none_or(|n| before.size <= n),
                "Source grew beyond its --max-size reservation. No payload copied"
            );
            let reserved = item.max_bytes.map_or(before.size, |n| before.size.min(n));
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                attributes(input.metadata()?.file_attributes(), writer)?;
            }
            #[cfg(not(windows))]
            attributes(0, writer)?;
            // Bound a live read at its opening length so an appending log cannot
            // extend collection indefinitely. An early EOF needs a confirmed shrink.
            let limit = if live || item.max_bytes.is_some() {
                reserved
            } else {
                before.size.checked_add(1).context("Source size overflow")?
            };
            let mut locked_at_start = false;
            let mut read = |offset, retry, buf: &mut [u8]| -> Result<usize> {
                locked_at_start = false;
                if retry {
                    input.seek(io::SeekFrom::Start(offset))?;
                }
                let n = input.read(buf).inspect_err(|e| {
                    locked_at_start =
                        cfg!(windows) && offset == 0 && matches!(e.raw_os_error(), Some(32 | 33));
                })?;
                if n == 0 && offset < before.size && !(live && input.metadata()?.len() == offset) {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Source ended before its opening size",
                    )
                    .into());
                }
                Ok(n)
            };
            let read_result = if live && before.size == 0 {
                // An empty but locked file still needs a real read.
                crate::source_retry::read(retries, |retry| read(0, retry, &mut [0; 1]))
                    .map(|n| (0, n > 0))
            } else {
                crate::source_retry::copy(limit, 64 * 1024, retries, writer, read)
                    .map(|copied| (copied, false))
            };
            match read_result {
                Ok((copied, data_beyond_empty)) => {
                    let after = crate::source_retry::read(retries, |_| {
                        source_fingerprint(&input, capture_identity)
                    })?;
                    ensure!(
                        (!data_beyond_empty || after.size > 0)
                            && (item.max_bytes.is_none() || live || before.size == after.size)
                            && (copied == reserved || (live && copied == after.size)),
                        "Source changed size or ended early during acquisition"
                    );
                    note_reservation_limit(record, item.max_bytes, before.size, copied);
                    return Ok((before, after));
                }
                Err(error) if locked_at_start => {
                    #[cfg(windows)]
                    {
                        (error, Some(metadata::volume_file_reference(&input)?))
                    }
                    #[cfg(not(windows))]
                    {
                        return Err(error);
                    }
                }
                Err(error) => return Err(error),
            }
        }
        Err(error) => (error, None),
    };
    #[cfg(windows)]
    if item.stream.is_none()
        && crate::boot_store::eligible(source, &native_path, &item.relative_path, &native_error)
    {
        record.method = "RawFAT32".into();
        let payload = crate::source_retry::read(retries, |_| {
            crate::boot_store::read(source, &native_path, &item.relative_path, item.max_bytes)
        })
        .with_context(|| {
            format!("Locked boot store ({native_error:#}). Raw FAT32 acquisition failed")
        })?;
        if let Some((serial, reference)) = expected_identity {
            ensure!(
                payload.before.identity == Some(format!("win:{serial:08x}:{reference:016x}")),
                "FAT32 file identity differs from the locked Windows handle"
            );
        } else {
            attributes(payload.attributes, writer)?;
        }
        writer.write_all(&payload.data)?;
        note_reservation_limit(
            record,
            item.max_bytes,
            payload.before.size,
            payload.data.len() as u64,
        );
        return Ok((payload.before, payload.after));
    }
    let disappeared = seen_live && crate::source_retry::not_found(&native_error);
    let Some(device) = &source.raw_device else {
        if disappeared {
            return Err(native_error).context(LIVE_SOURCE_MISSING);
        }
        return Err(native_error).context("Native read failed; source has no raw NTFS provider");
    };
    record.method = if source.snapshot.is_some() {
        "VssRawNTFS"
    } else {
        "RawNTFS"
    }
    .into();
    if !raw_cache.contains_key(device) {
        raw_cache.insert(
            device.clone(),
            crate::source_retry::read(retries, |_| RawVolume::open(device))?,
        );
    }
    let result = raw_cache
        .get_mut(device)
        .context("Raw provider missing")?
        .copy_with_retries(
            &item.relative_path,
            item.stream.as_deref(),
            writer,
            &mut attributes,
            retries,
            crate::raw::ReadConstraints {
                expected_identity,
                max_bytes: item.max_bytes,
                live: source.is_live_read(),
            },
        );
    let result = match result {
        Err(e) if disappeared && crate::raw::is_missing(&e) => {
            return Err(e).context(LIVE_SOURCE_MISSING);
        }
        Err(e) if expected_identity.is_some() && crate::raw::is_missing(&e) => {
            bail!("Locked file disappeared before raw acquisition: {e:#}");
        }
        other => other?,
    };
    note_reservation_limit(record, item.max_bytes, result.before.size, result.bytes);
    Ok((result.before, result.after))
}

/// Record that a live file outgrew the length it reserved for --max-size.
/// A file that shrank before the copy reached the reservation is already
/// reported as a live size change, so it gets no note here.
fn note_reservation_limit(record: &mut Record, max_bytes: Option<u64>, size: u64, copied: u64) {
    if let Some(reserved) = max_bytes.filter(|&n| size > n && copied == n) {
        if !record.reason.is_empty() {
            record.reason.push(' ');
        }
        record.reason.push_str(&format!(
            "Copied the first {reserved} bytes reserved by --max-size. Data added after planning was not collected."
        ));
    }
}

struct Journal {
    remote: Option<Arc<crate::sftp::Target>>,
    json: BufWriter<File>,
    csv: csv::Writer<File>,
    errors: csv::Writer<File>,
}
impl Journal {
    fn append(&mut self, r: &Record) -> Result<()> {
        serde_json::to_writer(&mut self.json, r)?;
        self.json.write_all(b"\n")?;
        self.json.flush()?;
        self.csv.serialize(r)?;
        self.csv.flush()?;
        if r.status == "Failed" || r.status == "Partial" {
            self.errors.serialize(r)?;
            self.errors.flush()?;
        }
        // Preserve the local observation even if its remote checkpoint fails.
        self.json.get_ref().sync_data()?;
        if let Some(target) = &self.remote {
            target.checkpoint(r)?;
        }
        Ok(())
    }
    fn finish(&mut self) -> Result<()> {
        self.json.flush()?;
        self.csv.flush()?;
        self.errors.flush()?;
        self.json.get_ref().sync_all()?;
        Ok(())
    }
}

/// Check the volume that will hold a resolved destination, before creating any output.
pub fn check_destination_space(directory: &Path, payload: u64, reserve: u64) -> Result<u64> {
    let mut current = directory;
    let available = loop {
        match fs::metadata(current) {
            Ok(meta) => {
                ensure!(
                    meta.is_dir(),
                    "Expected a destination directory: {}",
                    current.display()
                );
                break fs2::available_space(current).with_context(|| {
                    format!("Cannot check free space at {}", current.display())
                })?;
            }
            Err(e)
                if e.kind() == io::ErrorKind::NotFound
                    && let Some(parent) = current.parent() =>
            {
                current = parent;
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("Cannot check free space for {}", directory.display())
                });
            }
        }
    };
    let required = payload
        .checked_add(reserve)
        .context("Destination space estimate overflow")?;
    ensure!(
        available >= required,
        "Insufficient destination space at {}: need {} ({} estimated + {} reserve), {} available (short by {})",
        directory.display(),
        human_bytes(required),
        human_bytes(payload),
        human_bytes(reserve),
        human_bytes(available),
        human_bytes(required - available)
    );
    Ok(required)
}

pub fn collect(plan: &Plan, parent: &Path, options: &Options) -> Result<(PathBuf, Summary)> {
    collect_with_capacity(plan, parent, options, None)
}

pub struct CapacityUpdate {
    pub reserve: u64,
    pub host: Option<HostReserve>,
}
pub type CapacityHook<'a> = dyn FnMut(&Plan) -> Result<CapacityUpdate> + 'a;
pub fn collect_with_capacity(
    initial: &Plan,
    parent: &Path,
    options: &Options,
    capacity: Option<&mut CapacityHook<'_>>,
) -> Result<(PathBuf, Summary)> {
    collect_inner(initial, parent, options, capacity, None, None)
}
pub fn collect_phased(
    plan: &Plan,
    parent: &Path,
    options: &Options,
    phases: &crate::s3_phases::Run,
) -> Result<(PathBuf, Summary)> {
    collect_inner(plan, parent, options, None, Some(phases), None)
}
pub(crate) fn collect_into_zip(
    plan: &Plan,
    parent: &Path,
    options: &Options,
    zip: &crate::zip_output::Sink,
) -> Result<(PathBuf, Summary)> {
    collect_inner(plan, parent, options, None, None, Some(zip))
}
fn collect_inner(
    initial: &Plan,
    parent: &Path,
    options: &Options,
    mut capacity: Option<&mut CapacityHook<'_>>,
    phases: Option<&crate::s3_phases::Run>,
    zip: Option<&crate::zip_output::Sink>,
) -> Result<(PathBuf, Summary)> {
    options.case.metadata.validate()?;
    ensure!(
        !options.case.case_in_name || (options.remote.is_none() && phases.is_none()),
        "--case-in-name only applies to local collections"
    );
    ensure!(
        options.remote.is_none() || !options.ntfs_metadata,
        "Remote delivery exports streams and metadata separately; native container output is incompatible"
    );
    ensure!(
        !options.ntfs_metadata || initial.sources.iter().all(|source| source.image.is_none()),
        "Native Windows metadata capture requires mounted or live volume sources"
    );
    let deferred = options.entropy.is_some()
        || options.file_scan.is_some()
        || options.unsigned_pe.is_some()
        || options.persistence.is_some();
    let mut owned_plan = initial.clone();
    let plan = &mut owned_plan;

    let mut source_ids = std::collections::HashSet::new();
    for s in &plan.sources {
        ensure!(
            !s.id.is_empty() && source_ids.insert(&s.id),
            "Duplicate or empty planned source ID"
        );
        ensure!(
            !paths::is_run_root_name(&s.id),
            "Source ID {} collides with a collection metadata name",
            s.id
        );
    }
    let mut file_ids = std::collections::HashSet::new();
    for f in &plan.files {
        ensure!(
            source_ids.contains(&f.source_id),
            "Planned task refers to an unknown source"
        );
        ensure!(file_ids.insert(&f.id), "Duplicate planned observation ID");
        paths::relative_text(&f.relative_path)?;
    }
    ensure!(
        (1..=crate::priority::worker_limit(options.priority.is_some())).contains(&options.threads),
        "Threads must be in 1..=128, or 1..=2 at low priority"
    );
    let parent = paths::resolve_future(parent)?;
    for source in &plan.sources {
        // An ancestor destination is also rejected: later recursive tools could mix evidence.
        ensure!(
            source.permits_output(&parent),
            "Output and source trees must not overlap"
        );
    }
    ensure!(
        !options.ntfs_metadata || cfg!(windows),
        "Native NTFS metadata output requires Windows"
    );
    let hybrid = phases.and_then(|p| p.disk.as_ref());
    let streaming = options.remote.is_some() || hybrid.is_some();
    let required_payload = if streaming || zip.is_some() {
        0
    } else if !options.ntfs_metadata && plan.unknown_sizes > 0 {
        // Normal discovery cannot stat some raw NTFS streams. Use the same
        // allocation estimate as the container writer for those streams.
        plan.known_bytes
            .checked_add(metadata::raw_candidate_sizes(plan).known)
            .context("Destination space estimate overflow")?
    } else {
        plan.known_bytes
    };
    check_destination_space(&parent, required_payload, options.reserve_bytes)?;
    fs::create_dir_all(&parent)?;
    let computer = plan
        .sources
        .first()
        .map(|s| s.computer.as_str())
        .unwrap_or("UnknownComputer");
    let owned_early = options.early.is_none();
    let early = if let Some(v) = &options.early {
        Some(v.clone())
    } else {
        crate::early::prepare(
            &parent,
            computer,
            plan.memory_requested,
            options.live_info.as_ref(),
        )?
    };
    if let Some(early) = &early {
        early.validate(computer, plan.memory_requested)?;
        let expected: std::collections::HashSet<_> = options
            .live_info
            .as_ref()
            .map(|o| crate::live_info::select(&o.selected))
            .transpose()?
            .unwrap_or_default()
            .into_iter()
            .filter(|s| crate::ordering::live_priority(&s.name) <= 2)
            .map(|s| s.name)
            .collect();
        let actual: std::collections::HashSet<_> = early
            .live
            .as_ref()
            .map(|v| v.entries.iter().map(|e| e.provider.clone()).collect())
            .unwrap_or_default();
        ensure!(
            expected == actual,
            "Early volatile providers do not match the selected live scope"
        );
    }
    // RAM is already staged. Budget metadata here; import_memory first tries a
    // hard link, and requires the full extra dump size only if it must copy.
    // Keep the planned disk evidence and configured reserve available during import.
    let import_payload = required_payload
        .checked_add(early.as_ref().map_or(0, |e| e.metadata_bytes()))
        .context("Early import space estimate overflow")?;
    let early_import_reserve =
        check_destination_space(&parent, import_payload, options.reserve_bytes)?;
    let run_id = uuid::Uuid::new_v4().to_string();
    let root = parent.join(options.case.run_name(computer, &plan.created_utc)?);
    fs::create_dir(&root).with_context(|| {
        format!(
            "Cannot create collection directory {}; each host/start-time name must be new",
            root.display()
        )
    })?;
    let destination_acl = platform::protect_output_root(&root)?;
    if destination_acl == "FilesystemHasNoPersistentACLs" && !options.quiet {
        ui::field(
            "Notice",
            "Destination filesystem cannot enforce per-file access controls; secure the storage separately.",
        );
    }
    // Kumade's records go in one folder and scan reports in another, so the drive folders,
    // live inventory and memory sit beside them without the bookkeeping in between.
    fs::create_dir(root.join(paths::RECORDS_DIR))?;
    write_json_new(
        &root.join(paths::record(if deferred {
            "InitialPlan.json"
        } else {
            "Plan.json"
        })),
        plan,
    )?;
    // A sealed collection boundary lets Juntei group sibling data volumes with
    // the Windows volume instead of discovering only C/Windows. `hostname` is
    // the interoperability field; this is collector metadata, not a source file.
    write_json_new(
        &root.join("client_info.json"),
        &serde_json::json!({
            "hostname": computer, "Collector": "Kumade", "CollectionStartedUtc": plan.created_utc
        }),
    )?;
    // Native metadata capture opens host paths. Image paths refer to NTFS records inside
    // the container. Their SI timestamps and identities are recorded by the image reader.
    let capture_metadata = options.ntfs_metadata
        || (cfg!(windows)
            && plan.sources.iter().all(|src| src.image.is_none())
            && (options.remote.is_some() || phases.is_some() || zip.is_some()));
    let mut run_metadata = serde_json::json!({"SchemaVersion":1,"RunId":run_id,"Version":env!("CARGO_PKG_VERSION"),"StartedUTC":plan.created_utc,"DirectoryTimestampTimezone":"UTC","FinalStateFile":paths::record("Summary.json"),"RecordsDirectory":paths::RECORDS_DIR,"ScanResultsDirectory":paths::SCAN_RESULTS_DIR,"DestinationAccessControl":destination_acl,"DestinationOnLiveSource":plan.sources.iter().any(|s|s.live && (parent.starts_with(s.live_root()) || options.host_reserve.as_ref().is_some_and(|h| h.path.starts_with(s.live_root())))),"PhysicalHostDestination":options.host_reserve.as_ref().map(|h|h.path.display().to_string()),"EvidenceLayout":"DriveRoots","NativeNTFSStreams":options.ntfs_metadata,"LiveInfoEnabled":options.live_info.is_some(),"ProcessScanEnabled":options.process_scan.is_some(),"VolatilityOrdered":true,"CollectionOrder":["RAM request","Volatile process and network state","USN journal","NTFS transaction log","MFT","Event logs","Registry and active databases","Optional process YARA and remaining inventory","Other artifacts","Persistence hunt, optional entropy, unsigned PE and file YARA scans, and additional files","Final metadata, seals and container encoding"],"RemoteDelivery":options.remote.as_ref().map(|r|r.id()),"PersistenceDeferred":options.persistence.is_some(),"FileYaraDeferred":options.file_scan.is_some(),"UnsignedPEDeferred":options.unsigned_pe.is_some(),"EntropyDeferred":options.entropy.is_some(),"EntropyPreplanned":plan.entropy_scan.is_some() && options.entropy.is_none(),"VssEnabled":plan.sources.iter().any(|s|s.snapshot.is_some()),"ExistingVssEnabled":plan.sources.iter().any(|s|s.snapshot.as_ref().is_some_and(|v|v.owned_by_collector==Some(false))),"NTFSMetadataInventory":if capture_metadata {Some(metadata::FILES.map(paths::record))}else{None},"Limitations":["New VSS snapshots are crash-consistent without application writers; historical writer consistency is unknown; live-response inventory is not snapshotted","Structural artifact validation is not implemented; Verified refers to stored-byte hashing","Acquisition is not an atomic machine snapshot"]});
    run_metadata["AcquisitionWorkers"] = options.threads.into();
    run_metadata["LowPriorityRequested"] = options.priority.is_some().into();
    if let Some(priority) = &options.priority {
        run_metadata["PriorityAdjustments"] = serde_json::to_value(priority)?;
    }
    if zip.is_some() {
        run_metadata["ArchiveFormat"] = "ZIP".into();
    }
    if hybrid.is_some() {
        run_metadata["HybridS3"] = true.into();
    }
    #[derive(serde::Serialize)]
    struct RunRecord<'a> {
        #[serde(flatten)]
        settings: serde_json::Value,
        #[serde(flatten)]
        case_metadata: &'a crate::case_metadata::CaseMetadata,
    }
    write_json_new(
        &root.join(paths::record("Run.json")),
        &RunRecord {
            settings: run_metadata,
            case_metadata: &options.case.metadata,
        },
    )?;
    let mut prior_live = early
        .as_ref()
        .map(|e| e.import(&root))
        .transpose()?
        .flatten();
    let mut live_info = None;
    let mut process_scan_status = None;
    let mut signals = crate::persistence::triage::YaraEvidence::default();
    let mut file_rules = None;
    let new_file = |name: &str| -> Result<File> {
        let path = root.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        Ok(OpenOptions::new().write(true).create_new(true).open(path)?)
    };
    let new_record = |name: &str| new_file(&paths::record(name));
    let new_scan_result = |name: &str| new_file(&paths::scan_result(name));
    let journal = Arc::new(Mutex::new(Journal {
        remote: options.remote.clone(),
        json: BufWriter::new(new_record("Manifest.jsonl")?),
        csv: csv::Writer::from_writer(new_record("Manifest.csv")?),
        errors: csv::Writer::from_writer(new_record("Errors.csv")?),
    }));
    let records = Arc::new(Mutex::new(Vec::new()));
    let journal_errors = Arc::new(Mutex::new(Vec::new()));
    if !options.quiet {
        ui::blank_line();
        ui::status("Collecting evidence…");
        ui::blank_line();
    }
    let mut ntfs_metadata = capture_metadata.then(Vec::<metadata::Snapshot>::new);
    let mut snapshot_keys = std::collections::HashSet::new();
    let mut sparse_sources = std::collections::HashSet::new();
    let progress = ui::progress_bar(plan.files.len() as u64, options.quiet || options.verbose);
    let started = plan.created_utc.clone();
    let timer = Instant::now();
    let memory_record = early
        .as_ref()
        .map(|e| {
            e.import_memory(
                &root,
                options.remote.as_deref(),
                early_import_reserve,
                options.host_reserve.as_ref(),
            )
        })
        .transpose()?
        .flatten();
    if let Some(memory) = &memory_record {
        journal
            .lock()
            .map_err(|_| anyhow::anyhow!("Journal poisoned"))?
            .append(memory)?;
        records
            .lock()
            .map_err(|_| anyhow::anyhow!("Record state poisoned"))?
            .push(memory.clone());
    }
    let pagefile_records = early
        .as_ref()
        .map(|e| e.imported_pagefiles(options.remote.as_deref()))
        .transpose()?
        .unwrap_or_default();
    for row in &pagefile_records {
        journal
            .lock()
            .map_err(|_| anyhow::anyhow!("Journal poisoned"))?
            .append(row)?;
        records
            .lock()
            .map_err(|_| anyhow::anyhow!("Record state poisoned"))?
            .push(row.clone());
    }
    let mut reserve = options.reserve_bytes;
    let mut host_reserve = options.host_reserve.clone();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(options.threads)
        .build()?;
    // First pass: hot artifacts. Then expensive optional hunts/configuration,
    // followed by less volatile disk evidence. Every batch has a completion barrier.
    for section in 0..=2 {
        if section == 1 {
            // File workers have finished their batch. Keep the disk counter and
            // elapsed time visible while these phases use its message line.
            if let Some(config) = &options.process_scan {
                let label = "Scanning live process memory with YARA…";
                if !progress.is_hidden() {
                    progress.set_message(label);
                } else if !options.quiet {
                    ui::status(label);
                }
                let (status, prepared) = process_scan(&root, config, &mut signals)?;
                process_scan_status = Some(status);
                if options.file_scan.as_ref().is_some_and(|s| {
                    s.rules == config.rules
                        && s.ruleset == config.ruleset
                        && s.release == config.rules_release
                }) {
                    file_rules = prepared;
                }
            }
            if let Some(config) = &options.live_info {
                let mut config = config.clone();
                if !progress.is_hidden() {
                    progress.set_message("Collecting remaining live response inventory…");
                    config.quiet = true;
                }
                live_info = Some(crate::live_info::collect_remaining_into(
                    &root,
                    &config,
                    prior_live.take(),
                )?);
            }
        }
        let previous_ids: std::collections::HashSet<_> =
            plan.files.iter().map(|f| f.id.clone()).collect();
        if section == 2 {
            if !deferred {
                continue;
            }
            let mut copies = HashMap::new();
            if !streaming && zip.is_none() {
                let acquired = records
                    .lock()
                    .map_err(|_| anyhow::anyhow!("Record state poisoned"))?;
                let by_id: HashMap<_, _> =
                    acquired.iter().map(|r| (&r.observation_id, r)).collect();
                for f in &plan.files {
                    if f.stream.is_some() || f.app_exec_link {
                        continue;
                    }
                    if let Some(r) = by_id.get(&f.id).filter(|r| r.status == "Acquired")
                        && let (Some(path), Some(hash)) = (&r.relative_output_path, &r.sha256)
                    {
                        copies.insert(
                            (f.source_id.clone(), f.relative_path.clone()),
                            crate::entropy::CopyInput {
                                root: root.clone(),
                                path: paths::safe_join(&root, path)?,
                                sha256: hash.clone(),
                                before: f.before.clone(),
                            },
                        );
                    }
                }
            }
            let mut outputs = vec![root.clone()];
            if zip.is_some() || streaming || phases.is_some() {
                outputs.push(parent.clone());
            }
            if let Some(capture) = &early {
                outputs.push(capture.root.clone());
            }
            // Deferred filters run after the standard catalog, before preparing
            // metadata or allocating space for the extra files.
            progress.suspend(|| -> Result<()> {
                if let Some(settings) = &options.persistence {
                    // Stage hives beside a VHDX or E01 stage, not inside the container.
                    let work = options
                        .host_reserve
                        .as_ref()
                        .map_or(root.as_path(), |host| host.path.as_path());
                    crate::persistence::augment_with_copies(
                        plan,
                        settings,
                        &copies,
                        work,
                        options.threads,
                        options.quiet,
                    )?;
                }
                if let Some(mut settings) = options.entropy.clone() {
                    let mut entropy_outputs = outputs.clone();
                    entropy_outputs.push(parent.clone());
                    crate::entropy::exclude_output_paths(
                        &mut settings,
                        &plan.sources,
                        &entropy_outputs,
                    )?;
                    if !options.quiet {
                        ui::status(
                            "Selected artifacts acquired; starting deferred entropy analysis…",
                        );
                    }
                    crate::entropy::augment_with_copies(
                        plan,
                        &settings,
                        &root,
                        options.threads,
                        options.quiet,
                        &copies,
                    )?;
                }
                if let Some(mut settings) = options.unsigned_pe.clone() {
                    settings.outputs.extend(outputs.iter().cloned());
                    if !options.quiet {
                        ui::status("Checking EXE signatures and Windows catalogs…");
                    }
                    crate::unsigned_pe::augment_with_copies(
                        plan,
                        &settings,
                        options.threads,
                        options.quiet,
                        &copies,
                    )?;
                }
                if let Some(mut settings) = options.file_scan.clone() {
                    settings.outputs.extend(outputs);
                    if !options.quiet {
                        ui::status("Scanning files with YARA after catalog acquisition…");
                    }
                    crate::yara_scan::files::augment_with_copies(
                        plan,
                        &settings,
                        &copies,
                        file_rules.take(),
                        options.threads,
                        options.quiet,
                    )?;
                }
                if let Some(report) = &mut plan.persistence {
                    report.corroborate(&signals, &plan.sources, plan.file_scan.as_ref());
                    if !options.quiet {
                        report.print();
                    }
                }
                Ok(())
            })?;
            if streaming {
                // The bytes of earlier uploads are immutable. A late hunt may
                // observe a newer generation. Keep both hashes in the hunt
                // report, without imposing a retroactive acquisition digest.
                let rows = records
                    .lock()
                    .map_err(|_| anyhow::anyhow!("Record state poisoned"))?;
                record_changed_uploads(plan, &rows);
            }
            #[cfg(windows)]
            if capture_metadata {
                metadata::augment_new_streams(plan, previous_ids.len())?;
            }
            if let Some(hook) = capacity.as_mut() {
                let update = hook(plan)?;
                reserve = update.reserve;
                host_reserve = update.host;
            }
            progress.set_length(plan.files.len() as u64);
        }
        let sources: HashMap<_, _> = plan.sources.iter().map(|s| (s.id.clone(), s)).collect();
        let files: Vec<_> = plan
            .files
            .iter()
            .filter(|f| section != 2 || !previous_ids.contains(&f.id))
            .cloned()
            .collect();
        for (priority, batch) in crate::ordering::batches(&files, options.ntfs_metadata) {
            if (section == 0 && priority > 5) || (section == 1 && priority <= 5) {
                continue;
            }
            if let Some(inventory) = ntfs_metadata.as_mut() {
                for snapshot in metadata::prepare(plan, &batch) {
                    if snapshot_keys.insert((
                        snapshot.source_id.clone(),
                        snapshot.relative_output_path.clone(),
                    )) {
                        if snapshot.attributes.is_some_and(|a| a & 0x200 != 0) {
                            sparse_sources
                                .insert((snapshot.source_id.clone(), snapshot.source_path.clone()));
                        }
                        inventory.push(snapshot);
                    }
                }
            }
            if !options.quiet {
                progress.suspend(|| {
                    ui::field(
                        "Acquisition stage",
                        if section == 2 && options.unsigned_pe.is_some() {
                            "Additional files selected by EXE signature analysis and other hunts"
                        } else if section == 2 {
                            match (options.entropy.is_some(), options.file_scan.is_some()) {
                                (true, true) => "Additional persistence, entropy and YARA files",
                                (false, true) => "Additional persistence and YARA files",
                                (true, false) => "Additional persistence and entropy files",
                                (false, false) => "Files started by persistence entries",
                            }
                        } else {
                            crate::ordering::LABELS[priority]
                        },
                    )
                });
            }
            pool.install(|| {
                batch
                    .par_iter()
                    .for_each_init(HashMap::new, |raw_cache, item| {
                        let source = sources[&item.source_id];
                        if options.verbose && !options.quiet {
                            let mut path = item.source_path.display().to_string();
                            if let Some(stream) = &item.stream {
                                path.push(':');
                                path.push_str(stream);
                            }
                            ui::field("Copying", path);
                        } else if !options.quiet {
                            progress.set_message(ui::progress_message(
                                &format!("{}/{}", source.id, item.relative_path.display()),
                                item.before.as_ref().map(|m| m.size),
                            ));
                        }
                        let record = acquire_one_inner(
                            &root,
                            source,
                            item,
                            reserve,
                            raw_cache,
                            DestinationPolicy {
                                html_summary: options.html_summary.as_deref(),
                                remote: options.remote.as_ref(),
                                native_ntfs: options.ntfs_metadata,
                                phased_s3: phases.is_some(),
                                hybrid,
                                zip,
                                source_sparse: sparse_sources.contains(&(
                                    source.id.clone(),
                                    item.source_path.display().to_string(),
                                )),
                                host_reserve: host_reserve.as_ref(),
                            },
                        );
                        let checkpoint = match zip {
                            Some(sink) => sink.checkpoint(&record),
                            None => journal
                                .lock()
                                .map_err(|_| anyhow::anyhow!("Journal poisoned"))
                                .and_then(|mut j| j.append(&record)),
                        };
                        if let Err(e) = checkpoint
                            && let Ok(mut failures) = journal_errors.lock()
                        {
                            failures.push(format!("{e:#}"));
                        }
                        if let Ok(mut v) = records.lock() {
                            v.push(record);
                        }
                        progress.inc(1);
                    })
            });
        }
        if section == 0
            && let Some(phases) = phases
        {
            let rows = records
                .lock()
                .map_err(|_| anyhow::anyhow!("Record state poisoned"))?;
            let discovery_failed = plan
                .issues
                .iter()
                .any(|issue| matches!(issue.status.as_str(), "Failed" | "Unsupported"));
            phases.hot_disk(&root, &rows, discovery_failed)?;
        }
    }
    progress.finish_and_clear();
    if let Some(zip) = zip {
        if !options.quiet {
            ui::status("Verifying ZIP payloads…");
        }
        let mut rows = records
            .lock()
            .map_err(|_| anyhow::anyhow!("Record state poisoned"))?;
        let mut journal = journal
            .lock()
            .map_err(|_| anyhow::anyhow!("Journal poisoned"))?;
        let disk_files: HashMap<_, _> = plan.files.iter().map(|f| (f.id.as_str(), f)).collect();
        let mut archive = zip.finish_payloads()?;
        for row in rows.iter_mut() {
            let Some(item) = disk_files.get(row.observation_id.as_str()) else {
                continue; // Early memory records are journaled during capture.
            };
            if let Some(path) = &row.relative_output_path {
                let (size, hash) = zip.read_digest(&mut archive, path)?;
                ensure!(
                    size == row.bytes_read && row.sha256.as_ref() == Some(&hash),
                    "ZIP payload failed SHA-256 verification: {path}"
                );
                // As in a directory collection, the bytes of a failed read are
                // checked but the observation is not reported as verified.
                row.verified = row.status != "Failed";
                // Deferred file analysis can observe a newer source generation
                // after this member has already been streamed into the archive.
                if row.status == "Acquired"
                    && item
                        .expected_sha256
                        .as_ref()
                        .is_some_and(|expected| expected != &hash)
                {
                    row.status = "Partial".into();
                    row.reason = format!(
                        "Archived bytes differ from the {} analysis SHA-256; captured version retained",
                        item.analysis_name()
                    );
                }
            }
            journal.append(row)?;
        }
    }
    journal
        .lock()
        .map_err(|_| anyhow::anyhow!("Manifest journal mutex poisoned"))?
        .finish()?;
    let failures = journal_errors
        .lock()
        .map_err(|_| anyhow::anyhow!("Journal error state poisoned"))?;
    if !failures.is_empty() {
        // A lost remote connection fails every later record the same way.
        let mut distinct = std::collections::BTreeMap::<&str, usize>::new();
        for failure in failures.iter() {
            *distinct.entry(failure.as_str()).or_default() += 1;
        }
        let summary: Vec<String> = distinct
            .iter()
            .map(|(message, count)| {
                if *count > 1 {
                    format!("{message} ({count} records)")
                } else {
                    (*message).to_owned()
                }
            })
            .collect();
        bail!(
            "Cannot seal collection because manifest writing failed: {}",
            summary.join("; ")
        );
    }
    let records = records
        .lock()
        .map_err(|_| anyhow::anyhow!("Record state poisoned"))?;
    let mut summary = Summary {
        schema_version: 1,
        run_id,
        case_metadata: options.case.metadata.clone(),
        version: env!("CARGO_PKG_VERSION").into(),
        started_utc: started,
        finished_utc: utc_now(),
        completeness: crate::model::COMPLETE_STATE.into(),
        collected: 0,
        partial: 0,
        failed: 0,
        discovery_errors: plan
            .issues
            .iter()
            .filter(|i| i.status == "Failed" || i.status == "Unsupported")
            .count() as u64,
        bytes_acquired: 0,
        catalog_sha256: plan.catalog_sha256.clone(),
        retried_files: 0,
        collected_after_retry: 0,
        file_error_groups: file_error_groups(&records),
        metadata_errors: 0,
        live_info_failed_providers: live_info.as_ref().map_or(0, |r| r.failures()),
        process_scan_status,
    };
    for record in records.iter() {
        if record.source_read_retries > 0 {
            summary.retried_files += 1;
            if matches!(record.status.as_str(), "Acquired" | "Transferred") {
                summary.collected_after_retry += 1;
            }
        }
        match record.status.as_str() {
            "Acquired" | "Transferred" => summary.collected += 1,
            "Partial" => summary.partial += 1,
            "Failed" => summary.failed += 1,
            _ => {}
        }
        summary.bytes_acquired = summary
            .bytes_acquired
            .checked_add(record.bytes_read)
            .context("Summary size overflow")?;
    }
    if options.remote.is_some() {
        summary.completeness = "PendingServerReadbackVerification".into();
    }
    let analysis_version_mismatches = if streaming || zip.is_some() {
        let expected: HashMap<_, _> = plan
            .files
            .iter()
            .filter_map(|f| f.expected_sha256.as_ref().map(|h| (&f.id, h)))
            .collect();
        records
            .iter()
            .filter(|r| {
                expected
                    .get(&r.observation_id)
                    .is_some_and(|h| r.sha256.as_ref() != Some(*h))
            })
            .count()
    } else {
        0
    };
    if analysis_version_mismatches > 0 {
        ui::diagnostic(format_args!(
            "{analysis_version_mismatches} streamed files differed from later file analysis; consult HashMatchesAnalysis in the scan reports"
        ));
    }
    if analysis_version_mismatches > 0
        || plan
            .persistence
            .as_ref()
            .is_some_and(|report| report.status != "Complete")
        || summary.failed > 0
        || summary.partial > 0
        || summary.discovery_errors > 0
        || summary.live_info_failed_providers > 0
        || summary
            .process_scan_status
            .as_deref()
            .is_some_and(|s| s != "Success")
    {
        summary.completeness = "Partial".into();
    }
    ensure!(
        records.len()
            == plan.files.len() + usize::from(plan.memory_requested) + pagefile_records.len(),
        "Not every planned task produced a result"
    );
    let membership: HashMap<_, _> = plan.files.iter().map(|f| (&f.id, &f.artifacts)).collect();
    let mut coverage = csv::Writer::from_writer(new_record("Coverage.csv")?);
    let mut report_coverage = Vec::new();
    let mut emit_coverage = |family: FamilyCoverage| -> Result<()> {
        coverage.serialize(&family)?;
        if options.html_summary.is_some() {
            report_coverage.push(family);
        }
        Ok(())
    };
    for planned in &plan.coverage {
        let mut family = FamilyCoverage {
            source_id: planned.source_id.clone(),
            artifact_id: planned.artifact_id.clone(),
            planned: planned.discovered,
            acquired: 0,
            partial: 0,
            failed: 0,
            not_present: 0,
            status: planned.status.clone(),
            reason: planned.reason.clone(),
        };
        for record in records.iter().filter(|r| {
            r.source_id == planned.source_id
                && membership
                    .get(&r.observation_id)
                    .is_some_and(|ids| ids.contains(&planned.artifact_id))
        }) {
            match record.status.as_str() {
                "Acquired" | "Transferred" => family.acquired += 1,
                "Partial" => family.partial += 1,
                "Failed" => family.failed += 1,
                "NotPresent" => family.not_present += 1,
                _ => {}
            }
        }
        if family.status != "Excluded" {
            let discovery_failed = plan.issues.iter().any(|i| {
                i.source_id == planned.source_id
                    && (i.status == "Failed" || i.status == "Unsupported")
            });
            if family.failed > 0 || family.partial > 0 || discovery_failed {
                family.status = "Partial".into();
                family.reason="Acquisition or discovery was incomplete; consult the manifest and discovery issues".into();
            } else if family.acquired > 0 {
                family.status = if streaming { "Transferred" } else { "Acquired" }.into();
                if !family.reason.starts_with("Collection policy omitted") {
                    family.reason = if streaming { "All selected members streamed; server readback remains pending" } else { "All selected members were copied and hash-verified; format/atomic consistency is not established" }.into();
                }
            } else if family.not_present > 0 {
                family.status = "NotPresent".into();
                family.reason = "Raw candidates were not present".into();
            }
        }
        emit_coverage(family)?;
    }
    if plan.memory_requested {
        emit_coverage(FamilyCoverage {
            source_id: "Memory".into(),
            artifact_id: "windows.memory".into(),
            planned: 1,
            acquired: u64::from(
                memory_record
                    .as_ref()
                    .is_some_and(|r| matches!(r.status.as_str(), "Acquired" | "Transferred")),
            ),
            partial: u64::from(
                memory_record
                    .as_ref()
                    .is_some_and(|r| r.status == "Partial"),
            ),
            failed: u64::from(memory_record.as_ref().is_none_or(|r| r.status == "Failed")),
            not_present: 0,
            status: memory_record
                .as_ref()
                .map_or("Failed", |r| r.status.as_str())
                .into(),
            reason: memory_record
                .as_ref()
                .map_or("RAM capture missing", |r| r.reason.as_str())
                .into(),
        })?;
    }
    for row in &pagefile_records {
        emit_coverage(FamilyCoverage {
            source_id: row.source_id.clone(),
            artifact_id: row.artifact_ids.clone(),
            planned: 1,
            acquired: u64::from(matches!(row.status.as_str(), "Acquired" | "Transferred")),
            partial: u64::from(row.status == "Partial"),
            failed: u64::from(row.status == "Failed"),
            not_present: u64::from(row.status == "NotPresent"),
            status: row.status.clone(),
            reason: row.reason.clone(),
        })?;
    }
    coverage.flush()?;
    journal
        .lock()
        .map_err(|_| anyhow::anyhow!("Journal poisoned"))?
        .finish()?;
    if let Some(snapshots) = ntfs_metadata.as_mut() {
        if !options.quiet {
            ui::status(
                if options.remote.is_some() || phases.is_some() || zip.is_some() {
                    "Sealing NTFS metadata inventory…"
                } else {
                    "Restoring NTFS metadata and original permissions…"
                },
            );
        }
        if options.remote.is_some() || phases.is_some() || zip.is_some() {
            summary.metadata_errors = metadata::remote_inventory(snapshots, &records) as u64;
        } else {
            summary.metadata_errors = metadata::restore(&root, snapshots, &records) as u64;
        }
        if summary.metadata_errors > 0 {
            summary.completeness = "Partial".into();
        }
        metadata::write_inventory(&root.join(paths::RECORDS_DIR), snapshots)?;
    }
    if let Some(report) = &plan.entropy_scan {
        crate::entropy::write_report_with(report, &records, new_scan_result)?;
    }
    if let Some(report) = &plan.unsigned_pe {
        report.write_reports(&records, new_scan_result)?;
    }
    if let Some(report) = &plan.file_scan {
        report.write_reports(&records, new_scan_result)?;
    }
    if let Some(report) = &plan.persistence {
        report.write_reports(new_scan_result)?;
    }
    if deferred {
        write_json_new(&root.join(paths::record("Plan.json")), plan)?;
    }
    let mut discovery = csv::Writer::from_writer(new_record("DiscoveryIssues.csv")?);
    for issue in &plan.issues {
        discovery.serialize(issue)?;
    }
    discovery.flush()?;
    write_json_new(&root.join(paths::record("Summary.json")), &summary)?;
    let (_, manifest_hash) = hash_file(&root.join(paths::record("Manifest.jsonl")))?;
    let mut metadata = std::collections::BTreeMap::new();
    let mut seal = |name: String| -> Result<()> {
        let digest = hash_file(&root.join(&name))?.1;
        metadata.insert(name, digest);
        Ok(())
    };
    seal("client_info.json".into())?;
    for name in [
        "Plan.json",
        "Run.json",
        "Manifest.jsonl",
        "Manifest.csv",
        "Coverage.csv",
        "DiscoveryIssues.csv",
        "Errors.csv",
        "Summary.json",
    ] {
        seal(paths::record(name))?;
    }
    if plan.memory_requested {
        // The RAM dump (Memory.dmp or Memory.zdmp) and paired pagefiles are manifest
        // payloads; everything else under Memory/ is sealed as metadata.
        let payloads: Vec<&str> = memory_record
            .iter()
            .chain(&pagefile_records)
            .filter_map(|r| r.relative_output_path.as_deref())
            .map(|p| p.strip_prefix("Early/").unwrap_or(p))
            .collect();
        for entry in fs::read_dir(root.join("Memory"))? {
            let entry = entry?;
            let name = format!("Memory/{}", entry.file_name().to_string_lossy());
            if !payloads.contains(&name.as_str()) {
                seal(name)?;
            }
        }
    }
    if deferred {
        seal(paths::record("InitialPlan.json"))?;
    }
    if plan.file_scan.is_some() {
        for name in crate::yara_scan::files::REPORT_FILES {
            seal(paths::scan_result(name))?;
        }
    }
    if let Some(report) = &plan.persistence {
        let wmi = report
            .has_wmi_text()
            .then_some(crate::persistence::WMI_FILE);
        for name in crate::persistence::REPORT_FILES.into_iter().chain(wmi) {
            seal(paths::scan_result(name))?;
        }
    }
    if plan.unsigned_pe.is_some() {
        for name in crate::unsigned_pe::FILES {
            seal(paths::scan_result(name))?;
        }
    }
    if plan.entropy_scan.is_some() {
        for name in crate::entropy::FILES {
            seal(paths::scan_result(name))?;
        }
    }
    if options.process_scan.is_some() {
        let reports = root.join(paths::scan_result(crate::yara_scan::COLLECTION_FOLDER));
        for entry in walkdir::WalkDir::new(reports).follow_links(false) {
            let entry = entry?;
            if entry.file_type().is_dir() {
                continue;
            }
            ensure!(
                entry.file_type().is_file() && !platform::is_reparse_directory(entry.path()),
                "Unsafe process-scan report"
            );
            seal(paths::relative_text(entry.path().strip_prefix(&root)?)?)?;
        }
    }
    if capture_metadata {
        for name in metadata::FILES {
            seal(paths::record(name))?;
        }
    }
    if let Some(info) = &live_info {
        for name in &info.files {
            seal(name.clone())?;
        }
    }
    write_json_new(
        &root.join(paths::record("Seal.json")),
        &serde_json::json!({"SchemaVersion":1,"RunId":summary.run_id,"ManifestSHA256":manifest_hash,"MetadataSHA256":metadata,"SealedUTC":utc_now(),"Signature":"NotConfigured"}),
    )?;
    if let Some(report) = &options.html_summary {
        // The final plan includes late scan matches. Capture the sealed inventory
        // before the ZIP workspace or mounted evidence disk goes away.
        // All copies have finished and released their writer locks. Reuse the
        // acquisition pool here so Sigma correlations respect -T and never
        // initialize a second, machine-wide Rayon pool after sealing.
        pool.install(|| {
            report.capture(
                &root,
                plan,
                &records,
                &report_coverage,
                live_info.as_ref(),
                &metadata,
            );
        });
    }
    let report_directory =
        !options.ntfs_metadata && options.remote.is_none() && phases.is_none() && zip.is_none();
    let mut file_count = 0u64;
    let mut output_bytes = 0u64;
    if report_directory && (!options.quiet || options.html_summary.is_some()) {
        for entry in walkdir::WalkDir::new(&root).follow_links(false) {
            let entry = entry?;
            if entry.file_type().is_file() {
                file_count += 1;
                output_bytes = output_bytes
                    .checked_add(entry.metadata()?.len())
                    .context("Output size overflow")?;
            }
        }
    }
    if report_directory && let Some(report) = &options.html_summary {
        report.saved(&root.to_string_lossy(), Some(file_count), output_bytes);
    }
    if !options.quiet {
        ui::blank_line();
        ui::heading("Results Summary:");
        ui::field("Collected", ui::count(summary.collected));
        ui::field("Partial", ui::count(summary.partial));
        ui::field("Failed", ui::count(summary.failed));
        if let Some(policy) = plan.policy.as_ref().filter(|p| p.omitted > 0) {
            ui::field("Omitted by policy", ui::count(policy.omitted));
        }
        if summary.retried_files > 0 {
            ui::field(
                "Files retried",
                format!(
                    "{} ({} collected after retry)",
                    ui::count(summary.retried_files),
                    ui::count(summary.collected_after_retry)
                ),
            );
        }
        if !summary.file_error_groups.is_empty() {
            ui::heading("File errors:");
            for group in summary.file_error_groups.iter().take(8) {
                ui::status(&format!(
                    "  {} × {} (e.g. {})",
                    ui::count(group.count),
                    group.reason,
                    group.example
                ));
            }
            if summary.file_error_groups.len() > 8 {
                ui::status(&format!(
                    "  {} more error types in {}",
                    summary.file_error_groups.len() - 8,
                    paths::record("Summary.json")
                ));
            }
            ui::status(&format!(
                "  See {} for every affected file.",
                paths::record("Errors.csv")
            ));
        }
        ui::field("Discovery errors", ui::count(summary.discovery_errors));
        if let Some(info) = &live_info {
            ui::field("Live-info datasets", ui::count(info.entries.len() as u64));
            ui::field(
                "Live-info failures",
                ui::count(summary.live_info_failed_providers),
            );
        }
        if capture_metadata {
            ui::field("Metadata errors", ui::count(summary.metadata_errors));
        }
        if report_directory {
            ui::field(
                "Results saved",
                format!(
                    "{}/ ( {} files / {} )",
                    root.display(),
                    ui::count(file_count),
                    human_bytes(output_bytes)
                ),
            );
            crate::reduction::print(plan.source_volume_used_bytes, output_bytes);
        }
        if let Some(report) = &plan.persistence {
            ui::field(
                "Persistence hunt",
                format!(
                    "{} ({} suspicious, {} to review, {} inventory, {} files added, see {})",
                    report.status,
                    report.alerts,
                    report.needs_review,
                    report.inventory,
                    report.selected_new,
                    paths::scan_result("Persistence.csv")
                ),
            );
        }
        if let Some(report) = &plan.unsigned_pe {
            ui::field(
                "EXE signature scan",
                format!(
                    "{} candidates including {} signatures to review (see {})",
                    ui::count(report.candidates()),
                    ui::count(report.sources.iter().map(|s| s.signature_review).sum()),
                    paths::scan_result("UnsignedPE.csv")
                ),
            );
        }
        if let Some(scan) = &plan.file_scan {
            ui::field(
                "File YARA scan",
                format!(
                    "{} ({} matched files, see {})",
                    scan.status,
                    scan.matched_files,
                    paths::scan_result("YaraFileDetections.csv")
                ),
            );
        }
        if let Some(status) = &summary.process_scan_status {
            ui::field(
                "Process scan",
                format!(
                    "{status} (see {}/)",
                    paths::scan_result(crate::yara_scan::COLLECTION_FOLDER)
                ),
            );
        }
        ui::field("Completeness", ui::state_label(&summary.completeness));
        ui::field(
            "Elapsed",
            format_args!("{}s", timer.elapsed().as_secs_f64().round()),
        );
    }
    if owned_early
        && options.remote.is_none()
        && let Some(capture) = early
    {
        capture.cleanup()?;
    }
    Ok((root, summary))
}

fn record_changed_uploads(plan: &mut Plan, records: &[Record]) {
    let sent: HashMap<_, _> = records
        .iter()
        .filter(|r| r.status == "Transferred")
        .filter_map(|r| r.sha256.as_ref().map(|h| (&r.observation_id, h)))
        .collect();
    for item in &mut plan.files {
        let Some(original) = sent.get(&item.id) else {
            continue;
        };
        if item
            .expected_sha256
            .as_ref()
            .is_some_and(|hash| hash != *original)
        {
            plan.issues.push(crate::model::Issue {
                source_id: item.source_id.clone(),
                path: item.relative_path.display().to_string(),
                status: "Failed".into(),
                reason: format!("{} analysis observed different content after upload. See HashMatchesAnalysis in the scan report.", item.analysis_name()),
            });
            item.expected_sha256 = None;
        }
    }
}

const LIVE_SOURCE_MISSING: &str =
    "Live file no longer present after discovery (possibly rotated or removed)";

fn file_error_groups(records: &[Record]) -> Vec<FileErrorGroup> {
    let mut groups = HashMap::<&str, FileErrorGroup>::new();
    for row in records
        .iter()
        .filter(|r| matches!(r.status.as_str(), "Partial" | "Failed"))
    {
        let detail = row.reason.as_str();
        let reason = if detail.contains(LIVE_SOURCE_MISSING) {
            LIVE_SOURCE_MISSING
        } else if cfg!(windows)
            && (detail.contains("(os error 32)") || detail.contains("(os error 33)"))
        {
            "File locked or in use"
        } else if detail.contains("Reparse-point payload") || detail.contains("Raw reparse-backed")
        {
            "Unsupported reparse-point payload"
        } else if detail.contains("UnexpectedEof")
            || detail.contains("failed to fill whole buffer")
            || detail.contains("ended before its declared size")
            || detail.contains("ended before its opening size")
        {
            "Unexpected end of input"
        } else if detail.contains("Permission denied (os error 13)")
            || cfg!(windows) && detail.contains("(os error 5)")
        {
            "Access denied"
        } else if detail.is_empty() {
            "Unspecified file error"
        } else {
            detail
        };
        let mut example = row.source_path.clone();
        if let Some(stream) = &row.stream_name {
            example.push(':');
            example.push_str(stream);
        }
        let group = groups.entry(reason).or_insert_with(|| FileErrorGroup {
            count: 0,
            reason: reason.to_owned(),
            example: example.clone(),
        });
        group.count += 1;
        if example < group.example {
            group.example = example;
        }
    }
    let mut values: Vec<_> = groups.into_values().collect();
    values.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.reason.cmp(&b.reason)));
    values
}

pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

pub fn clip_label(text: &str, width: usize) -> String {
    use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};
    let clean: String = text
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    let truncated = clean.width() > width;
    let limit = if truncated {
        width.saturating_sub(1)
    } else {
        width
    };
    let mut result = String::new();
    let mut used = 0;
    for c in clean.chars() {
        let cells = c.width().unwrap_or(0);
        if used + cells > limit {
            break;
        }
        result.push(c);
        used += cells;
    }
    if truncated && width > 0 {
        result.push('…');
    }
    result
}

pub(crate) fn commit_payload(from: &Path, to: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::{ffi::CString, os::unix::ffi::OsStrExt};
        let from = CString::new(from.as_os_str().as_bytes())?;
        let to = CString::new(to.as_os_str().as_bytes())?;
        // Use the kernel entry point: musl does not export a renameat2 wrapper.
        // SAFETY: both paths are NUL-terminated; AT_FDCWD uses absolute owned paths.
        let code = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                from.as_ptr(),
                libc::AT_FDCWD,
                to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if code != 0 {
            return Err(io::Error::last_os_error()).context("Cannot exclusively commit payload");
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let a: Vec<u16> = from.as_os_str().encode_wide().chain(Some(0)).collect();
        let b: Vec<u16> = to.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: both paths are valid NUL-terminated strings; MoveFileW does not overwrite.
        ensure!(
            // SAFETY: both buffers are owned NUL-terminated absolute paths.
            unsafe { windows_sys::Win32::Storage::FileSystem::MoveFileW(a.as_ptr(), b.as_ptr()) }
                != 0,
            "Cannot exclusively commit payload: {}",
            io::Error::last_os_error()
        );
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        use std::{ffi::CString, os::unix::ffi::OsStrExt};
        let from = CString::new(from.as_os_str().as_bytes())?;
        let to = CString::new(to.as_os_str().as_bytes())?;
        // SAFETY: both paths are NUL-terminated; RENAME_EXCL refuses existing destinations.
        if unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) } != 0 {
            return Err(io::Error::last_os_error()).context("Cannot exclusively commit payload");
        }
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        fs::hard_link(from, to)
            .context("Destination must support exclusive hard-link commits on this platform")?;
        fs::remove_file(from)?;
        Ok(())
    }
}

fn process_scan(
    root: &Path,
    config: &crate::yara_scan::Options,
    signals: &mut crate::persistence::triage::YaraEvidence,
) -> Result<(String, Option<crate::yara_scan::Prepared>)> {
    let mut config = config.clone();
    // The scanner creates YaraScan exclusively. Other reports are written later.
    fs::create_dir(root.join(paths::SCAN_RESULTS_DIR))?;
    config.output = root.join(paths::scan_result(crate::yara_scan::COLLECTION_FOLDER));
    config.quiet = true;
    Ok(match crate::yara_scan::run_for_collection(&config) {
        Ok((code, prepared, matches)) => {
            signals.process_hits(matches);
            (
                (if code == 0 { "Success" } else { "Partial" }).into(),
                Some(prepared),
            )
        }
        Err(error) => {
            fs::create_dir_all(&config.output)?;
            platform::protect_output_root(&config.output)?;
            write_json_new(
                &config.output.join("Failure.json"),
                &serde_json::json!({"Status":"Failed","Error":format!("{error:#}")}),
            )?;
            ("Failed".into(), None)
        }
    })
}

#[cfg(test)]
mod commit_tests {
    use super::commit_payload;
    use std::fs;

    #[test]
    fn missing_after_discovery_is_retried_only_for_a_known_live_file() {
        use crate::{catalog::Rules, discovery};
        let tmp = tempfile::tempdir().unwrap();
        let input = tmp.path().join("input");
        fs::create_dir(&input).unwrap();
        let path = input.join("SystemIndex.3.gthr");
        fs::write(&path, "old log").unwrap();
        let rules = Rules::load("SchemaVersion: 1\nArtifacts:\n - {Id: windows.system-logs.search, Name: File, Category: Test, Patterns: ['*.gthr']}").unwrap();
        let mut source = discovery::directory_source(&input, "C", "TEST").unwrap();
        source.live = true;
        let plan = discovery::build_plan(vec![source.clone()], &rules, &[], false).unwrap();
        let mut item = plan.files[0].clone();
        assert_eq!(crate::ordering::disk_priority(&item), 0);
        // Rotation has already finished. The next log must not be substituted.
        fs::rename(&path, input.join("archived")).unwrap();
        fs::write(input.join("SystemIndex.4.gthr"), "new log").unwrap();
        for (name, live, retries) in [
            ("live", true, 2),
            ("frozen", false, 0),
            ("optional", true, 0),
        ] {
            source.live = live;
            if name == "optional" {
                item.before = None;
            }
            let dest = tmp.path().join(name);
            fs::create_dir(&dest).unwrap();
            let r = super::acquire_one(&dest, &source, &item, 0, &mut Default::default());
            assert_eq!(r.source_read_retries, retries);
            assert_eq!(r.bytes_read, 0);
            if name == "live" {
                assert_eq!(r.status, "Failed");
                assert_eq!(
                    super::file_error_groups(&[r])[0].reason,
                    super::LIVE_SOURCE_MISSING
                );
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn reused_gather_log_name_does_not_hide_the_loss_of_the_original() {
        use crate::{catalog::Rules, discovery};
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("SystemIndex.2.gthr");
        fs::write(&path, "old").unwrap();
        let mut source = discovery::directory_source(tmp.path(), "C", "TEST").unwrap();
        source.live = true;
        let rules = Rules::load("SchemaVersion: 1\nArtifacts:\n - {Id: windows.system-logs.search, Name: File, Category: Test, Patterns: ['*.gthr']}").unwrap();
        let plan = discovery::build_plan(vec![source.clone()], &rules, &[], false).unwrap();
        fs::rename(&path, tmp.path().join("old")).unwrap();
        fs::write(&path, "new").unwrap();
        let dest = tempfile::tempdir().unwrap();
        let r = super::acquire_one(
            dest.path(),
            &source,
            &plan.files[0],
            0,
            &mut Default::default(),
        );
        assert_eq!(r.status, "Partial", "{}", r.reason);
        assert!(r.reason.contains("identity changed"));
        assert_eq!(r.bytes_read, 3);
    }

    #[test]
    fn file_error_groups_count_remaining_observations_and_name_the_stream() {
        let mut journal = crate::pagefile::failure("TEST", "failed to fill whole buffer".into());
        journal.source_path = r"C:\$Extend\$UsnJrnl".into();
        journal.stream_name = Some("$J".into());
        let mut recovered = journal.clone();
        recovered.status = "Acquired".into();
        recovered.source_read_retries = 1;
        let mut alias = crate::pagefile::failure(
            "TEST",
            "Reparse-point payload is not acquired through native reads".into(),
        );
        alias.source_path = "alias".into();
        let groups = super::file_error_groups(&[journal, recovered, alias.clone(), alias]);
        assert_eq!(groups.len(), 2);
        assert_eq!(
            (groups[0].reason.as_str(), groups[0].count),
            ("Unsupported reparse-point payload", 2)
        );
        assert_eq!(
            (
                groups[1].reason.as_str(),
                groups[1].count,
                groups[1].example.as_str()
            ),
            ("Unexpected end of input", 1, r"C:\$Extend\$UsnJrnl:$J")
        );
    }

    #[test]
    fn live_copy_handles_growth_and_confirmed_truncation_while_open() {
        use crate::{catalog::Rules, discovery};
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("file");
        let mut source = discovery::directory_source(temp.path(), "C", "TEST").unwrap();
        source.live = true;
        let rules = Rules::load("SchemaVersion: 1\nArtifacts:\n - {Id: test.file, Name: File, Category: Test, Patterns: ['file']}").unwrap();
        for (initial, replacement, expected) in [
            ("abcd", "abcdef", "abcd"),
            ("abcd", "a", "a"),
            ("abcd", "", ""),
            ("", "ab", ""),
            ("", "", ""),
        ] {
            fs::write(&path, initial).unwrap();
            let plan = discovery::build_plan(vec![source.clone()], &rules, &[], false).unwrap();
            let mut bytes = Vec::new();
            let (before, after) = super::copy_source(
                &source,
                &plan.files[0],
                &mut Default::default(),
                false,
                &mut crate::pagefile::failure("TEST", String::new()),
                &mut bytes,
                |_, _| {
                    fs::write(&path, replacement)?;
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(bytes, expected.as_bytes());
            assert_eq!(before.size, initial.len() as u64);
            assert_eq!(after.size, replacement.len() as u64);
        }
    }

    #[test]
    fn reservation_notes_only_describe_copies_that_stopped_at_the_reservation() {
        let note = |max_bytes, size, copied| {
            let mut record = crate::pagefile::failure("TEST", String::new());
            super::note_reservation_limit(&mut record, max_bytes, size, copied);
            record.reason
        };
        assert!(note(Some(72), 99, 72).starts_with("Copied the first 72 bytes reserved"));
        // A live file that shrank during the copy ended before its reservation.
        assert_eq!(note(Some(72), 99, 60), "");
        assert_eq!(note(Some(72), 72, 72), "");
        assert_eq!(note(None, 99, 99), "");
    }

    #[test]
    fn live_logs_that_grow_after_planning_copy_their_max_size_reservation() {
        use crate::{
            catalog::{DEFAULT_CATALOG, Rules},
            discovery,
            selection::{self, Options, Policy},
        };
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("inetpub/logs/LogFiles/W3SVC1");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("u_ex261223.log");
        let planned = "#Fields: date time cs-method\n2026-12-23 00:00:00 GET\n";
        let rules = Rules::load(DEFAULT_CATALOG).unwrap();
        for live in [true, false] {
            fs::write(&path, planned).unwrap();
            let mut source = discovery::directory_source(temp.path(), "C", "TEST").unwrap();
            source.live = live;
            let options = Options {
                max_size: vec!["ServerRoles.IIS=1MiB".into()],
                ..Default::default()
            };
            let mut plan = discovery::build_plan_scoped(
                vec![source.clone()],
                &rules,
                &["windows.iis".to_owned()],
                false,
                Some(Policy::new(&rules, &options).unwrap()),
            )
            .unwrap();
            selection::apply(&mut plan, 0).unwrap();
            // macOS and Windows canonicalize the source root, so match the
            // volume-relative name rather than the temporary path.
            let item = plan
                .files
                .iter()
                .find(|f| f.relative_path.ends_with("u_ex261223.log"))
                .unwrap();
            assert_eq!(item.max_bytes, Some(planned.len() as u64));
            // IIS writes another line after planning.
            let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
            std::io::Write::write_all(&mut file, b"2026-12-23 00:00:01 GET\n").unwrap();
            drop(file);
            let mut record = crate::pagefile::failure("TEST", String::new());
            let mut bytes = Vec::new();
            let result = super::copy_source(
                &source,
                item,
                &mut Default::default(),
                false,
                &mut record,
                &mut bytes,
                |_, _| Ok(()),
            );
            if live {
                result.unwrap();
                assert_eq!(bytes, planned.as_bytes());
                assert!(record.reason.contains("reserved by --max-size"));
            } else {
                // Offline evidence must not change after planning.
                assert!(result.unwrap_err().to_string().contains("--max-size"));
                assert!(bytes.is_empty());
            }
        }
    }

    #[test]
    fn exclusive_commit_never_overwrites_an_existing_payload() {
        let t = tempfile::tempdir().unwrap();
        let from = t.path().join("pending");
        let to = t.path().join("existing");
        fs::write(&from, b"new bytes").unwrap();
        fs::write(&to, b"original evidence").unwrap();
        assert!(commit_payload(&from, &to).is_err());
        assert_eq!(fs::read(&from).unwrap(), b"new bytes");
        assert_eq!(fs::read(&to).unwrap(), b"original evidence");
    }

    #[test]
    fn exclusive_commit_preserves_bytes_and_removes_only_the_pending_name() {
        let t = tempfile::tempdir().unwrap();
        let from = t.path().join("pending");
        let to = t.path().join("payload");
        fs::write(&from, b"captured bytes").unwrap();
        commit_payload(&from, &to).unwrap();
        assert!(!from.exists());
        assert_eq!(fs::read(&to).unwrap(), b"captured bytes");
    }
}
