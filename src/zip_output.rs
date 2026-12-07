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
    collect::{self, Options, hash_reader},
    discovery::same_version,
    model::{Plan, PlannedFile, Record, Source, Summary, hex, utc_now},
    paths, platform,
    raw::RawVolume,
    ui,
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

// Check the reserve against compressed output, including the central directory.
struct DiskFile {
    file: File,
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
    zip: &'a mut ZipWriter<DiskFile>,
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
    let mut file = &zip.get_ref().context("ZIP writer closed")?.file;
    file.set_len(file.stream_position()?)?;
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
) -> Result<ZipWriter<DiskFile>> {
    let disk = zip.get_ref().context("ZIP writer closed")?;
    let scratch = disk.parent.join("captured-prefix.zip");
    let saved = DiskFile {
        file: File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&scratch)?,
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
    drop(saved);
    fs::remove_file(scratch)?;
    Ok(zip)
}

pub(crate) struct Sink {
    path: PathBuf,
    run: String,
    writer: Mutex<Option<ZipWriter<DiskFile>>>,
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

    pub(crate) fn acquire(
        &self,
        mut row: Record,
        source: &Source,
        item: &PlannedFile,
        cache: &mut HashMap<PathBuf, RawVolume>,
    ) -> Record {
        let result = (|| -> Result<()> {
            let relative = crate::sftp::relative_payload(item)?;
            let mut lock = self
                .writer
                .lock()
                .map_err(|_| anyhow::anyhow!("ZIP writer poisoned"))?;
            // A destination failure invalidates the archive. A source failure can
            // still leave a useful prefix and must not discard other observations.
            let mut zip = lock
                .take()
                .context("ZIP writer stopped after an output error")?;
            let options = member_options(
                item.before.as_ref().and_then(|b| b.modified_ns.as_deref()),
                true,
            );
            let member_name = format!("{}/{relative}", self.run);
            zip.start_file(&member_name, options)?;
            let mut writer = HashWriter {
                zip: &mut zip,
                digest: Sha256::new(),
                bytes: 0,
                write_failed: false,
            };
            let copied = collect::copy_source(
                source,
                item,
                cache,
                cfg!(windows),
                &mut row.method,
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
                    row.logical_size = Some(before.size);
                    row.changed_during_read = !same_version(&before, &after)
                        || item
                            .before
                            .as_ref()
                            .is_some_and(|p| !same_version(p, &before));
                    row.created_utc = before.created_ns;
                    row.modified_utc = before.modified_ns;
                    row.accessed_utc = before.accessed_ns;
                    row.source_file_id = before.identity;
                    if row.changed_during_read {
                        row.status = "Partial".into();
                        row.reason = "Source metadata changed since planning or during acquisition; captured bytes retained".into();
                    } else {
                        row.status = "Acquired".into();
                    }
                    relative
                }
                Err(e) if size == 0 => {
                    discard_last_member(&mut zip)?;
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
                    *lock = Some(zip);
                    return Ok(());
                }
                Err(e) => {
                    let partial = partial_path(&relative, &item.id);
                    zip = preserve_partial(zip, &member_name, &format!("{}/{partial}", self.run))?;
                    row.reason =
                        format!("{e:#}; retained the first {size} bytes under a .partial name");
                    partial
                }
            };
            row.relative_output_path = Some(relative);
            row.bytes_read = size;
            row.sha256 = Some(hash);
            *lock = Some(zip);
            Ok(())
        })();
        if let Err(e) = result {
            row.reason = format!("{e:#}");
        }
        row.finished_utc = utc_now();
        row
    }

    pub(crate) fn finish_payloads(&self) -> Result<ZipArchive<File>> {
        let zip = self
            .writer
            .lock()
            .map_err(|_| anyhow::anyhow!("ZIP writer poisoned"))?
            .take()
            .context("Cannot finalize ZIP after an archive write failure")?;
        zip.finish()?.file.sync_all()?;
        Ok(ZipArchive::new(File::open(&self.path)?)?)
    }
    pub(crate) fn read_digest(
        &self,
        archive: &mut ZipArchive<File>,
        relative: &str,
    ) -> Result<(u64, String)> {
        hash_reader(archive.by_name(&format!("{}/{relative}", self.run))?)
            .with_context(|| format!("Reading ZIP member {relative}"))
    }
}

pub fn check_destination(output: &Path) -> Result<()> {
    match output.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(_) => anyhow::bail!("ZIP destination already exists: {}", output.display()),
        Err(e) => Err(e).with_context(|| format!("Checking ZIP destination {}", output.display())),
    }
}

pub fn collect(plan: &Plan, output: &Path, options: &Options) -> Result<Summary> {
    check_destination(output)?;
    let output = paths::resolve_future(output)?;
    for source in &plan.sources {
        ensure!(
            source.live || (!output.starts_with(&source.root) && !source.root.starts_with(&output)),
            "ZIP destination and source trees must not overlap"
        );
    }
    let parent = output
        .parent()
        .context("ZIP destination requires a parent directory")?;
    fs::create_dir_all(parent)?;
    let work = tempfile::Builder::new()
        .prefix(".kumade-zip-")
        .tempdir_in(parent)?;
    platform::protect_output_root(work.path())?;
    let partial = work.path().join("collection.zip.partial");
    let open = |file| DiskFile {
        file,
        parent: work.path().to_owned(),
        reserve: options.reserve_bytes,
        allowance: 0,
    };
    let run = paths::run_name(
        plan.sources
            .first()
            .map_or("UnknownComputer", |s| &s.computer),
        &plan.created_utc,
    )?;
    let mut create = File::options();
    create.create_new(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        create.mode(0o600);
    }
    let sink = Sink {
        writer: Mutex::new(Some(ZipWriter::new(open(create.open(&partial)?)))),
        pending: Mutex::new(BufWriter::new(File::create_new(
            work.path().join("ZipPending.jsonl"),
        )?)),
        path: partial.clone(),
        run,
    };
    let result = (|| -> Result<Summary> {
        let (root, summary) = collect::collect_into_zip(plan, work.path(), options, &sink)?;
        // The disk payloads are already compressed. Only append generated
        // metadata and the outputs of providers that require local files.
        let file = File::options().read(true).write(true).open(&partial)?;
        let mut zip = ZipWriter::new_append(open(file))?;
        let mut sidecars = HashMap::new();
        for item in walkdir::WalkDir::new(&root).follow_links(false) {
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
            let relative = paths::relative_text(item.path().strip_prefix(&root)?)?;
            let mut file = File::open(item.path())?;
            let size = file.metadata()?.len();
            zip.start_file(
                format!("{}/{relative}", sink.run),
                member_options(None, size >= 0xf000_0000),
            )?;
            let mut writer = HashWriter {
                zip: &mut zip,
                bytes: 0,
                digest: Sha256::new(),
                write_failed: false,
            };
            ensure!(
                io::copy(&mut file, &mut writer)? == size,
                "Workspace file changed: {relative}"
            );
            sidecars.insert(relative, (size, hex(&writer.digest.finalize())));
        }
        zip.finish()?.file.sync_all()?;
        if !options.quiet {
            ui::status("Checking the completed ZIP and collection seal…");
        }
        let mut archive = ZipArchive::new(File::open(&partial)?)?;
        let mut hashes = HashMap::new();
        let mut names = HashSet::new();
        let prefix = format!("{}/", sink.run);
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
        for (name, expected) in &sidecars {
            ensure!(
                hashes.get(name) == Some(expected),
                "ZIP metadata or staged payload differs: {name}"
            );
        }
        crate::verify::verify_with(&root, |r| {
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
        drop(archive);
        // Same-filesystem, no-replace publication, including a racing collector.
        let mut temp = tempfile::TempPath::try_from_path(&partial)?;
        temp.disable_cleanup(true);
        temp.persist_noclobber(&output)?;
        Ok(summary)
    })();
    drop(sink);
    match result {
        Ok(summary) => {
            work.close()
                .context("ZIP published; removing temporary workspace failed")?;
            ui::field("ZIP saved", output.display());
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

#[cfg(test)]
mod tests {
    use super::*;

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
