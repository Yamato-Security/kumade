// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5

//! Package a finalized image using the same verified ZIP and age writers as
//! file collection. Never enumerate the destination to find E01 continuations.
use super::{CompressionMethod, DiskFile, Recipient, ZipArchive, ZipWriter, member_options};
use crate::{
    collect::{self, HashedReader, Options, hash_reader},
    e01::{self, ContainerReport},
    model::{Plan, Summary},
    platform, ui,
};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File},
    io::{self, Read, Seek, Write},
    path::{Path, PathBuf},
};
use tempfile::{NamedTempFile, TempDir};

pub struct Package {
    image: PathBuf,
    output: PathBuf,
    recipient: Option<Recipient>,
}

pub struct Local {
    package: Package,
    work: TempDir,
}

struct Member<'a> {
    path: &'a Path,
    name: &'a str,
    segment: Option<&'a e01::Segment>,
}

fn filename(path: &Path) -> Result<&str> {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .context("Expected a UTF-8 image filename")?;
    ensure!(
        crate::sftp_verify::relative(name)?.len() == 1,
        "Unsafe image filename"
    );
    Ok(name)
}

impl Package {
    pub fn new(image: &Path, recipient: Option<Recipient>) -> Result<Self> {
        let name = filename(image)?;
        ensure!(
            image.extension().is_some_and(
                |ext| ext.eq_ignore_ascii_case("vhdx") || ext.eq_ignore_ascii_case("e01")
            ),
            "Use a .vhdx or .E01 filename for image ZIP output"
        );
        let suffix = if recipient.is_some() {
            ".zip.age"
        } else {
            ".zip"
        };
        let output = image.with_file_name(format!("{name}{suffix}"));
        super::check_destination(&output)?;
        Ok(Self {
            image: image.to_owned(),
            output,
            recipient,
        })
    }

    pub fn output(&self) -> &Path {
        &self.output
    }

    /// Check access controls before collecting RAM or live inventory.
    pub fn stage(self) -> Result<Local> {
        let parent = self.output.parent().context("Missing image directory")?;
        let work = crate::zip_encryption::private_workspace(parent)?;
        Ok(Local {
            package: self,
            work,
        })
    }

    pub(crate) fn vhdx(
        &self,
        work: &Path,
        source: &Path,
        reserve: u64,
        quiet: bool,
    ) -> Result<NamedTempFile> {
        self.build(
            work,
            &[Member {
                path: source,
                name: filename(&self.image)?,
                segment: None,
            }],
            None,
            reserve,
            quiet,
        )
    }

    pub(crate) fn e01(
        &self,
        work: &Path,
        segments: &[PathBuf],
        report: &ContainerReport,
        reserve: u64,
        quiet: bool,
    ) -> Result<NamedTempFile> {
        ensure!(
            report.verified && !segments.is_empty() && segments.len() == report.segments.len(),
            "Incomplete E01 segment set"
        );
        let mut members = Vec::with_capacity(segments.len());
        for (index, (source, segment)) in segments.iter().zip(&report.segments).enumerate() {
            ensure!(
                filename(source)?.eq_ignore_ascii_case(&segment.file)
                    && filename(&e01::segment_path(&self.image, index as u64 + 1)?)?
                        == segment.file,
                "Unexpected E01 segment"
            );
            members.push(Member {
                path: source,
                name: &segment.file,
                segment: Some(segment),
            });
        }
        self.build(work, &members, Some(report), reserve, quiet)
    }

    fn build(
        &self,
        work: &Path,
        members: &[Member<'_>],
        report: Option<&ContainerReport>,
        reserve: u64,
        quiet: bool,
    ) -> Result<NamedTempFile> {
        // E01 members are stored verbatim. Their exact combined size is
        // known before opening the archive. DiskFile also guards each write.
        let stored_bytes = members.iter().try_fold(22u64, |n, m| {
            n.checked_add(m.segment.map_or(0, |s| s.size))
                .context("Image ZIP size overflow")
        })?;
        collect::check_destination_space(work, stored_bytes, reserve)?;
        let file = NamedTempFile::new_in(work)?;
        let disk = DiskFile {
            file: file.reopen()?,
            parent: work.to_owned(),
            allowance: 0,
            reserve,
        };
        if !quiet {
            ui::status("Packaging the image in a ZIP…");
        }
        // A finalized image has stable names and lengths. Unlike live files it
        // never needs a partial rename. Write straight through age, with no
        // plaintext ZIP or second full-size encrypted copy on disk.
        let (expected, key) = if let Some(recipient) = &self.recipient {
            let (ciphertext, readback) = recipient.encrypt(disk)?;
            let (stream, expected) =
                self.write_members(ZipWriter::new_stream(ciphertext), members, report, quiet)?;
            stream.into_inner().finish()?.file.sync_all()?;
            (expected, Some(readback))
        } else {
            let (disk, expected) =
                self.write_members(ZipWriter::new(disk), members, report, quiet)?;
            disk.file.sync_all()?;
            (expected, None)
        };
        if !quiet {
            ui::status("Verifying the image ZIP…");
        }
        let reader = file.reopen()?;
        match key {
            Some(key) => verify(key.open(reader)?, &expected, quiet)?,
            None => verify(reader, &expected, quiet)?,
        }
        Ok(file)
    }

    fn write_members<W: Write + Seek>(
        &self,
        mut zip: ZipWriter<W>,
        members: &[Member<'_>],
        report: Option<&ContainerReport>,
        quiet: bool,
    ) -> Result<(W, Vec<Digest>)> {
        let mut expected = Vec::with_capacity(members.len() + 1);
        let total = members.iter().try_fold(0u64, |n, m| {
            n.checked_add(fs::symlink_metadata(m.path)?.len())
                .context("Image ZIP size overflow")
        })?;
        let bar = ui::progress_bar(total, quiet);
        for m in members {
            let meta = fs::symlink_metadata(m.path)?;
            ensure!(
                meta.is_file() && !platform::is_reparse_directory(m.path),
                "Unexpected image staging entry"
            );
            bar.set_message(ui::progress_message(m.name, Some(meta.len())));
            let mut options = member_options(None, meta.len() >= 0xf000_0000);
            if m.segment.is_some() {
                // E01 segments are already compressed.
                options = options.compression_method(CompressionMethod::Stored);
            }
            zip.start_file(m.name, options)?;
            let mut file = HashedReader::new(bar.wrap_read(File::open(m.path)?), meta.len());
            io::copy(&mut file, &mut zip).with_context(|| format!("Packaging {}", m.name))?;
            let (len, hash) = file.finish()?;
            if let Some(seg) = m.segment {
                ensure!(
                    len == seg.size && hash == seg.sha256,
                    "E01 segment changed after verification: {}",
                    m.name
                );
            }
            expected.push((m.name.to_owned(), len, hash));
        }
        bar.finish_and_clear();
        // Include the same report bytes as the standalone E01 writer. A
        // receiver's delivery receipt is a separate record of the transfer.
        if let Some(report) = report {
            let receipt = e01::receipt_path(&self.image);
            let name = filename(&receipt)?;
            let mut bytes = serde_json::to_vec_pretty(report)?;
            bytes.push(b'\n');
            zip.start_file(name, member_options(None, false))?;
            zip.write_all(&bytes)?;
            expected.push((
                name.to_owned(),
                bytes.len() as u64,
                crate::model::sha256(&bytes),
            ));
        }
        Ok((zip.finish()?, expected))
    }
}

type Digest = (String, u64, String);

fn verify(reader: impl Read + Seek, expected: &[Digest], quiet: bool) -> Result<()> {
    let mut zip = ZipArchive::new(reader)?;
    ensure!(
        zip.len() == expected.len(),
        "Unexpected image ZIP member count"
    );
    let bar = ui::progress_bar(expected.iter().map(|(_, size, _)| size).sum(), quiet);
    for (i, (name, size, hash)) in expected.iter().enumerate() {
        let member = zip.by_index(i)?;
        ensure!(
            member.name()? == *name && member.size() == *size,
            "Unexpected image ZIP member, expected {name}"
        );
        bar.set_message(ui::progress_message(name, Some(*size)));
        let (bytes, digest) = hash_reader(bar.wrap_read(member))?;
        ensure!(
            bytes == *size && &digest == hash,
            "Image ZIP readback mismatch for {name}"
        );
    }
    bar.finish_and_clear();
    Ok(())
}

impl Local {
    pub fn collect(self, plan: &Plan, size_gib: Option<u64>, options: &Options) -> Result<Summary> {
        #[cfg(not(windows))]
        {
            let _ = (self.package, self.work, plan, size_gib, options);
            anyhow::bail!("Local image collection requires Windows")
        }
        #[cfg(windows)]
        {
            let Self { package, work } = self;
            let output = package.output();
            let source = work.path().join(filename(&package.image)?);
            super::check_destination(output)?;
            if !options.quiet {
                ui::field("Image ZIP", output.display());
                ui::field("Unencrypted image staging", work.path().display());
            }
            let result = (|| -> Result<Summary> {
                let (summary, archive) = if source
                    .extension()
                    .is_some_and(|s| s.eq_ignore_ascii_case("e01"))
                {
                    // E01 already budgets for both its NTFS stage and encoded
                    // output. It removes that stage before we write the ZIP.
                    let (summary, report) =
                        e01::collect_inner(plan, &source, size_gib, options, true)?;
                    let segments: Vec<_> = report
                        .segments
                        .iter()
                        .map(|s| work.path().join(&s.file))
                        .collect();
                    (
                        summary,
                        package.e01(
                            work.path(),
                            &segments,
                            &report,
                            options.reserve_bytes,
                            options.quiet,
                        )?,
                    )
                } else {
                    // Keep room for the ZIP while creating the dynamic VHDX.
                    let mut staging = options.clone();
                    staging.reserve_bytes = plan
                        .known_bytes
                        .checked_add(options.early.as_ref().map_or(0, |e| e.bytes))
                        .and_then(|n| {
                            n.checked_add(crate::metadata::raw_candidate_sizes(plan).known)
                        })
                        .and_then(|n| n.checked_add(options.reserve_bytes))
                        .context("Image ZIP space estimate overflow")?;
                    let summary =
                        crate::vhdx::collect_staged(plan, &source, size_gib, &staging, u64::MAX)?;
                    (
                        summary,
                        package.vhdx(work.path(), &source, options.reserve_bytes, options.quiet)?,
                    )
                };
                archive
                    .persist_noclobber(output)
                    .with_context(|| format!("Publishing {}", output.display()))?;
                Ok(summary)
            })();
            let summary = match result {
                Ok(summary) => summary,
                Err(e) if work.path().read_dir().is_ok_and(|mut i| i.next().is_none()) => {
                    return Err(e);
                }
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!(
                            "Image ZIP failed. Unencrypted staging retained at {}",
                            work.keep().display()
                        )
                    });
                }
            };
            let path = work.path().to_owned();
            work.close().with_context(|| {
                format!(
                    "Image ZIP saved at {}. Check for unencrypted staging left at {}",
                    output.display(),
                    path.display()
                )
            })?;
            if options.quiet {
                ui::field("ZIP saved", output.display());
            } else {
                let bytes = fs::metadata(output)?.len();
                ui::field(
                    "Results saved",
                    format!(
                        "{} ( 1 file / {} )",
                        output.display(),
                        crate::collect::human_bytes(bytes)
                    ),
                );
                crate::reduction::print(plan.source_volume_used_bytes, bytes);
            }
            Ok(summary)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        collect,
        zip_output::{create_encryption_keys, decrypt},
    };

    #[test]
    fn image_zip_checks_all_e01_segments_and_preserves_their_names_and_contents() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let work = tempfile::tempdir_in(dir.path())?;
        let name = "試験 Case.e01";
        let raw: Vec<_> = (0..160 * 1024).map(|i| (i % 251) as u8).collect();
        let (report, segments) = e01::encode_verified(
            raw.as_slice(),
            raw.len() as u64,
            &work.path().join(name),
            &e01::EncodeSettings {
                sector: 4096,
                description: "Segment test",
                threads: 1,
                quiet: true,
                verbose: false,
                reserve_bytes: 0,
                chunks_per_segment: 2,
            },
        )?;
        assert_eq!(segments.len(), 3);
        fs::write(work.path().join("試験 Case.E04"), b"unrelated")?;
        let keys = dir.path().join("keys");
        let key = create_encryption_keys(&keys)?;
        for encrypted in [false, true] {
            let package = Package::new(&dir.path().join(name), encrypted.then(|| key.clone()))?;
            let staged = package.e01(work.path(), &segments, &report, 0, true)?;
            assert!(!package.output().exists());
            staged.persist_noclobber(package.output())?;
            let restored = tempfile::tempdir_in(dir.path())?;
            let zip = if encrypted {
                let zip = restored.path().join("decrypted.zip");
                decrypt(package.output(), &keys.join("private-encryption-key"), &zip)?;
                zip
            } else {
                package.output().to_owned()
            };
            let mut archive = ZipArchive::new(File::open(zip)?)?;
            assert_eq!(archive.len(), 4);
            archive.extract(restored.path())?;
            for segment in &report.segments {
                assert_eq!(
                    collect::hash_file(&restored.path().join(&segment.file))?,
                    (segment.size, segment.sha256.clone())
                );
            }
            let first = restored.path().join(name);
            let mut receipt = serde_json::to_vec_pretty(&report)?;
            receipt.push(b'\n');
            assert_eq!(fs::read(e01::receipt_path(&first))?, receipt);
            let image = ewf_image::Image::open(first)?;
            let mut copied = vec![0; raw.len()];
            assert_eq!(image.read_at(&mut copied, 0)?, raw.len());
            assert_eq!(copied, raw);
            assert_eq!(image.bytes_per_sector(), Some(4096));
        }
        let wrong_name = Package::new(&dir.path().join("different.E01"), None)?;
        assert!(
            wrong_name
                .e01(work.path(), &segments, &report, 0, true)
                .is_err()
        );
        let package = Package::new(&work.path().join(name), None)?;
        assert!(
            package
                .e01(work.path(), &segments[..2], &report, 0, true)
                .is_err()
        );
        let mut damaged = fs::read(&segments[1])?;
        damaged[0] ^= 1;
        fs::write(&segments[1], damaged)?;
        let err = package
            .e01(work.path(), &segments, &report, 0, true)
            .unwrap_err();
        assert!(
            err.to_string().contains("changed after verification"),
            "{err:#}"
        );
        assert!(!package.output().exists());
        Ok(())
    }

    #[test]
    fn image_zip_refuses_collisions_and_unsafe_names_and_checks_reserve() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("case.vhdx");
        let package = Package::new(&path, None)?;
        assert_eq!(package.output(), dir.path().join("case.vhdx.zip"));
        for bad in ["file.txt", "CON.vhdx", "image:stream.E01"] {
            assert!(Package::new(&dir.path().join(bad), None).is_err());
        }
        let staged = dir.path().join("stage");
        fs::write(&staged, b"partial")?;
        assert!(package.vhdx(dir.path(), &staged, u64::MAX, true).is_err());
        assert!(!package.output().exists());
        fs::write(package.output(), b"existing")?;
        assert!(Package::new(&path, None).is_err());
        let archive = package.vhdx(dir.path(), &staged, 0, true)?;
        assert!(archive.persist_noclobber(package.output()).is_err());
        assert_eq!(fs::read(package.output())?, b"existing");
        assert_eq!(fs::read(staged)?, b"partial");
        Ok(())
    }
}
