// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5

//! User-space VHDX and E01 export on the trusted receiver.
use crate::{
    collect,
    model::hex,
    paths,
    sftp::Object,
    sftp_verify::{E01Report, ImageFormat, ImageReport, Receipt},
    zip_output::{Recipient, image::Package},
};
use ::vhdx::Medium;
use anyhow::{Context, Result, ensure};
use fstool::{
    block::{BlockDevice, FileBackend},
    fs::{
        FileMeta, FsSizePlan,
        ntfs::{Ntfs, format::FormatOpts, size_plan::NtfsSizePlan},
    },
    part::{Gpt, Partition, PartitionKind, PartitionTable, slice_partition},
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
use tempfile::{NamedTempFile, TempDir};

const MIB: u64 = 1 << 20;

pub struct Export {
    format: ImageFormat,
    dir: TempDir,
    destination: PathBuf,
    package: Option<Package>,
    receipt_stage: NamedTempFile,
    receipt_path: PathBuf,
}

impl Export {
    pub fn prepare(
        format: ImageFormat,
        output: &Path,
        receipt: &Path,
        incoming: Option<&Path>,
        zip: bool,
        zip_recipient: Option<&str>,
    ) -> Result<Self> {
        let label = match format {
            ImageFormat::Vhdx => {
                ensure!(
                    output
                        .extension()
                        .is_some_and(|x| x.eq_ignore_ascii_case("vhdx")),
                    "Expected a new .vhdx file"
                );
                "VHDX"
            }
            ImageFormat::E01 => {
                crate::e01::validate_new_image_path(output)?;
                "E01"
            }
        };
        match output.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Ok(_) => anyhow::bail!("{label} output already exists: {}", output.display()),
            Err(e) => return Err(e.into()),
        }
        let destination = paths::resolve_future(output)?;
        let package = if zip || zip_recipient.is_some() {
            let key = zip_recipient.map(Recipient::resolve).transpose()?;
            let package = Package::new(&destination, key, None)?;
            ensure!(
                !package.output().starts_with(receipt) && !receipt.starts_with(package.output()),
                "Receipt and image ZIP must be separate"
            );
            Some(package)
        } else {
            None
        };
        ensure!(
            !destination.starts_with(receipt) && !receipt.starts_with(&destination),
            "Receipt and {label} must be separate"
        );
        ensure!(
            !incoming.is_some_and(|root| destination.starts_with(root)),
            "{label} must be outside incoming"
        );
        ensure!(
            format != ImageFormat::E01
                || destination.parent() != receipt.parent()
                || !crate::e01::is_segment_name(&destination, receipt),
            "Receipt cannot be an E01 segment"
        );
        let parent = destination
            .parent()
            .context("Missing image output directory")?;
        let dir = tempfile::Builder::new()
            .prefix(".kumade-image-")
            .tempdir_in(parent)?;
        ensure!(
            crate::platform::protect_output_root(dir.path())? != "FilesystemHasNoPersistentACLs",
            "{label} staging requires access controls"
        );
        let receipt_stage = NamedTempFile::new_in(receipt.parent().context("Missing receipt parent")?)
            .with_context(|| format!("Cannot stage receipt for {}. Check that its parent directory exists and is writable", receipt.display()))?;
        Ok(Self {
            format,
            dir,
            destination,
            package,
            receipt_stage,
            receipt_path: receipt.to_owned(),
        })
    }

    pub fn restored(&self) -> PathBuf {
        self.dir.path().join("verified")
    }

    pub fn write(self, receipt: &mut Receipt, objects: &[Object]) -> Result<()> {
        let root = self.restored();
        let raw = self.dir.path().join("ntfs.raw");
        let (source, sector, expected, layout, metadata) = if let Some(hash) =
            &receipt.partition_image_sha256
        {
            let report: crate::forensic_copy::Report<serde_json::Value, String> =
                serde_json::from_reader(File::open(root.join("ForensicCopy.json"))?)?;
            (
                root.join(report.image),
                report.logical_sector_size,
                Some(hash.as_str()),
                "PartitionAtSectorZero",
                "Original acquired partition bytes",
            )
        } else {
            build_collection(&root, objects, &raw)?;
            (
                raw,
                512,
                None,
                "GPT-NTFS",
                "Generated filesystem. Use the included acquisition inventories for original metadata and exported stream files for named stream data.",
            )
        };
        let size = fs::metadata(&source)?.len();
        if self.format == ImageFormat::E01 {
            let directory = self.dir.path().join("segments");
            fs::create_dir(&directory)?;
            let staged = directory.join(
                self.destination
                    .file_name()
                    .context("Missing E01 filename")?,
            );
            let settings = crate::e01::EncodeSettings {
                sector,
                description: if expected.is_some() {
                    "Acquired partition, beginning at sector zero"
                } else {
                    crate::e01::TRIAGE_DESCRIPTION
                },
                threads: std::thread::available_parallelism().map_or(1, |n| n.get().min(128)),
                quiet: true,
                verbose: false,
                reserve_bytes: 0,
                chunks_per_segment: crate::e01::CHUNKS_PER_SEGMENT as u32,
            };
            let (report, segments) =
                crate::e01::encode_verified(File::open(source)?, size, &staged, &settings)?;
            ensure!(
                expected.is_none_or(|hash| hash == report.media_sha256),
                "Partition SHA256 differs from the acquisition"
            );
            let parent = self
                .destination
                .parent()
                .context("Missing E01 output directory")?;
            let archive = self
                .package
                .as_ref()
                .map(|package| {
                    package
                        .e01(self.dir.path(), &segments, &report, 0, false)
                        .and_then(crate::zip_output::image::Staged::into_file)
                })
                .transpose()?;
            receipt.e01 = Some(E01Report {
                media: ImageReport {
                    layout: layout.into(),
                    logical_sector_bytes: sector,
                    virtual_bytes: size,
                    virtual_media_sha256: report.media_sha256,
                    metadata: metadata.into(),
                },
                segments: report.segments,
            });
            collect::write_json(self.receipt_stage.as_file().try_clone()?, receipt)?;
            if let Some(archive) = archive {
                return self.publish_zip(archive);
            }
            let files: Vec<_> = segments
                .into_iter()
                .zip(&receipt.e01.as_ref().context("Missing E01 report")?.segments)
                .map(|(from, seg)| (from, parent.join(&seg.file)))
                .collect();
            crate::e01::validate_new_image_path(&self.destination)?;
            publish_e01(self.receipt_stage, &self.receipt_path, &files)?;
            crate::ui::field("E01", self.destination.display());
            return Ok(());
        }
        let image = tempfile::NamedTempFile::new_in(self.dir.path())?;
        let digest = encode(&source, image.as_file().try_clone()?, size, sector)?;
        ensure!(
            expected.is_none_or(|hash| hash == digest),
            "Partition SHA256 differs from the acquisition"
        );
        let readback = disk_hash(image.reopen()?, size, sector)?;
        ensure!(
            readback == digest,
            "VHDX virtual media readback SHA256 mismatch"
        );
        receipt.vhdx = Some(ImageReport {
            layout: layout.into(),
            logical_sector_bytes: sector,
            virtual_bytes: size,
            virtual_media_sha256: digest,
            metadata: metadata.into(),
        });
        collect::write_json(self.receipt_stage.as_file().try_clone()?, receipt)?;
        if let Some(package) = &self.package {
            let archive = package
                .vhdx(self.dir.path(), image.path(), 0, false)?
                .into_file()?;
            drop(image);
            return self.publish_zip(archive);
        }
        publish_pair(
            self.receipt_stage,
            &self.receipt_path,
            image,
            &self.destination,
        )?;
        crate::ui::field("VHDX", self.destination.display());
        Ok(())
    }

    fn publish_zip(self, archive: NamedTempFile) -> Result<()> {
        let target = self
            .package
            .as_ref()
            .context("Missing image ZIP destination")?
            .output();
        publish_pair(self.receipt_stage, &self.receipt_path, archive, target)?;
        crate::ui::field("ZIP saved", target.display());
        let work = self.dir.path().to_owned();
        self.dir.close().with_context(|| {
            format!(
                "Image ZIP saved at {}. Check for unencrypted staging left at {}",
                target.display(),
                work.display()
            )
        })
    }
}

// Keep the staged inodes until publication completes so rollback can identify
// our files. Publish the first segment after its continuations and the receipt last.
fn publish_e01(
    receipt: NamedTempFile,
    receipt_path: &Path,
    files: &[(PathBuf, PathBuf)],
) -> Result<()> {
    let mut published = Vec::new();
    let result = (|| -> Result<()> {
        for (source, target) in files.iter().rev() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(source, fs::Permissions::from_mode(0o600))?;
            }
            fs::hard_link(source, target)
                .with_context(|| format!("Cannot publish E01 segment {}", target.display()))?;
            published.push((source, target));
        }
        receipt
            .persist_noclobber(receipt_path)
            .with_context(|| format!("Cannot publish receipt {}", receipt_path.display()))?;
        Ok(())
    })();
    if let Err(error) = result {
        let mut failures = Vec::new();
        for (source, target) in published.into_iter().rev() {
            let cleanup = (|| -> io::Result<()> {
                if target.symlink_metadata()?.is_file() && same_file::is_same_file(source, target)?
                {
                    fs::remove_file(target)?;
                }
                Ok(())
            })();
            if let Err(e) = cleanup
                && e.kind() != io::ErrorKind::NotFound
            {
                failures.push(format!("{}: {e}", target.display()));
            }
        }
        if !failures.is_empty() {
            return Err(error).context(format!("E01 rollback failed at {}", failures.join(", ")));
        }
        return Err(error);
    }
    Ok(())
}

// Both files are complete and synced before either final path is made visible.
// A competing export can claim either name. Never overwrite it or strand our receipt.
fn publish_pair(
    receipt: NamedTempFile,
    receipt_path: &Path,
    image: NamedTempFile,
    image_path: &Path,
) -> Result<()> {
    let owned = same_file::Handle::from_file(receipt.as_file().try_clone()?)?;
    receipt
        .persist_noclobber(receipt_path)
        .with_context(|| format!("Cannot publish receipt {}", receipt_path.display()))?;
    if let Err(error) = image.persist_noclobber(image_path) {
        // The receiver's output directories are trusted. Check the identity before
        // rolling back in case a caller replaced the receipt in the meantime.
        let rollback = match same_file::Handle::from_path(receipt_path) {
            Ok(current) if current == owned => fs::remove_file(receipt_path),
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        };
        if let Err(rollback) = rollback {
            anyhow::bail!(
                "Cannot publish image {}: {error}; receipt rollback at {} failed: {rollback}",
                image_path.display(),
                receipt_path.display()
            );
        }
        return Err(error)
            .with_context(|| format!("Cannot publish image {}", image_path.display()));
    }
    Ok(())
}

const PATH_MAP: &str = "/Kumade-PathMap.json";

// Keyed by the original prefix. Parents sort before their descendants, so a
// renamed directory's children inherit its exported path. Reserve every real
// sibling name before issuing aliases, including names supplied by the source.
fn export_paths(objects: &[Object]) -> BTreeMap<String, String> {
    use fstool::fs::ntfs::{secure::UpcaseTable, upcase_gen::build_upcase_blob};
    let upcase = UpcaseTable::from_bytes(&build_upcase_blob());
    let mut children = BTreeMap::<&str, BTreeSet<&str>>::new();
    for object in objects {
        let mut path = object.relative_path.as_str();
        while !path.is_empty() {
            let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
            if !children.entry(parent).or_default().insert(name) {
                break;
            }
            path = parent;
        }
    }
    let mut paths = BTreeMap::from([(String::new(), "/Evidence".to_owned())]);
    for (parent, names) in children {
        let exported_parent = paths[parent].clone();
        let mut reserved: BTreeSet<_> = names.iter().map(|n| upcase.fold_str(n)).collect();
        let mut seen = BTreeSet::new();
        let mut sequence = 0;
        for name in names {
            let prefix = if parent.is_empty() {
                name.to_owned()
            } else {
                format!("{parent}/{name}")
            };
            let exported = if seen.insert(upcase.fold_str(name)) {
                format!("{exported_parent}/{name}")
            } else {
                loop {
                    sequence += 1;
                    let alias = format!("~Kumade-{sequence}");
                    if reserved.insert(upcase.fold_str(&alias)) {
                        break format!("{exported_parent}/{alias}");
                    }
                }
            };
            paths.insert(prefix, exported);
        }
    }
    paths
}

fn build_collection(root: &Path, objects: &[Object], raw: &Path) -> Result<()> {
    let mut options = FormatOpts::default();
    options.volume_label = "Kumade Evidence".into();
    let mut plan = NtfsSizePlan::new(&options);
    let paths = export_paths(objects);
    let mut directories: BTreeSet<_> = paths.values().collect();
    let mut renamed = BTreeMap::new();
    for object in objects {
        let path = &paths[&object.relative_path];
        plan.add_file(path, object.logical_bytes);
        directories.remove(path);
        if path.strip_prefix("/Evidence/") != Some(object.relative_path.as_str()) {
            renamed.insert(&object.relative_path, path);
        }
    }
    let path_map = serde_json::to_vec_pretty(&renamed)?;
    if !renamed.is_empty() {
        plan.add_file(PATH_MAP, path_map.len() as u64);
    }
    for directory in &directories {
        plan.add_dir(directory);
    }
    let size = plan.total_size().max(64 * MIB).next_multiple_of(MIB);
    let mut disk = FileBackend::create(raw, size + 2 * MIB)?;
    let table = Gpt::build(vec![Partition::new(
        2048,
        size / 512,
        PartitionKind::MicrosoftBasicData,
    )])?;
    table.write(&mut disk)?;
    {
        let mut volume = slice_partition(&table, &mut disk, 0)?;
        let mut ntfs = Ntfs::format(&mut volume, &options)?;
        let time = u32::try_from(chrono::Utc::now().timestamp())?;
        let meta = FileMeta {
            mtime: time,
            atime: time,
            ctime: time,
            ..Default::default()
        };
        for path in directories {
            ntfs.create_dir(&mut volume, path, meta)
                .with_context(|| format!("Create NTFS directory {path}"))?;
        }
        for o in objects {
            let mut data = File::open(root.join(&o.relative_path))?;
            let path = &paths[&o.relative_path];
            ntfs.create_file_from_reader(&mut volume, path, &mut data, o.logical_bytes, meta)
                .with_context(|| format!("Create NTFS file {path}"))?;
        }
        if !renamed.is_empty() {
            ntfs.create_file_from_reader(
                &mut volume,
                PATH_MAP,
                &mut path_map.as_slice(),
                path_map.len() as u64,
                meta,
            )?;
        }
        ntfs.flush(&mut volume)?;
    }
    disk.sync()?;
    let table = Gpt::read(&mut disk)?;
    let mut volume = slice_partition(&table, &mut disk, 0)?;
    let mut fs = Ntfs::open(&mut volume)?;
    for o in objects {
        let path = &paths[&o.relative_path];
        let reader = fs.open_file_reader(&mut volume, path)?;
        let (len, hash) = collect::hash_reader(reader)?;
        ensure!(
            len == o.logical_bytes && hash == o.logical_sha256,
            "NTFS file readback mismatch: {path}"
        );
    }
    if !renamed.is_empty() {
        let reader = fs.open_file_reader(&mut volume, PATH_MAP)?;
        let (len, hash) = collect::hash_reader(reader)?;
        ensure!(
            len == path_map.len() as u64 && hash == crate::model::sha256(&path_map),
            "NTFS path map readback mismatch"
        );
    }
    Ok(())
}

fn encode(path: &Path, image: File, size: u64, sector: u32) -> Result<String> {
    ensure!(
        matches!(sector, 512 | 4096) && size > 0 && size.is_multiple_of(u64::from(sector)),
        "Invalid partition size or logical sector size"
    );
    let mut src = File::open(path)?;
    let mut disk = Medium::create(image)
        .size(size)
        .block_size(2 * MIB as u32)
        .logical_sector_size(sector)
        .physical_sector_size(4096)
        .finish()?;
    let mut hash = Sha256::new();
    {
        let mut io = disk.io()?;
        let mut out = io.sector(0, size / u64::from(sector))?;
        let mut buf = vec![0; MIB as usize];
        let mut remaining = size;
        while remaining > 0 {
            let n = remaining.min(buf.len() as u64) as usize;
            src.read_exact(&mut buf[..n])?;
            hash.update(&buf[..n]);
            if buf[..n].iter().all(|&b| b == 0) {
                out.seek(SeekFrom::Current(n as i64))?;
            } else {
                out.write_all(&buf[..n])?;
            }
            remaining -= n as u64;
        }
        out.flush()?;
    }
    disk.into_inner().sync_all()?;
    Ok(hex(&hash.finalize()))
}

fn disk_hash(file: File, size: u64, sector: u32) -> Result<String> {
    let mut disk = Medium::open(file).finish()?;
    let sections = disk.sections()?;
    let metadata = sections.metadata()?;
    ensure!(
        metadata.items().virtual_disk_size()? == size
            && metadata.items().logical_sector_size()? == sector,
        "Unexpected VHDX geometry"
    );
    let mut io = disk.io()?;
    let image = io.sector(0, size / u64::from(sector))?;
    let (len, digest) = collect::hash_reader(image)?;
    ensure!(len == size, "Truncated VHDX");
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_distinct_directories_and_reserved_aliases_survive_ntfs_readback() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let originals = [
            "C/tools/nested/TWO.pf",
            "C/Tools/ONE.pf",
            "C/~kumade-1",
            "C/Ä/three",
            "C/ä/four",
        ];
        let mut objects = Vec::new();
        for original in originals {
            let file = temp.path().join(original);
            fs::create_dir_all(file.parent().unwrap())?;
            fs::write(file, original)?;
            objects.push(Object {
                name: String::new(),
                relative_path: original.into(),
                encoding: String::new(),
                logical_bytes: original.len() as u64,
                logical_sha256: crate::model::sha256(original.as_bytes()),
                stored_bytes: 0,
                stored_sha256: String::new(),
            });
        }
        let paths = export_paths(&objects);
        objects.reverse();
        assert_eq!(paths, export_paths(&objects));
        let raw = temp.path().join("disk.raw");
        build_collection(temp.path(), &objects, &raw)?;
        let mut disk = FileBackend::open_read_only(raw)?;
        let table = Gpt::read(&mut disk)?;
        let mut volume = slice_partition(&table, &mut disk, 0)?;
        let mut fs = Ntfs::open(&mut volume)?;
        let map: BTreeMap<String, String> =
            serde_json::from_reader(fs.open_file_reader(&mut volume, PATH_MAP)?)?;
        assert_eq!(map.len(), 2);
        assert_eq!(
            map["C/tools/nested/TWO.pf"],
            "/Evidence/C/~Kumade-2/nested/TWO.pf"
        );
        for original in originals {
            let path = map
                .get(original)
                .cloned()
                .unwrap_or_else(|| format!("/Evidence/{original}"));
            let mut data = String::new();
            fs.open_file_reader(&mut volume, &path)?
                .read_to_string(&mut data)?;
            assert_eq!(data, original);
        }
        Ok(())
    }

    #[test]
    fn published_lowercase_segment_family_decodes_to_original_media() -> Result<()> {
        let output = tempfile::tempdir()?;
        let stage = tempfile::tempdir_in(output.path())?;
        let data = (0..160 * 1024).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let settings = crate::e01::EncodeSettings {
            sector: 4096,
            description: "Partition test",
            threads: 2,
            quiet: true,
            verbose: false,
            reserve_bytes: 0,
            chunks_per_segment: 2,
        };
        let (report, segments) = crate::e01::encode_verified(
            data.as_slice(),
            data.len() as u64,
            &stage.path().join("example.e01"),
            &settings,
        )?;
        assert_eq!(report.segments.len(), 3);
        let files = segments
            .into_iter()
            .zip(report.segments.iter())
            .map(|(stage, seg)| (stage, output.path().join(&seg.file)))
            .collect::<Vec<_>>();
        publish_e01(
            NamedTempFile::new_in(output.path())?,
            &output.path().join("receipt.json"),
            &files,
        )?;
        for seg in &report.segments {
            assert_eq!(
                collect::hash_file(&output.path().join(&seg.file))?,
                (seg.size, seg.sha256.clone())
            );
        }
        let image = ewf_image::Image::open(output.path().join("example.e01"))?;
        let mut copied = vec![0; data.len()];
        assert_eq!(image.read_at(&mut copied, 0)?, data.len());
        assert_eq!(copied, data);
        assert_eq!(image.bytes_per_sector(), Some(4096));
        Ok(())
    }

    #[test]
    fn e01_segment_and_receipt_collisions_rollback_only_our_files() -> Result<()> {
        let output = tempfile::tempdir()?;
        let stage = tempfile::tempdir_in(output.path())?;
        let receipt = output.path().join("export.json");
        let files: Vec<_> = ["case.e01", "case.e02", "case.e03"]
            .into_iter()
            .map(|name| (stage.path().join(name), output.path().join(name)))
            .collect();
        for (source, _) in &files {
            fs::write(source, b"verified segment")?;
        }
        for collision in [&files[1].1, &receipt] {
            fs::write(collision, b"preserve")?;
            assert!(publish_e01(NamedTempFile::new_in(output.path())?, &receipt, &files).is_err());
            assert_eq!(fs::read(collision)?, b"preserve");
            assert!(!files[0].1.exists() && !files[2].1.exists());
            assert_eq!(receipt.exists(), collision == &receipt);
            assert_eq!(files[1].1.exists(), collision == &files[1].1);
            fs::remove_file(collision)?;
        }
        publish_e01(NamedTempFile::new_in(output.path())?, &receipt, &files)?;
        for (_, path) in files {
            assert_eq!(fs::read(&path)?, b"verified segment");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(path.metadata()?.permissions().mode() & 0o777, 0o600);
            }
        }
        assert!(receipt.is_file());
        Ok(())
    }

    #[test]
    fn late_output_conflicts_leave_existing_files_and_allow_retry() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let receipt_path = temp.path().join("Receipt.json");
        let image_path = temp.path().join("Disk.vhdx");
        let publish = || {
            let mut receipt = NamedTempFile::new_in(temp.path())?;
            receipt.write_all(b"verified receipt")?;
            let mut image = NamedTempFile::new_in(temp.path())?;
            image.write_all(b"verified image")?;
            publish_pair(receipt, &receipt_path, image, &image_path)
        };
        fs::write(&receipt_path, b"other receipt")?;
        assert!(publish().is_err());
        assert_eq!(fs::read(&receipt_path)?, b"other receipt");
        assert!(!image_path.exists());
        fs::remove_file(&receipt_path)?;
        fs::write(&image_path, b"other image")?;
        assert!(publish().is_err());
        assert!(!receipt_path.exists());
        assert_eq!(fs::read(&image_path)?, b"other image");
        fs::remove_file(&image_path)?;
        publish()?;
        assert_eq!(fs::read(&receipt_path)?, b"verified receipt");
        assert_eq!(fs::read(&image_path)?, b"verified image");
        Ok(())
    }

    #[test]
    fn preserves_four_k_sectors_sparse_ranges_and_a_partial_final_block() {
        let dir = tempfile::tempdir().unwrap();
        let raw = dir.path().join("partition.raw");
        let mut data = vec![0u8; 3 * MIB as usize + 4096];
        data[..4096].fill(0xa1);
        data[3 * MIB as usize..].fill(0xb2);
        fs::write(&raw, &data).unwrap();
        let image = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
        let len = data.len() as u64;
        let hash = encode(&raw, image.reopen().unwrap(), len, 4096).unwrap();
        assert_eq!(hash, crate::model::sha256(&data));
        assert_eq!(disk_hash(image.reopen().unwrap(), len, 4096).unwrap(), hash);
        assert!(encode(&raw, image.reopen().unwrap(), len - 1, 4096).is_err());
    }
}
