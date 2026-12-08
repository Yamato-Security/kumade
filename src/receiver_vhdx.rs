// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5

//! User-space VHDX export on the trusted receiver.
use crate::{collect, model::hex, paths, sftp::Object, sftp_verify::Receipt};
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
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
use tempfile::TempDir;

const MIB: u64 = 1 << 20;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ImageReport {
    pub layout: String,
    pub logical_sector_bytes: u32,
    pub virtual_bytes: u64,
    #[serde(rename = "VirtualMediaSHA256")]
    pub virtual_media_sha256: String,
    pub metadata: String,
}

pub struct Export {
    dir: TempDir,
    destination: PathBuf,
}

impl Export {
    pub fn prepare(output: &Path, receipt: &Path, incoming: Option<&Path>) -> Result<Self> {
        ensure!(
            output
                .extension()
                .and_then(|x| x.to_str())
                .is_some_and(|x| x.eq_ignore_ascii_case("vhdx")),
            "Expected a new .vhdx file"
        );
        match output.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Ok(_) => anyhow::bail!("VHDX output already exists: {}", output.display()),
            Err(e) => return Err(e.into()),
        }
        let destination = paths::resolve_future(output)?;
        ensure!(
            !destination.starts_with(receipt) && !receipt.starts_with(&destination),
            "Receipt and VHDX must be separate"
        );
        ensure!(
            !incoming.is_some_and(|root| destination.starts_with(root)),
            "VHDX must be outside incoming"
        );
        let parent = destination
            .parent()
            .context("Missing VHDX output directory")?;
        let dir = tempfile::Builder::new()
            .prefix(".kumade-vhdx-")
            .tempdir_in(parent)?;
        ensure!(
            crate::platform::protect_output_root(dir.path())? != "FilesystemHasNoPersistentACLs",
            "VHDX staging requires access controls"
        );
        Ok(Self { dir, destination })
    }

    pub fn restored(&self) -> PathBuf {
        self.dir.path().join("verified")
    }

    pub fn write(self, receipt: &Receipt, objects: &[Object]) -> Result<ImageReport> {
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
        let image = tempfile::NamedTempFile::new_in(self.dir.path())?;
        let size = fs::metadata(&source)?.len();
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
        collect::commit_payload(image.path(), &self.destination)?;
        crate::ui::field("VHDX", self.destination.display());
        Ok(ImageReport {
            layout: layout.into(),
            logical_sector_bytes: sector,
            virtual_bytes: size,
            virtual_media_sha256: digest,
            metadata: metadata.into(),
        })
    }
}

fn build_collection(root: &Path, objects: &[Object], raw: &Path) -> Result<()> {
    let mut options = FormatOpts::default();
    options.volume_label = "Kumade Evidence".into();
    let mut plan = NtfsSizePlan::new(&options);
    let mut directories = BTreeSet::from(["/Evidence".to_owned()]);
    for object in objects {
        let path = format!("/Evidence/{}", object.relative_path);
        plan.add_file(&path, object.logical_bytes);
        for (index, _) in path.match_indices('/').skip(1) {
            directories.insert(path[..index].to_owned());
        }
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
            ntfs.create_dir(&mut volume, &path, meta)
                .with_context(|| format!("Create NTFS directory {path}"))?;
        }
        for o in objects {
            let mut data = File::open(root.join(&o.relative_path))?;
            let path = format!("/Evidence/{}", o.relative_path);
            ntfs.create_file_from_reader(&mut volume, &path, &mut data, o.logical_bytes, meta)
                .with_context(|| format!("Create NTFS file {path}"))?;
        }
        ntfs.flush(&mut volume)?;
    }
    disk.sync()?;
    let table = Gpt::read(&mut disk)?;
    let mut volume = slice_partition(&table, &mut disk, 0)?;
    let mut fs = Ntfs::open(&mut volume)?;
    for o in objects {
        let path = format!("/Evidence/{}", o.relative_path);
        let reader = fs.open_file_reader(&mut volume, &path)?;
        let (len, hash) = collect::hash_reader(reader)?;
        ensure!(
            len == o.logical_bytes && hash == o.logical_sha256,
            "NTFS file readback mismatch: {path}"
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
