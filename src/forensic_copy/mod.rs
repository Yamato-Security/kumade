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

//! Raw logical-volume imaging to an external file or an upload-only SFTP receiver.
use anyhow::Result;
#[cfg(any(windows, target_os = "linux", test))]
use anyhow::{Context, ensure};
use serde::{Deserialize, Serialize};
#[cfg(any(windows, target_os = "linux", test))]
use sha2::{Digest, Sha256};
#[cfg(any(windows, target_os = "linux", test))]
use std::io::{Read, Write};
#[cfg(any(windows, target_os = "linux"))]
use std::{fs::File, io::Seek, path::Path};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use {crate::collect::commit_payload as promote_image, linux::open_readback};
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::{open_readback, promote_image};

#[derive(Debug)]
pub enum Destination {
    Local(std::path::PathBuf),
    Sftp(crate::sftp::Args),
}

#[derive(Debug)]
pub struct Options {
    pub source: String,
    pub destination: Destination,
    pub reserve_mib: u64,
    pub hash: bool,
    pub quiet: bool,
    pub vss: bool,
    pub vss_timeout: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Extent {
    pub disk_number: u32,
    pub starting_offset: u64,
    pub length: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Disk {
    pub disk_number: u32,
    pub bus_type: i32,
    pub removable: bool,
    pub hotplug: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Volume {
    pub volume_name: String,
    pub extents: Vec<Extent>,
    pub disks: Vec<Disk>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Report<V = Volume, D = V> {
    pub schema_version: u32,
    pub version: String,
    pub computer: String,
    pub started_utc: String,
    pub finished_utc: Option<String>,
    pub status: String,
    pub source: V,
    pub destination: D,
    pub expected_bytes: u64,
    pub bytes_copied: u64,
    pub logical_sector_size: u32,
    pub image: String,
    /// All receipts created before hashing became optional used SHA-256.
    #[serde(default = "previously_required_hash")]
    pub hash_requested: bool,
    pub acquired_sha256: Option<String>,
    pub image_sha256: Option<String>,
    /// `None` if readback has not run. Otherwise: `Unbuffered` (file
    /// cache bypassed, bytes came from the destination device) or `Buffered`
    /// (destination sector size does not divide the image; cached reads).
    pub readback: String,
    pub verified: bool,
    /// Whether acquisition used a VSS logical-volume view or a sequential live read.
    pub consistency: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<crate::vss::Snapshot>,
    pub error: Option<String>,
}

pub(crate) const SFTP_KIND: &str = "KumadeSftpPartitionImage";

#[cfg(any(windows, target_os = "linux"))]
struct Partition<V> {
    source: V,
    computer: String,
    image: String,
    length: u64,
    sector: u32,
    consistency: &'static str,
    snapshot: Option<crate::vss::Snapshot>,
}

#[cfg(any(windows, target_os = "linux"))]
fn stream_partition(
    mut input: impl Read,
    args: &crate::sftp::Args,
    partition: Partition<impl Serialize>,
    quiet: bool,
) -> Result<()> {
    args.validate()?;
    let host = args.sftp.as_deref().context("Missing SFTP host")?;
    let mut report = Report {
        schema_version: 1,
        version: env!("CARGO_PKG_VERSION").into(),
        computer: partition.computer,
        started_utc: crate::model::utc_now(),
        finished_utc: None,
        status: "InProgress".into(),
        source: partition.source,
        destination: format!("SFTP {host} port {}", args.sftp_port.unwrap_or(22)),
        expected_bytes: partition.length,
        bytes_copied: 0,
        logical_sector_size: partition.sector,
        image: partition.image,
        hash_requested: true,
        acquired_sha256: None,
        image_sha256: None,
        readback: "PendingTrustedServerVerification".into(),
        verified: false,
        consistency: partition.consistency.into(),
        snapshot: partition.snapshot,
        error: None,
    };
    if !quiet {
        crate::ui::banner();
        crate::ui::field("Start time", &report.started_utc);
        crate::ui::field(
            "Partition size",
            crate::collect::human_bytes(report.expected_bytes),
        );
        crate::ui::field("Destination", &report.destination);
        crate::ui::status(&report.consistency);
    }
    let target = crate::sftp::Target::connect(args, args.password()?)?;
    let (delivery, hash) = target
        .send_partition(&mut input, &mut report, quiet)
        .with_context(|| format!("SFTP partition delivery {}", target.id()))?;
    crate::ui::receipt_field(
        "Acquired SHA256",
        report
            .acquired_sha256
            .as_deref()
            .context("Missing acquisition hash")?,
    )?;
    crate::ui::receipt_field("Delivery", delivery)?;
    crate::ui::receipt_field("Delivery SHA256", hash)?;
    if !quiet {
        crate::ui::status(
            "Upload acknowledged. Compare Delivery SHA256 with the trusted receiver's readback receipt.",
        );
    }
    Ok(())
}

fn previously_required_hash() -> bool {
    true
}

pub fn run(options: &Options) -> Result<()> {
    #[cfg(windows)]
    return windows::run(options);
    #[cfg(target_os = "linux")]
    return linux::run(options);
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = options;
        anyhow::bail!("forensic-copy requires elevated Windows and an external destination drive")
    }
}

/// Fail closed when storage topology is unknown. Distinct drive letters are not proof
/// of distinct disks. Reject virtual/pool-backed sources because their backing disk
/// identities cannot be established by this basic-volume implementation.
#[cfg(any(windows, test))]
fn validate_destination(source: &Volume, destination: &Volume) -> Result<()> {
    ensure!(
        !source
            .volume_name
            .eq_ignore_ascii_case(&destination.volume_name),
        "Source and destination are on the same volume"
    );
    validate_source(source)?;
    validate_extents(destination, "Destination")?;
    ensure!(
        !source.extents.iter().any(|s| destination
            .extents
            .iter()
            .any(|d| s.disk_number == d.disk_number)),
        "Destination is on the same physical disk as the source, even if the drive letters differ"
    );
    for disk in &destination.disks {
        ensure!(
            (1..=19).contains(&disk.bus_type) && !matches!(disk.bus_type, 8 | 9 | 14 | 15 | 16),
            "Unsupported or unknown storage topology for destination disk {} (bus type {})",
            disk.disk_number,
            disk.bus_type
        );
    }
    ensure!(
        destination.disks.iter().all(external_disk),
        "Destination must be an external drive (USB, FireWire, SD/MMC, or removable/hotplug storage)"
    );
    Ok(())
}

#[cfg(any(windows, test))]
fn validate_extents(volume: &Volume, label: &str) -> Result<()> {
    ensure!(
        !volume.extents.is_empty(),
        "{label} has no physical disk extents"
    );
    for extent in &volume.extents {
        ensure!(
            extent.length > 0 && extent.starting_offset.checked_add(extent.length).is_some(),
            "Invalid {label} disk extent"
        );
        ensure!(
            volume
                .disks
                .iter()
                .any(|d| d.disk_number == extent.disk_number),
            "{label} physical disk identity is incomplete"
        );
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn validate_source(source: &Volume) -> Result<()> {
    validate_extents(source, "Source")?;
    ensure!(
        source.extents.len() == 1,
        "Only single-extent logical partitions are supported"
    );
    // Only a local hardware-RAID source is added to the plain-disk policy.
    // iSCSI and Storage Spaces can themselves have virtual/file-backed storage:
    // their exported disk numbers do not establish independent backing disks.
    // Keep those blocked until their complete backing storage can be resolved.
    for disk in &source.disks {
        ensure!(
            (1..=19).contains(&disk.bus_type) && !matches!(disk.bus_type, 9 | 14 | 15 | 16),
            "Unsupported or unknown storage topology for source disk {} (bus type {})",
            disk.disk_number,
            disk.bus_type
        );
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn external_disk(disk: &Disk) -> bool {
    matches!(disk.bus_type, 4 | 7 | 12 | 13) || disk.removable || disk.hotplug
}

#[cfg(any(windows, target_os = "linux", test))]
fn validate_capacity(
    length: u64,
    available: u64,
    reserve_mib: u64,
    filesystem: &str,
) -> Result<()> {
    ensure!(length > 0, "Source partition is empty");
    let reserve = reserve_mib
        .checked_mul(1024 * 1024)
        .context("Reserve size overflows")?;
    let required = length
        .checked_add(reserve)
        .and_then(|n| n.checked_add(1024 * 1024))
        .context("Image capacity overflows")?;
    ensure!(
        available >= required,
        "Not enough destination space: need {} including reserve and report space; available {}",
        crate::collect::human_bytes(required),
        crate::collect::human_bytes(available)
    );
    ensure!(
        !filesystem.eq_ignore_ascii_case("FAT32") || length <= u32::MAX as u64,
        "FAT32 cannot store an image this large; use NTFS or exFAT"
    );
    Ok(())
}

/// Bound memory independently of partition size. Read errors, early EOF and write
/// errors are fatal; never silently pad damaged/unreadable sectors with zeros.
#[cfg(any(windows, target_os = "linux", test))]
pub(crate) fn copy_exact(
    input: &mut impl Read,
    output: &mut impl Write,
    length: u64,
    copied: &mut u64,
    mut hash: Option<&mut Sha256>,
    mut progress: impl FnMut(u64),
) -> Result<()> {
    let mut buffer = vec![0u8; 1024 * 1024];
    *copied = 0;
    while *copied < length {
        let wanted = (length - *copied).min(buffer.len() as u64) as usize;
        let n = match input.read(&mut buffer[..wanted]) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            result => result.with_context(|| format!("Source read failed at byte {}", *copied))?,
        };
        ensure!(n > 0, "Source ended early at byte {} of {length}", *copied);
        // Count successful partial writes too, so an incomplete image receipt remains accurate.
        let mut written = 0;
        while written < n {
            match output.write(&buffer[written..n]) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("Image write failed at byte {}", *copied));
                }
                Ok(0) => anyhow::bail!("Image write returned zero at byte {}", *copied),
                Ok(w) => {
                    written += w;
                    *copied += w as u64;
                    progress(*copied);
                }
            }
        }
        if let Some(hash) = hash.as_deref_mut() {
            hash.update(&buffer[..n]);
        }
    }
    output.flush().context("Cannot flush partition image")?;
    Ok(())
}

#[cfg(any(windows, target_os = "linux", test))]
fn verify_image(
    input: &mut impl Read,
    length: u64,
    expected: &str,
    progress: impl FnMut(u64),
) -> Result<String> {
    let mut bytes = 0;
    let mut hash = Sha256::new();
    copy_exact(
        input,
        &mut std::io::sink(),
        length,
        &mut bytes,
        Some(&mut hash),
        progress,
    )?;
    let digest = crate::model::hex(&hash.finalize());
    let mut extra = [0u8; 1];
    ensure!(
        input.read(&mut extra)? == 0,
        "Saved image is longer than the source partition"
    );
    ensure!(
        digest == expected,
        "Saved image SHA-256 does not match the bytes acquired from the source"
    );
    Ok(digest)
}

/// Verify the reopened file's real length before a bounded device reader can
/// hide trailing data. The Windows caller denies write/delete sharing while
/// this handle is open, keeping that file stable during verification.
#[cfg(any(windows, target_os = "linux", test))]
fn prepare_readback(
    file: std::fs::File,
    length: u64,
    unbuffered_sector: Option<usize>,
) -> Result<Box<dyn Read>> {
    ensure!(
        file.metadata()
            .context("Cannot inspect the reopened image")?
            .len()
            == length,
        "Reopened image length differs from the source partition"
    );
    match unbuffered_sector {
        Some(sector) => Ok(Box::new(crate::raw::DeviceReader::new(
            file, length, sector,
        )?)),
        None => Ok(Box::new(file)),
    }
}

#[cfg(any(windows, target_os = "linux"))]
fn write_report(file: &mut File, report: &Report<impl Serialize>) -> Result<()> {
    file.rewind()?;
    file.set_len(0)?;
    serde_json::to_writer_pretty(&mut *file, report)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

#[cfg(any(windows, target_os = "linux"))]
/// Finish a prepared acquisition. The optional sector size enables the SHA-256 pass.
fn write_image(
    mut source_reader: impl Read,
    mut image_file: File,
    partial: &Path,
    image: &Path,
    report: &mut Report<impl Serialize>,
    readback_sector: Option<u32>,
    quiet: bool,
) -> Result<()> {
    let length = report.expected_bytes;
    let progress = crate::ui::progress_bar(length, quiet);
    let copied = (|| -> Result<()> {
        let mut hash = readback_sector.map(|_| Sha256::new());
        copy_exact(
            &mut source_reader,
            &mut image_file,
            length,
            &mut report.bytes_copied,
            hash.as_mut(),
            |n| progress.set_position(n),
        )?;
        report.acquired_sha256 = hash.map(|hash| crate::model::hex(&hash.finalize()));
        image_file
            .sync_all()
            .context("Cannot sync partition image")?;
        ensure!(
            image_file.metadata()?.len() == length,
            "Saved image length differs from source partition"
        );
        Ok(())
    })();
    progress.finish_and_clear();
    // Release the Linux device claim or Windows snapshot handle after the copy pass.
    drop(source_reader);
    // Readback reopens the saved file. Windows also requires the write handle
    // to be closed before the final no-replace rename.
    drop(image_file);
    copied?;
    if let Some(sector) = readback_sector {
        if !quiet {
            crate::ui::status("Verifying partition image. Please wait.");
        }
        let verify_progress = crate::ui::progress_bar(length, quiet);
        let verified = open_readback(partial, length, sector).and_then(|(mut reader, mode)| {
            report.readback = mode.into();
            verify_image(
                &mut reader,
                length,
                report
                    .acquired_sha256
                    .as_deref()
                    .context("Missing acquisition hash")?,
                |n| verify_progress.set_position(n),
            )
        });
        verify_progress.finish_and_clear();
        report.image_sha256 = Some(verified?);
    }
    promote_image(partial, image)?;
    report.verified = report.image_sha256.is_some();
    report.status = if report.verified {
        "Verified"
    } else {
        "Copied"
    }
    .into();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Cursor};

    fn volume(name: &str, disk: u32, bus: i32) -> Volume {
        Volume {
            volume_name: name.into(),
            extents: vec![Extent {
                disk_number: disk,
                starting_offset: 1024,
                length: 4096,
            }],
            disks: vec![Disk {
                disk_number: disk,
                bus_type: bus,
                removable: false,
                hotplug: false,
            }],
        }
    }

    #[test]
    fn destination_requires_a_different_known_external_physical_disk() {
        let source = volume("source", 0, 17);
        assert!(validate_destination(&source, &volume("external", 1, 7)).is_ok());
        assert!(
            validate_destination(&source, &volume("SOURCE", 1, 7))
                .unwrap_err()
                .to_string()
                .contains("same volume")
        );
        assert!(
            validate_destination(&source, &volume("other partition", 0, 7))
                .unwrap_err()
                .to_string()
                .contains("same physical disk")
        );
        assert!(validate_destination(&source, &volume("internal", 1, 17)).is_err());
        for bus in [0, 8, 9, 14, 15, 16, 20, 127, -1] {
            let mut target = volume("unknown", 1, bus);
            target.disks[0].hotplug = true;
            assert!(validate_destination(&source, &target).is_err(), "{bus}");
        }
        // A distinct exported number on iSCSI/Spaces is not proof of distinct
        // backing storage. Hardware RAID remains a supported source.
        for bus in [0, 9, 14, 15, 16, 20, 127, -1] {
            assert!(
                validate_destination(&volume("virtual source", 0, bus), &volume("usb", 1, 7))
                    .is_err(),
                "{bus}"
            );
        }
        assert!(validate_destination(&volume("raid source", 0, 8), &volume("usb", 1, 7)).is_ok());
        let mut target = volume("external eSATA", 1, 11);
        target.disks[0].hotplug = true;
        assert!(validate_destination(&source, &target).is_ok());
        target.extents.push(Extent {
            disk_number: 0,
            starting_offset: 1024,
            length: 4096,
        });
        target.disks.push(source.disks[0].clone());
        assert!(validate_destination(&source, &target).is_err());
        target.extents[1].disk_number = 2;
        assert!(validate_destination(&source, &target).is_err()); // missing disk identity
        target.extents.clear();
        assert!(validate_destination(&source, &target).is_err());
    }

    #[test]
    fn capacity_checks_include_reserve_overflow_and_fat32_limit() {
        assert!(validate_capacity(4096, 2 * 1024 * 1024, 0, "NTFS").is_ok());
        assert!(validate_capacity(4096, 4096, 0, "NTFS").is_err());
        assert!(validate_capacity(4096, u64::MAX, u64::MAX, "NTFS").is_err());
        assert!(validate_capacity(u64::MAX, u64::MAX, 0, "NTFS").is_err());
        assert!(validate_capacity(1u64 << 32, u64::MAX, 0, "fat32").is_err());
        assert!(validate_capacity(1u64 << 32, u64::MAX, 0, "exFAT").is_ok());
    }

    #[test]
    fn byte_exact_copy_hash_verification_and_corruption_detection() {
        let bytes: Vec<u8> = (0..2_100_123).map(|n| (n % 251) as u8).collect();
        let mut input = Cursor::new(&bytes);
        let mut output = Vec::new();
        let mut copied = 0;
        let mut progress = Vec::new();
        let mut hasher = Sha256::new();
        copy_exact(
            &mut input,
            &mut output,
            bytes.len() as u64,
            &mut copied,
            Some(&mut hasher),
            |n| progress.push(n),
        )
        .unwrap();
        let hash = crate::model::hex(&hasher.finalize());
        assert_eq!(bytes, output);
        assert_eq!(copied, bytes.len() as u64);
        assert_eq!(hash, crate::model::sha256(&bytes));
        assert_eq!(progress.last(), Some(&copied));
        assert!(progress.windows(2).all(|w| w[0] < w[1]));
        assert!(verify_image(&mut Cursor::new(&output), copied, &hash, |_| {}).is_ok());
        output[4096] ^= 1;
        assert!(verify_image(&mut Cursor::new(&output), copied, &hash, |_| {}).is_err());
        assert!(
            verify_image(
                &mut Cursor::new(&bytes),
                copied - 1,
                &crate::model::sha256(&bytes[..bytes.len() - 1]),
                |_| {}
            )
            .is_err()
        );
    }

    #[test]
    fn reopened_image_length_is_checked_before_bounding_the_reader() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("image.dd.partial");
        let expected = vec![0x42u8; 512];
        let hash = crate::model::sha256(&expected);
        for actual_length in [1024, 513, 511, 0, 512] {
            std::fs::write(&path, vec![0x42u8; actual_length]).unwrap();
            for sector in [None, Some(512)] {
                let result = prepare_readback(std::fs::File::open(&path).unwrap(), 512, sector);
                if actual_length == 512 {
                    let mut reader = result.unwrap();
                    assert!(verify_image(&mut reader, 512, &hash, |_| {}).is_ok());
                } else {
                    assert!(
                        result.is_err(),
                        "file size {actual_length}, sector {sector:?}"
                    );
                }
            }
        }
    }
    struct BrokenWriter {
        bytes: Vec<u8>,
        limit: usize,
    }
    impl Write for BrokenWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let n = bytes.len().min(self.limit - self.bytes.len());
            if n == 0 {
                return Err(io::Error::other("simulated full disk"));
            }
            self.bytes.extend_from_slice(&bytes[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn source_truncation_and_partial_writes_never_claim_success() {
        let mut copied = 0;
        let mut out = Vec::new();
        assert!(
            copy_exact(
                &mut Cursor::new(b"short"),
                &mut out,
                9,
                &mut copied,
                None,
                |_| {}
            )
            .is_err()
        );
        assert_eq!(copied, 5);
        assert_eq!(&out, b"short");
        let mut out = BrokenWriter {
            bytes: Vec::new(),
            limit: 3,
        };
        assert!(
            copy_exact(
                &mut Cursor::new(b"abcdef"),
                &mut out,
                6,
                &mut copied,
                None,
                |_| {}
            )
            .is_err()
        );
        assert_eq!(copied, 3);
        assert_eq!(&out.bytes, b"abc");
    }
}
