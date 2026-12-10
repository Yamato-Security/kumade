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

//! Offline partition acquisition using the kernel block device and sysfs.
use super::*;
use anyhow::{Context, bail, ensure};
use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::{ErrorKind, SeekFrom},
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::PathBuf,
};

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct BlockVolume {
    volume_name: String,
    /// Kernel major:minor numbers as reported by sysfs.
    device_number: String,
    disk_device_number: String,
    disk_name: String,
    starting_offset: u64,
    length: u64,
}

struct BlockDevice {
    volume: BlockVolume,
    sector: u32,
    external: bool,
    // Paths of the physical USB device or SCSI target common to its LUNs.
    endpoints: Vec<PathBuf>,
    wwid: Option<String>,
}

fn number(path: &Path) -> Result<u64> {
    fs::read_to_string(path)
        .with_context(|| format!("Cannot read {}", path.display()))?
        .trim()
        .parse()
        .with_context(|| format!("Invalid block geometry in {}", path.display()))
}

fn sector_bytes(path: &Path) -> Result<u64> {
    // Linux expresses sysfs partition starts and sizes in 512-byte units, also on 4Kn.
    number(path)?
        .checked_mul(512)
        .context("Block extent overflows")
}

fn device_id(dev: libc::dev_t) -> String {
    format!("{}:{}", libc::major(dev), libc::minor(dev))
}

impl BlockDevice {
    fn inspect(dev: libc::dev_t, partition_required: bool) -> Result<Self> {
        let id = device_id(dev);
        let node = fs::canonicalize(Path::new("/sys/dev/block").join(&id))
            .with_context(|| format!("Cannot identify local block device {id} through sysfs"))?;
        Self::from_sysfs(&node, id, partition_required)
    }

    fn from_sysfs(node: &Path, id: String, partition_required: bool) -> Result<Self> {
        let partition = node.join("partition").try_exists()?;
        ensure!(
            partition || !partition_required,
            "Source must be a partition block device, for example /dev/sda2"
        );
        let disk = if partition {
            node.parent().context("Missing parent disk")?
        } else {
            node
        };
        ensure!(
            disk.join("device").is_dir() && fs::read_dir(disk.join("slaves"))?.next().is_none(),
            "Unsupported virtual or stacked device: {}",
            disk.display()
        );
        let mut external = false;
        let mut endpoints = Vec::new();
        for path in disk.ancestors() {
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            ensure!(
                !name.starts_with("session") && !name.starts_with("rport-"),
                "Cannot establish independent physical storage for a remote block device"
            );
            let subsystem = fs::read_link(path.join("subsystem")).ok();
            match subsystem
                .as_deref()
                .and_then(Path::file_name)
                .and_then(|s| s.to_str())
            {
                Some("usb") if path.join("idVendor").is_file() && !external => {
                    external = true;
                    endpoints.push(path.to_owned());
                }
                Some("firewire") => {
                    external = true;
                    endpoints.push(path.to_owned());
                }
                Some("mmc") => {
                    external |= fs::read_to_string(path.join("type"))?.trim() == "SD";
                    endpoints.push(path.to_owned());
                }
                Some("nvme") if path.join("transport").is_file() => {
                    ensure!(
                        fs::read_to_string(path.join("transport"))?.trim() == "pcie",
                        "Network-backed NVMe devices are unsupported"
                    );
                    endpoints.push(path.to_owned());
                }
                Some("scsi") if name.starts_with("target") => endpoints.push(path.to_owned()),
                _ => {}
            }
        }
        // Different paths to the same LUN can have different major:minor numbers.
        let mut wwid = None;
        for path in [disk.join("wwid"), disk.join("device/wwid")] {
            match fs::read_to_string(path) {
                Ok(value) if !value.trim().is_empty() => {
                    wwid = Some(value.trim().to_ascii_lowercase());
                    break;
                }
                Ok(_) => {}
                // SCSI exports device/wwid even on media without a VPD identifier.
                Err(e)
                    if e.kind() == ErrorKind::NotFound || e.raw_os_error() == Some(libc::ENXIO) => {
                }
                Err(e) => return Err(e).context("Cannot check the disk's worldwide identifier"),
            }
        }
        external |= number(&disk.join("removable"))? == 1;
        let sector = u32::try_from(number(&disk.join("queue/logical_block_size"))?)?;
        let length = sector_bytes(&node.join("size"))?;
        ensure!(
            sector >= 512
                && sector.is_power_of_two()
                && length > 0
                && length.is_multiple_of(u64::from(sector)),
            "Invalid block device geometry"
        );
        let name = |path: &Path| -> Result<String> {
            Ok(path
                .file_name()
                .and_then(|n| n.to_str())
                .context("Missing kernel device name")?
                .to_owned())
        };
        Ok(Self {
            volume: BlockVolume {
                volume_name: format!("/dev/{}", name(node)?),
                device_number: id,
                disk_device_number: fs::read_to_string(disk.join("dev"))?.trim().to_owned(),
                disk_name: name(disk)?,
                starting_offset: if partition {
                    sector_bytes(&node.join("start"))?
                } else {
                    0
                },
                length,
            },
            sector,
            external,
            endpoints,
            wwid,
        })
    }

    fn check_destination(&self, dest: &Self) -> Result<()> {
        ensure!(
            self.volume.disk_device_number != dest.volume.disk_device_number
                && !(self.wwid.is_some() && self.wwid == dest.wwid)
                && !self.endpoints.iter().any(|ep| dest.endpoints.contains(ep)),
            "Destination is on the same physical disk or storage device as the source"
        );
        ensure!(
            dest.external,
            "Destination must be a separate external disk (USB, FireWire, SD or removable media)"
        );
        Ok(())
    }
}

fn fd_path(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

fn directory(path: &Path) -> Result<File> {
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?)
}

fn create_child(parent: &File, name: &std::ffi::OsStr, exclusive: bool) -> Result<File> {
    let path = fd_path(parent).join(name);
    match DirBuilder::new().mode(0o700).create(&path) {
        Err(e) if e.kind() == ErrorKind::AlreadyExists && !exclusive => {}
        result => {
            result.with_context(|| format!("Cannot create output directory {}", name.display()))?
        }
    }
    let child = directory(&path)?;
    ensure!(
        child.metadata()?.dev() == parent.metadata()?.dev(),
        "Destination mount changed during setup"
    );
    Ok(child)
}

fn new_file(path: &Path) -> Result<File> {
    Ok(OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?)
}

pub(super) fn open_readback(
    path: &Path,
    length: u64,
    _: u32,
) -> Result<(Box<dyn Read>, &'static str)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    ensure!(
        file.metadata()?.is_file(),
        "Expected an ordinary image file"
    );
    Ok((prepare_readback(file, length, None)?, "Buffered"))
}

pub(super) fn run(options: &Options) -> Result<()> {
    ensure!(!options.vss, "VSS snapshots require Windows");
    let src = Path::new(&options.source);
    ensure!(
        fs::metadata(src)
            .with_context(|| format!("Cannot inspect source {}", src.display()))?
            .file_type()
            .is_block_device(),
        "Source must be a partition block device, for example /dev/sda2"
    );
    let mut reader = OpenOptions::new().read(true)
        .custom_flags(libc::O_EXCL | libc::O_NONBLOCK)
        .open(src).with_context(|| format!("Cannot claim {} for offline imaging; unmount the partition, release other holders and check read permission", src.display()))?;
    let meta = reader.metadata()?;
    ensure!(
        meta.file_type().is_block_device(),
        "Opened source is not a block device"
    );
    let source = BlockDevice::inspect(meta.rdev(), true)?;
    let length = reader.seek(SeekFrom::End(0))?;
    ensure!(
        length == source.volume.length,
        "Partition length differs from sysfs"
    );
    reader.rewind()?;

    let computer = fs::read_to_string("/proc/sys/kernel/hostname")?
        .trim()
        .to_owned();
    let label = Path::new(&source.volume.volume_name)
        .file_name()
        .context("Missing partition name")?;
    let image_name = format!("{}.dd", label.display());
    const CONSISTENCY: &str =
        "Offline partition opened read-only with an exclusive Linux block-device claim.";
    let output_dir = match &options.destination {
        Destination::Sftp(args) => {
            return stream_partition(
                reader,
                args,
                Partition {
                    source: source.volume,
                    computer,
                    image: image_name,
                    length,
                    sector: source.sector,
                    consistency: CONSISTENCY,
                    snapshot: None,
                },
                options.quiet,
            );
        }
        Destination::Local(path) => path,
    };
    // Pin the approved mount before creating even a directory. Resolve children
    // relative to held directory handles so a renamed/replaced mount cannot redirect writes.
    let out = crate::paths::resolve_future(output_dir)?;
    let mut ancestor = out.as_path();
    while !ancestor.try_exists()? {
        ancestor = ancestor.parent().context("No existing output parent")?;
    }
    let mut parent = directory(ancestor)?;
    let dest = BlockDevice::inspect(parent.metadata()?.dev(), false)
        .context("Output must be on a mounted, identifiable external block device")?;
    source.check_destination(&dest)?;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: parent is open, and fstatfs initializes the supplied buffer on success.
    if unsafe { libc::fstatfs(parent.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: fstatfs returned success above.
    let stat = unsafe { stat.assume_init() };
    let filesystem = match stat.f_type {
        0x4d44 => "FAT32",
        0xef53 | 0x58465342 | 0x2011bab0 | 0x7366746e | 0x5346544e => "ext/XFS/exFAT/NTFS",
        _ => bail!("Unsupported destination filesystem; use ext4, XFS, exFAT, FAT or kernel NTFS"),
    };
    validate_capacity(
        length,
        fs2::available_space(fd_path(&parent))?,
        options.reserve_mib,
        filesystem,
    )?;
    for name in out.strip_prefix(ancestor)?.iter() {
        parent = create_child(&parent, name, false)?;
    }
    let started = crate::model::utc_now();
    let run_name = crate::paths::run_name(&computer, &started)?;
    let folder = create_child(&parent, run_name.as_ref(), true)?;
    let root = fd_path(&folder);
    let output = out.join(&run_name);
    let partial_name = format!("{image_name}.partial");
    let partial = root.join(&partial_name);
    let mut receipt = new_file(&root.join("ForensicCopy.json"))?;
    let file = new_file(&partial)?;
    ensure!(
        file.metadata()?.dev() == folder.metadata()?.dev(),
        "Image destination changed"
    );
    let sector = source.sector;
    let mut report = Report {
        schema_version: 1,
        version: env!("CARGO_PKG_VERSION").into(),
        computer,
        started_utc: started,
        finished_utc: None,
        status: "InProgress".into(),
        source: source.volume,
        destination: dest.volume,
        expected_bytes: length,
        bytes_copied: 0,
        logical_sector_size: sector,
        image: partial_name,
        hash_requested: options.hash,
        acquired_sha256: None,
        image_sha256: None,
        readback: "None".into(),
        verified: false,
        snapshot: None,
        error: None,
        consistency: CONSISTENCY.into(),
    };
    write_report(&mut receipt, &report)?;
    folder.sync_all()?;
    parent.sync_all()?;
    if !options.quiet {
        crate::ui::banner();
        crate::ui::field("Start time", &report.started_utc);
        crate::ui::field("Source", &report.source.volume_name);
        crate::ui::field("Partition size", crate::collect::human_bytes(length));
        crate::ui::status("Copying partition. Please wait.");
    }
    let result = write_image(
        reader,
        file,
        &partial,
        &root.join(&image_name),
        &mut report,
        options.hash.then_some(sector),
        options.quiet,
    );
    report.finished_utc = Some(crate::model::utc_now());
    match &result {
        Ok(()) => {
            report.image = image_name;
            folder.sync_all()?;
        }
        Err(e) => {
            report.status = "Failed".into();
            report.error = Some(format!("{e:#}"));
        }
    }
    write_report(&mut receipt, &report)?;
    result.with_context(|| format!("Incomplete image retained in {}", output.display()))?;
    if !options.quiet {
        crate::ui::field(
            "Bytes copied",
            crate::collect::human_bytes(report.bytes_copied),
        );
        if let Some(hash) = &report.image_sha256 {
            crate::ui::field("SHA-256", hash);
            crate::ui::field("Verification", "Passed (buffered readback)");
        } else {
            crate::ui::field(
                "Verification",
                "Skipped (use --verify-sha256 for SHA-256 readback)",
            );
        }
        crate::ui::field("Results saved", output.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn fixture(root: &Path, disk: &str, id: &str) -> Result<PathBuf> {
        let parent = root.join(disk);
        for folder in ["device", "slaves", "queue", "p1"] {
            fs::create_dir_all(parent.join(folder))?;
        }
        fs::write(parent.join("dev"), id)?;
        fs::write(parent.join("removable"), "0")?;
        fs::write(parent.join("queue/logical_block_size"), "4096")?;
        let part = parent.join("p1");
        fs::write(part.join("partition"), "1")?;
        fs::write(part.join("start"), "2048")?;
        fs::write(part.join("size"), "32")?;
        Ok(part)
    }

    #[test]
    fn partitions_use_kernel_sector_units_and_independent_external_destinations() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let a = fixture(tmp.path(), "sda", "8:0")?;
        let b = fixture(tmp.path(), "sdb", "8:16")?;
        let source = BlockDevice::from_sysfs(&a, "8:1".into(), true)?;
        assert_eq!(source.volume.starting_offset, 1024 * 1024);
        assert_eq!(source.volume.length, 16 * 1024);
        assert_eq!(source.sector, 4096);
        assert!(BlockDevice::from_sysfs(a.parent().unwrap(), "8:0".into(), true).is_err());
        assert!(source.check_destination(&source).is_err());
        let disk = b.parent().unwrap();
        let inspect = || BlockDevice::from_sysfs(&b, "8:17".into(), false);
        assert!(source.check_destination(&inspect()?).is_err());
        symlink("/sys/bus/usb", disk.join("subsystem"))?;
        fs::write(disk.join("idVendor"), "1234")?;
        source.check_destination(&inspect()?)?;
        for part in [&a, &b] {
            fs::write(part.parent().unwrap().join("device/wwid"), "naa.111\n")?;
        }
        assert!(
            BlockDevice::from_sysfs(&a, "8:1".into(), true)?
                .check_destination(&inspect()?)
                .is_err()
        );
        fs::write(disk.join("slaves/other"), "")?;
        assert!(inspect().is_err());
        Ok(())
    }

    #[test]
    fn output_descendants_are_pinned_and_never_follow_symlinks() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let parent = directory(tmp.path())?;
        let first = create_child(&parent, "first".as_ref(), true)?;
        assert!(create_child(&parent, "first".as_ref(), true).is_err());
        symlink(tmp.path(), fd_path(&first).join("redirect"))?;
        assert!(create_child(&first, "redirect".as_ref(), false).is_err());
        Ok(())
    }
}
