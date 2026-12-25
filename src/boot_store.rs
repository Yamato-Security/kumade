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

//! A narrowly scoped live FAT32 fallback for sharing-locked Windows boot stores.
//! Use Windows' allocation map for a validated file, never a volume-wide content search.
use anyhow::{Context, Result, ensure};
use std::{
    io::{Read, Seek, SeekFrom},
    path::Path,
};

fn boot_path(relative: &Path) -> bool {
    let Some(path) = relative.to_str() else {
        return false;
    };
    let path = path.replace('\\', "/").to_ascii_lowercase();
    path.rsplit_once('/').is_some_and(|(parent, name)| {
        matches!(
            parent,
            "boot" | "efi/microsoft/boot" | "efi/microsoft/recovery"
        ) && matches!(name, "bcd" | "bcd.log" | "bcd.log1" | "bcd.log2")
    })
}

struct Layout {
    volume_bytes: u64,
    data_start: u64,
    cluster_bytes: u64,
}

impl Layout {
    /// RETRIEVAL_POINTERS_BUFFER starts with a DWORD count, padding, and
    /// StartingVcn. The following pairs are exclusive NextVcn and starting Lcn.
    /// Validate the entire map before reading any range, even for a capped copy.
    fn read(
        &self,
        device: &mut (impl Read + Seek),
        map: &[i64],
        size: u64,
        limit: u64,
    ) -> Result<Vec<u8>> {
        ensure!(
            self.cluster_bytes.is_power_of_two() && self.data_start < self.volume_bytes,
            "Invalid FAT32 geometry"
        );
        let clusters = (self.volume_bytes - self.data_start) / self.cluster_bytes;
        ensure!(
            map.len() >= 2
                && map[1] == 0
                && map.len().is_multiple_of(2)
                && usize::try_from(map[0]).ok() == Some((map.len() - 2) / 2),
            "Invalid FAT32 extent header"
        );
        let mut vcn = 0;
        let mut ranges = Vec::new();
        for &[next, lcn] in map[2..].as_chunks::<2>().0 {
            let next = u64::try_from(next).context("Invalid FAT32 virtual cluster")?;
            let lcn = u64::try_from(lcn).context("Invalid or sparse FAT32 extent")?;
            ensure!(
                next > vcn && next <= clusters && lcn <= clusters - (next - vcn),
                "Invalid or out-of-volume FAT32 extent"
            );
            // Both products fit within the checked volume length.
            let start = self.data_start + lcn * self.cluster_bytes;
            ranges.push(start..start + (next - vcn) * self.cluster_bytes);
            vcn = next;
        }
        ensure!(
            vcn * self.cluster_bytes >= size,
            "Incomplete FAT32 allocation map"
        );
        let mut physical = ranges.clone();
        physical.sort_unstable_by_key(|r| r.start);
        ensure!(
            physical.windows(2).all(|w| w[0].end <= w[1].start),
            "Overlapping FAT32 extents"
        );
        let mut data = vec![0; usize::try_from(size.min(limit))?];
        let mut remaining = &mut data[..];
        for range in ranges {
            if remaining.is_empty() {
                break;
            }
            let count = (range.end - range.start).min(remaining.len() as u64) as usize;
            device.seek(SeekFrom::Start(range.start))?;
            device.read_exact(&mut remaining[..count])?;
            remaining = &mut remaining[count..];
        }
        Ok(data)
    }
}

#[cfg(windows)]
pub(crate) use windows::{eligible, read};

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::{
        discovery::{fingerprint, same_version},
        metadata,
        model::{Fingerprint, Source},
        platform, raw,
    };
    use std::{
        fs::File,
        io,
        os::windows::{fs::MetadataExt, io::AsRawHandle},
        ptr,
    };
    use windows_sys::Win32::{
        Storage::FileSystem::*,
        System::{
            IO::DeviceIoControl,
            Ioctl::{FSCTL_GET_RETRIEVAL_POINTER_BASE, FSCTL_GET_RETRIEVAL_POINTERS},
        },
    };

    pub(crate) fn eligible(
        source: &Source,
        path: &Path,
        relative: &Path,
        error: &anyhow::Error,
    ) -> bool {
        source.is_live_read()
            && source.image.is_none()
            && source.raw_device.is_none()
            && error
                .downcast_ref::<io::Error>()
                .is_some_and(|e| matches!(e.raw_os_error(), Some(32 | 33)))
            && boot_path(relative)
            && path == source.root.join(relative)
    }

    pub(crate) struct Payload {
        pub data: Vec<u8>,
        pub before: Fingerprint,
        pub after: Fingerprint,
        pub attributes: u32,
    }

    // Keep bytes private until a second allocation query confirms the same map.
    // Do not let a file with a boot-store name drive an unbounded allocation.
    const MAX_BYTES: u64 = 64 * 1024 * 1024;

    pub(crate) fn read(
        source: &Source,
        path: &Path,
        relative: &Path,
        max: Option<u64>,
    ) -> Result<Payload> {
        let input = platform::open_source_attributes(path, &source.root)?;
        let volume = platform::checked_file_volume(&input, &source.root, relative)?;
        let meta = input.metadata()?;
        let mut before = fingerprint(&meta);
        before.identity = Some(metadata::file_identity(&input)?);
        ensure!(
            before.size <= MAX_BYTES,
            "Locked FAT32 boot store exceeds 64 MiB"
        );
        let (serial, _) = metadata::volume_file_reference(&input)?;
        let (sector, cluster_bytes) = cluster_size(&volume, serial)?;
        let raw = platform::open_source(Path::new(volume.trim_end_matches('\\')))?;
        let (volume_bytes, sector_bytes) = raw::device_geometry(&raw)?;
        ensure!(
            sector == sector_bytes as u64,
            "Inconsistent FAT32 sector sizes"
        );
        let mut base = [0i64];
        query(&raw, FSCTL_GET_RETRIEVAL_POINTER_BASE, &[], &mut base)?;
        let data_start = u64::try_from(base[0])?
            .checked_mul(sector)
            .context("Invalid FAT32 data offset")?;
        ensure!(data_start > 0, "Missing FAT32 data offset");
        let layout = Layout {
            volume_bytes,
            data_start,
            cluster_bytes,
        };
        let mut device = raw::DeviceReader::new(raw, volume_bytes, sector_bytes)?;
        let map = extents(&input, before.size, cluster_bytes)?;
        let data = layout.read(&mut device, &map, before.size, max.unwrap_or(before.size))?;
        let current = extents(&input, before.size, cluster_bytes)?;
        let mut after = fingerprint(&input.metadata()?);
        after.identity = Some(metadata::file_identity(&input)?);
        ensure!(
            map == current
                && same_version(&before, &after)
                && volume == platform::checked_file_volume(&input, &source.root, relative)?,
            "FAT32 boot store changed during raw acquisition"
        );
        Ok(Payload {
            data,
            before,
            after,
            attributes: meta.file_attributes(),
        })
    }

    fn cluster_size(volume: &str, serial: u32) -> Result<(u64, u64)> {
        let root: Vec<u16> = volume.encode_utf16().chain(Some(0)).collect();
        let mut fs = [0u16; 32];
        let mut id = 0;
        // SAFETY: NUL-terminated volume root, writable serial and filesystem buffer.
        if unsafe {
            GetVolumeInformationW(
                root.as_ptr(),
                ptr::null_mut(),
                0,
                &mut id,
                ptr::null_mut(),
                ptr::null_mut(),
                fs.as_mut_ptr(),
                fs.len() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error().into());
        }
        ensure!(
            serial == id
                && fs
                    .iter()
                    .copied()
                    .take_while(|&c| c != 0)
                    .eq("FAT32".encode_utf16()),
            "Locked boot store is not on the expected FAT32 volume"
        );
        let (mut sectors, mut bytes, mut free, mut total) = (0, 0, 0, 0);
        // SAFETY: the root is terminated, all four output words are writable.
        if unsafe {
            GetDiskFreeSpaceW(
                root.as_ptr(),
                &mut sectors,
                &mut bytes,
                &mut free,
                &mut total,
            )
        } == 0
        {
            return Err(io::Error::last_os_error().into());
        }
        ensure!(
            (512..=4096).contains(&bytes)
                && bytes.is_power_of_two()
                && sectors.is_power_of_two()
                && sectors <= 128,
            "Invalid FAT32 cluster size"
        );
        Ok((u64::from(bytes), u64::from(bytes) * u64::from(sectors)))
    }

    fn extents(input: &File, size: u64, cluster: u64) -> Result<Vec<i64>> {
        if size == 0 {
            return Ok(vec![0, 0]);
        }
        let mut map = vec![0; 2 + 2 * usize::try_from(size.div_ceil(cluster))?];
        let used = query(input, FSCTL_GET_RETRIEVAL_POINTERS, &[0], &mut map)?;
        map.truncate(used);
        // The DWORD count is followed by four bytes of unspecified padding.
        map[0] &= i64::from(u32::MAX);
        Ok(map)
    }

    fn query(file: &File, code: u32, input: &[i64], output: &mut [i64]) -> Result<usize> {
        let mut bytes = 0;
        let src = if input.is_empty() {
            ptr::null()
        } else {
            input.as_ptr().cast()
        };
        // SAFETY: the handle and aligned buffers live throughout this synchronous call.
        // Both buffer sizes are bounded by the 64 MiB source cap above.
        if unsafe {
            DeviceIoControl(
                file.as_raw_handle(),
                code,
                src,
                size_of_val(input) as u32,
                output.as_mut_ptr().cast(),
                size_of_val(output) as u32,
                &mut bytes,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error()).context("Cannot query FAT32 allocation");
        }
        ensure!(
            bytes > 0 && bytes.is_multiple_of(8) && bytes as usize <= size_of_val(output),
            "Invalid FAT32 allocation response"
        );
        Ok(bytes as usize / 8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn only_catalogued_boot_stores_and_logs_are_eligible() {
        for name in [
            "Boot/BCD",
            r"EFI\Microsoft\Boot\BCD.LOG",
            "efi/microsoft/recovery/bcd.log1",
            "BOOT/Bcd.Log2",
        ] {
            assert!(boot_path(Path::new(name)), "{name}");
        }
        for name in [
            "BCD",
            "/Boot/BCD",
            "other/boot/BCD",
            "Boot/../Boot/BCD",
            "Boot/BCD:secret",
            "Boot/BCD.LOG3",
            "EFI/Microsoft/Boot/bootmgr.efi",
            "EFI/Boot/BCD",
        ] {
            assert!(!boot_path(Path::new(name)), "{name}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn fallback_requires_a_lock_on_the_live_source_itself() {
        let tmp = tempfile::tempdir().unwrap();
        let mut source = crate::discovery::directory_source(tmp.path(), "D", "TEST").unwrap();
        let rel = Path::new(r"EFI\Microsoft\Boot\BCD");
        let path = source.root.join(rel);
        let lock = std::io::Error::from_raw_os_error(32).into();
        let denied = std::io::Error::from_raw_os_error(5).into();
        assert!(!eligible(&source, &path, rel, &lock));
        source.live = true;
        assert!(eligible(&source, &path, rel, &lock));
        assert!(!eligible(&source, &path, rel, &denied));
        assert!(!eligible(
            &source,
            &source.root.join("copy").join(rel),
            rel,
            &lock
        ));
        source.raw_device = Some(source.root.clone());
        assert!(!eligible(&source, &path, rel, &lock));
        source.raw_device = None;
        source.snapshot = Some(crate::vss::Snapshot {
            snapshot_id: String::new(),
            snapshot_set_id: String::new(),
            provider_id: String::new(),
            original_volume: String::new(),
            original_root: source.root.clone(),
            device_object: source.root.clone(),
            created_utc: String::new(),
            attributes: 0,
            consistency: String::new(),
            writers_participated: None,
            owned_by_collector: None,
        });
        assert!(!eligible(&source, &path, rel, &lock));
    }

    // Two reserved sectors, then four logical clusters in physical order
    // 2, 0, 1, 3. Only the first byte of the last cluster belongs to the file.
    const MAP: &[i64] = &[3, 0, 1, 2, 3, 0, 4, 3];
    const LAYOUT: Layout = Layout {
        volume_bytes: 24,
        data_start: 8,
        cluster_bytes: 4,
    };

    #[test]
    fn fragmented_fat32_in_logical_order_excluding_slack_and_obeying_reservations() {
        let mut raw = Cursor::new(b"reservedEFGHIJKLABCDMxxx");
        for len in 0..=14 {
            let bytes = LAYOUT.read(&mut raw, MAP, 13, len).unwrap();
            assert_eq!(bytes, &b"ABCDEFGHIJKLM"[..len.min(13) as usize]);
        }
        assert!(
            LAYOUT
                .read(&mut Cursor::new(b"short"), MAP, 13, 13)
                .is_err()
        );
        assert!(LAYOUT.read(&mut raw, &[0, 0], 0, 0).unwrap().is_empty());
    }

    #[test]
    fn invalid_allocations_fail_before_reading_any_clusters() {
        for bad in [
            &[][..],
            &[1],
            &[1, 0, 1],
            &[2, 0, 1, 0],
            &[1, 4, 5, 0],
            &[1, 0, 0, 1],
            &[1, 0, -1, 0],
            &[1, 0, 1, -1],
            &[1, 0, 2, i64::MAX],
            &[1, 0, i64::MAX, 0],
            &[1, 0, 2, 3],
            &[2, 0, 2, 1, 3, 2],
            &[2, 0, 2, 1, 1, 0],
            &[1, 0, 1, 1],
        ] {
            let mut raw = Cursor::new([0u8; 24]);
            assert!(LAYOUT.read(&mut raw, bad, 5, 1).is_err(), "{bad:?}");
            assert_eq!(raw.position(), 0);
        }
        for bad in [
            Layout {
                data_start: 24,
                ..LAYOUT
            },
            Layout {
                cluster_bytes: 0,
                ..LAYOUT
            },
            Layout {
                cluster_bytes: 3,
                ..LAYOUT
            },
        ] {
            assert!(bad.read(&mut Cursor::new([0; 24]), MAP, 1, 1).is_err());
        }
    }
}
