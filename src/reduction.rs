// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5

use crate::{collect::human_bytes, model::Source, ui};
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VolumeSpace {
    total: u64,
    unused: u64,
}

impl VolumeSpace {
    #[cfg(any(windows, target_os = "linux", test))]
    fn new(total: u64, unused: u64) -> Option<Self> {
        (unused <= total).then_some(Self { total, unused })
    }

    pub fn used(self) -> u64 {
        self.total - self.unused
    }
}

impl std::fmt::Display for VolumeSpace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} Used / {} Unused / {} Total",
            human_bytes(self.used()),
            human_bytes(self.unused),
            human_bytes(self.total)
        )
    }
}

/// Sample the original volumes before acquisition creates snapshots or writes evidence.
/// An extracted directory has no trustworthy original-volume usage.
pub fn source_volume_space(sources: &[Source]) -> Option<VolumeSpace> {
    let mut seen = HashSet::new();
    let mut sum = VolumeSpace::default();
    for source in sources {
        let (id, space) = volume_usage(source)?;
        if seen.insert(id) {
            sum.total = sum.total.checked_add(space.total)?;
            sum.unused = sum.unused.checked_add(space.unused)?;
        }
    }
    (!sources.is_empty()).then_some(sum)
}

#[cfg(windows)]
fn volume_usage(source: &Source) -> Option<(String, VolumeSpace)> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        GetDiskFreeSpaceExW, GetVolumeNameForVolumeMountPointW,
    };

    // This API requires an actual mount point (including a trailing backslash).
    // An arbitrary directory on the analyst's drive must not qualify.
    let mut path: Vec<u16> = source.live_root().as_os_str().encode_wide().collect();
    if !path.ends_with(&[b'\\' as u16]) {
        path.push(b'\\' as u16);
    }
    path.push(0);
    let mut volume = [0u16; 64];
    // SAFETY: terminated input and writable buffer with the supplied length.
    if unsafe {
        GetVolumeNameForVolumeMountPointW(path.as_ptr(), volume.as_mut_ptr(), volume.len() as u32)
    } == 0
    {
        return None;
    }
    let end = volume.iter().position(|&c| c == 0)?;
    let id = String::from_utf16(&volume[..end])
        .ok()?
        .to_ascii_lowercase();
    let (mut total, mut free, mut available) = (0u64, 0u64, 0u64);
    // SAFETY: the mount API returned a terminated volume name; outputs are writable.
    if unsafe { GetDiskFreeSpaceExW(volume.as_ptr(), &mut available, &mut total, &mut free) } == 0
        || available != free
    {
        // A per-user quota can also limit the returned total capacity.
        return None;
    }
    Some((id, VolumeSpace::new(total, free)?))
}

#[cfg(target_os = "linux")]
fn volume_usage(source: &Source) -> Option<(u64, VolumeSpace)> {
    use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
    let root = source.live_root();
    let mut encoded = Vec::new();
    for &byte in root.as_os_str().as_bytes() {
        match byte {
            b' ' => encoded.extend_from_slice(br"\040"),
            b'\t' => encoded.extend_from_slice(br"\011"),
            b'\n' => encoded.extend_from_slice(br"\012"),
            b'\\' => encoded.extend_from_slice(br"\134"),
            _ => encoded.push(byte),
        }
    }
    // Field four is the root within the filesystem, field five the mount path.
    // A bind mount of a subdirectory still lacks the original drive baseline.
    let mountinfo = std::fs::read("/proc/self/mountinfo").ok()?;
    let full_volume = mountinfo.split(|&b| b == b'\n').any(|line| {
        let mut fields = line.split(|&b| b == b' ');
        fields.nth(3) == Some(&b"/"[..]) && fields.next() == Some(encoded.as_slice())
    });
    if !full_volume {
        return None;
    }
    let stat = fs2::statvfs(root).ok()?;
    Some((
        root.metadata().ok()?.dev(),
        VolumeSpace::new(stat.total_space(), stat.free_space())?,
    ))
}

#[cfg(not(any(windows, target_os = "linux")))]
fn volume_usage(_: &Source) -> Option<(u64, VolumeSpace)> {
    None
}

pub(crate) fn description(original: Option<u64>, saved: u64) -> String {
    let Some(used) = original else {
        return "Unavailable (original source volume usage is unknown)".into();
    };
    if used == 0 {
        return "Unavailable (source volumes reported 0 B used)".into();
    }
    let difference = used.abs_diff(saved);
    let percent = difference as f64 / used as f64 * 100.0;
    let percent = if saved > 0 && saved < used && percent >= 99.995 {
        ">99.99%".to_owned()
    } else if difference > 0 && percent < 0.005 {
        "<0.01%".to_owned()
    } else {
        format!("{percent:.2}%")
    };
    let change = if saved > used { "increase" } else { "decrease" };
    format!(
        "{} ({percent} {change} from {} used)",
        human_bytes(difference),
        human_bytes(used)
    )
}

pub(crate) fn print(original: Option<u64>, saved: u64) {
    ui::field("Reduction", description(original, saved));
}

pub fn report_delivery(destination: &str, bytes: u64, original: Option<u64>) {
    ui::field(
        "Results saved",
        format!(
            "{destination} ( {} in delivery objects )",
            human_bytes(bytes)
        ),
    );
    print(original, bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn displays_source_capacity_and_rejects_impossible_values() {
        let gib = 1 << 30;
        let space = VolumeSpace::new(100 * gib, 60 * gib).unwrap();
        assert_eq!(space.used(), 40 * gib);
        assert_eq!(
            space.to_string(),
            "40.0 GiB Used / 60.0 GiB Unused / 100.0 GiB Total"
        );
        assert!(VolumeSpace::new(10, 11).is_none());
    }

    #[test]
    fn an_extracted_folder_does_not_inherit_analyst_disk_usage() {
        let temp = tempfile::tempdir().unwrap();
        let folder = crate::discovery::directory_source(temp.path(), "C", "Host").unwrap();
        assert_eq!(source_volume_space(&[folder]), None);
        assert_eq!(source_volume_space(&[]), None);
    }

    #[test]
    fn reports_savings_and_growth_against_source_usage() {
        assert_eq!(
            description(Some(4096), 1024),
            "3.0 KiB (75.00% decrease from 4.0 KiB used)"
        );
        assert_eq!(
            description(Some(1024), 1536),
            "512 B (50.00% increase from 1.0 KiB used)"
        );
        assert_eq!(
            description(Some(512), 512),
            "0 B (0.00% decrease from 512 B used)"
        );
        assert!(description(Some(10_000_000), 1).contains(">99.99% decrease"));
        assert!(description(Some(10_000_000), 0).contains("100.00% decrease"));
        assert!(description(Some(10_000_000), 9_999_999).contains("<0.01% decrease"));
        assert!(description(None, 3).starts_with("Unavailable"));
        assert!(description(Some(0), 3).starts_with("Unavailable"));
    }
}
