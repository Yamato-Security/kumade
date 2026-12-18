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

//! Folders that configuration on the evidence names, such as the IIS log folders in
//! `applicationHost.config` and the Active Directory database folders in the registry.
//! Planning reads that configuration from each source, maps every Windows path it names
//! to the selected volume that holds it, and adds catalog patterns for that volume.
use crate::{catalog::Rules, discovery, model::Source, platform};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::Path,
};

/// The registry hive whose presence marks a volume as a Windows installation.
const SYSTEM_HIVE: &str = "Windows/System32/config/SYSTEM";

/// Whether `family` is in the catalog and the artifact selection.
pub(crate) fn selected(rules: &Rules, only: &[String], family: &str) -> bool {
    rules.has_family(family) && (only.is_empty() || only.iter().any(|id| id == family))
}

/// Add each source's configured patterns to `family`, in a copy of `rules` kept per source.
pub(crate) fn extend(
    configured: &mut BTreeMap<String, Rules>,
    rules: &Rules,
    family: &str,
    patterns: BTreeMap<String, BTreeSet<String>>,
) -> Result<()> {
    for (id, patterns) in patterns {
        configured
            .entry(id)
            .or_insert_with(|| rules.clone())
            .add_patterns(family, &patterns.into_iter().collect::<Vec<_>>())?;
    }
    Ok(())
}

/// Read a file of at most `limit` bytes by its volume-relative path (any case), or `None`
/// when it does not exist. Links and reparse points are not followed.
pub(crate) fn read_file(source: &Source, path: &str, limit: u64) -> Result<Option<Vec<u8>>> {
    if let Some(image) = &source.image {
        return image.read_small(path, limit);
    }
    let Some(found) = discovery::find_case_path(&source.root, Path::new(path))? else {
        return Ok(None);
    };
    let file = platform::open_source(&found)?;
    platform::validate_open_file(&file, &source.root)?;
    ensure!(
        file.metadata()?.len() <= limit,
        "{path} is larger than {limit} bytes"
    );
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "{path} is larger than {limit} bytes"
    );
    Ok(Some(bytes))
}

// Validate components before using them for either evidence reads or catalog patterns.
// An empty result is the volume root.
fn components(value: &str) -> Result<String> {
    ensure!(
        !value.starts_with(['/', '\\']),
        "expected a relative path: {value}"
    );
    let parts: Vec<_> = value
        .split(['/', '\\'])
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    for part in &parts {
        ensure!(
            *part != ".."
                && !part.ends_with([' ', '.'])
                && !part.contains([':', '*', '?', '<', '>', '"', '|'])
                && !part.chars().any(char::is_control),
            "unsupported path component in {value}"
        );
    }
    Ok(parts.join("/"))
}

/// A checked relative path below a volume root, never the root itself.
pub(crate) fn relative_path(value: &str) -> Result<String> {
    let path = components(value)?;
    ensure!(!path.is_empty(), "empty path or volume root");
    Ok(path)
}

fn letter(name: &str) -> Option<u8> {
    match name.as_bytes() {
        [c] if c.is_ascii_alphabetic() => Some(c.to_ascii_uppercase()),
        _ => None,
    }
}

/// The drive letter that a source's name shows: `C`, `C-VSS-…`, or a directory input
/// named `C` or `C%3A`. Mapped image partitions use their letter as the ID.
/// Never infer a letter from a numbered volume or the image file path.
pub(crate) fn source_letter(source: &Source) -> Option<u8> {
    let id = if source.snapshot.is_some() {
        source.id.split("-VSS-").next()?
    } else {
        &source.id
    };
    // Directory inputs can have duplicate labels (e.g. two mounts both named D).
    // Their plan IDs are disambiguated, but neither is a unique drive-letter mapping.
    letter(id).or_else(|| {
        if source.live || source.snapshot.is_some() || source.image.is_some() {
            return None;
        }
        let name = source.live_root().file_name()?.to_str()?;
        let lower = name.to_ascii_lowercase();
        letter(lower.strip_suffix("%3a").unwrap_or(&lower))
    })
}

/// Map an absolute Windows path on the computer of `system` to the selected source that
/// holds it, and the path below that volume's root (empty for the root itself).
/// `%SystemDrive%`, `%SystemRoot%` and `%windir%` name the system volume, with `Windows` as
/// the Windows directory. `system_letter` is the system volume's drive letter, used when
/// its source name shows none, such as a disk image partition.
pub(crate) fn locate<'a>(
    value: &str,
    system: &'a Source,
    system_letter: Option<u8>,
    sources: &'a [Source],
) -> Result<(&'a Source, String)> {
    let value = value.trim();
    for (variable, prefix) in [
        ("%SystemDrive%", ""),
        ("%SystemRoot%", "Windows"),
        ("%windir%", "Windows"),
    ] {
        if let Some(start) = value.get(..variable.len())
            && start.eq_ignore_ascii_case(variable)
        {
            let rest = &value[variable.len()..];
            ensure!(
                rest.is_empty() || rest.starts_with(['/', '\\']),
                "invalid variable path: {value}"
            );
            let path = format!("{prefix}/{}", rest.trim_start_matches(['/', '\\']));
            ensure!(
                !rest.contains('%'),
                "unresolved environment variable: {value}"
            );
            return Ok((system, components(path.trim_start_matches('/'))?));
        }
    }
    let path = value.strip_prefix(r"\\?\").unwrap_or(value);
    ensure!(
        !path.starts_with(['\\', '/']) && !path.to_ascii_lowercase().starts_with("unc\\"),
        "{value} is a network or device path"
    );
    ensure!(
        !path.contains('%'),
        "unresolved environment variable: {value}"
    );
    let [drive, b':', b'/' | b'\\', ..] = path.as_bytes() else {
        bail!("expected an absolute local drive path: {value}");
    };
    ensure!(drive.is_ascii_alphabetic(), "invalid drive letter: {value}");
    let path = components(path[3..].trim_start_matches(['/', '\\']))?;
    // Moving a drive letter with --map-drive can leave the old system volume
    // unlettered. Do not assign it the same letter again via SOFTWARE\SystemRoot.
    // A volume that holds another Windows installation is different: the analyst
    // lettered that installation, and its letters need not match this one's.
    let system_letter = system_letter.filter(|letter| {
        system.image.is_none()
            || !sources.iter().any(|s| {
                s.computer == system.computer
                    && s.root == system.root
                    && s.image.as_ref().is_some_and(|image| {
                        image.drive_letter_source.as_deref() == Some("Manual")
                            && image.drive_letter == Some(char::from(*letter))
                            && matches!(image.local_entry(SYSTEM_HIVE), Ok(None))
                    })
            })
    });
    let letter_of = |s: &Source| match source_letter(s) {
        None if s.id == system.id => system_letter,
        letter => letter,
    };
    let mut matches = sources.iter().filter(|s| {
        !s.metadata_only
            && s.computer == system.computer
            && letter_of(s) == Some(drive.to_ascii_uppercase())
            && match (&system.snapshot, &s.snapshot) {
                (None, None) => true,
                (Some(a), Some(b)) => {
                    s.id == system.id
                        || (!a.snapshot_set_id.is_empty()
                            && a.snapshot_set_id.eq_ignore_ascii_case(&b.snapshot_set_id))
                }
                _ => false,
            }
    });
    let target = matches.next().with_context(|| {
        format!("drive for {value} is unavailable or has no known mapping in the selected evidence")
    })?;
    ensure!(
        matches.next().is_none(),
        "ambiguous drive for {value} in the selected evidence"
    );
    Ok((target, path))
}

/// [`locate`] for a path below a volume root, without a known system drive letter.
pub(crate) fn local_path<'a>(
    value: &str,
    system: &'a Source,
    sources: &'a [Source],
) -> Result<(&'a Source, String)> {
    let (target, path) = locate(value, system, None, sources)?;
    ensure!(!path.is_empty(), "empty path or volume root");
    Ok((target, path))
}

/// Escape glob syntax so that each component of `path` matches only itself.
pub(crate) fn escape_path(path: &str) -> String {
    path.split('/')
        .map(globset::escape)
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn sources(root: &Path, ids: &[&str]) -> Vec<Source> {
        ids.iter()
            .map(|id| {
                let dir = root.join(id);
                fs::create_dir_all(&dir).unwrap();
                discovery::directory_source(&dir, id, "WEB").unwrap()
            })
            .collect()
    }

    #[test]
    fn drive_mapping_requires_one_selected_volume_and_a_valid_local_path() {
        let temp = TempDir::new().unwrap();
        let mut sources = sources(temp.path(), &["C", "D", "Volume-3"]);
        for path in [
            r"%unknown%\Logs",
            r"C:\a\..\b",
            r"C:\",
            r"Logs\relative",
            r"\\server\logs",
            r"E:\logs",
            r"D:\data:stream",
        ] {
            assert!(local_path(path, &sources[0], &sources).is_err(), "{path}");
        }
        assert_eq!(
            local_path(r"\\?\d:\logs", &sources[0], &sources)
                .unwrap()
                .0
                .id,
            "D"
        );
        assert_eq!(
            local_path(r"%systemroot%\Traces", &sources[2], &sources)
                .unwrap()
                .0
                .id,
            "Volume-3"
        );
        let other = temp.path().join("other/D");
        fs::create_dir_all(&other).unwrap();
        sources.push(discovery::directory_source(&other, "D-4", "WEB").unwrap());
        assert!(
            local_path(r"D:\Logs", &sources[0], &sources)
                .unwrap_err()
                .to_string()
                .contains("ambiguous")
        );
    }

    #[test]
    fn a_known_system_drive_letter_maps_an_unlabeled_system_volume_and_roots() {
        let temp = TempDir::new().unwrap();
        let sources = sources(temp.path(), &["Volume-1", "Volume-2", "D"]);
        let system = &sources[0];
        // Without the letter, C: names no selected volume.
        assert!(locate(r"C:\Windows\Logs", system, None, &sources).is_err());
        let (target, path) = locate(r"C:\Windows\Logs", system, Some(b'C'), &sources).unwrap();
        assert_eq!(
            (target.id.as_str(), path.as_str()),
            ("Volume-1", "Windows/Logs")
        );
        // Other letters still need a volume named after them.
        assert_eq!(
            locate(r"D:\", system, Some(b'C'), &sources).unwrap().0.id,
            "D"
        );
        assert_eq!(locate(r"d:\", system, Some(b'C'), &sources).unwrap().1, "");
        assert!(locate("D:", system, Some(b'C'), &sources).is_err());
        assert!(locate(r"E:\Logs", system, Some(b'C'), &sources).is_err());
        // The letter only stands in for the system volume, never for another unlabeled one.
        assert!(locate(r"C:\Logs", &sources[1], None, &sources).is_err());
        // A volume's own name takes precedence over the letter given for it.
        let (target, _) = locate(r"D:\Logs", &sources[2], Some(b'C'), &sources).unwrap();
        assert_eq!(target.id, "D");
        assert!(locate(r"C:\Logs", &sources[2], Some(b'C'), &sources).is_err());
    }
}
