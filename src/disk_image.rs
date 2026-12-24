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

//! Offline collection from read-only NTFS volumes inside E01 and raw disk images.
use crate::{
    catalog::Rules,
    model::{Fingerprint, Issue, PlannedFile, Source, SourceDiscovery},
    raw::filetime,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    fmt,
    fs::File,
    io::{self, Write},
    path::Path,
    sync::{Arc, OnceLock},
};
use ys_vhdx_mount::drives::DriveOverride;
use ys_vhdx_mount::image::{Image, ROOT_RECORD, ReparsePoint, Stat, Stream, Volume};

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ImageVolume {
    pub offset: u64,
    pub length: u64,
    index: usize,
    /// Mapped drive, also used as the collection directory. Index remains the
    /// original zero-based NTFS volume index, even when letters are out of order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_letter: Option<char>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_letter_source: Option<String>,
    #[serde(skip)]
    disk: Option<Arc<Image>>,
    #[serde(skip)]
    no_system_hive: OnceLock<bool>,
}

impl fmt::Debug for ImageVolume {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImageVolume")
            .field("offset", &self.offset)
            .field("length", &self.length)
            .field("index", &self.index)
            .finish()
    }
}

fn problem(id: &str, path: &Path, why: impl fmt::Display) -> Issue {
    Issue {
        source_id: id.into(),
        path: path.display().to_string(),
        status: "Failed".into(),
        reason: why.to_string(),
    }
}

/// Resolve only REG_BINARY drive-letter values from a clean or recovered hive.
/// Ignore device paths and volume names. Preserve conflicting values for the
/// resolver so a corrupt duplicate cannot turn into a unique assignment.
fn mounted_devices(image: &Image) -> std::result::Result<Vec<(char, Vec<u8>)>, String> {
    let Some(raw) = image.windows_system_hive().map_err(|e| e.to_string())? else {
        return Ok(Vec::new());
    };
    let logs = raw
        .logs
        .into_iter()
        .map(|(name, data)| registry::LogFile { name, data })
        .collect::<Vec<_>>();
    let (hive, recovery) = registry::Hive::open(raw.primary, &logs).map_err(|e| e.to_string())?;
    if recovery.dirty && !recovery.recovered {
        return Err("SYSTEM is dirty and could not be recovered".into());
    }
    let Some(key) = hive.key("MountedDevices") else {
        return Ok(Vec::new());
    };
    let (values, problems) = key.values();
    if !problems.is_empty() || values.len() != key.value_count() as usize {
        return Err("SYSTEM\\MountedDevices has unreadable entries".into());
    }
    let mut devices = Vec::new();
    for v in values {
        let name = v.name();
        let [prefix @ .., letter, b':'] = name.as_bytes() else {
            continue;
        };
        if !prefix.eq_ignore_ascii_case(br"\DosDevices\") || !letter.is_ascii_alphabetic() {
            continue;
        }
        let data = if v.value_type() == registry::ValueType::Binary && matches!(v.size(), 12 | 24) {
            v.data().unwrap_or_default()
        } else {
            Vec::new()
        };
        devices.push((char::from(*letter), data));
    }
    Ok(devices)
}

pub fn sources(path: &Path, computer: &str) -> Result<SourceDiscovery> {
    sources_with_drives(path, computer, &[])
}

pub fn sources_with_drives(
    path: &Path,
    computer: &str,
    overrides: &[DriveOverride],
) -> Result<SourceDiscovery> {
    let path = crate::platform::canonicalize(path)?;
    ensure!(
        path.is_file(),
        "Expected a regular disk image: {}",
        path.display()
    );
    let mut issues = Vec::new();
    let image = match path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "e01" => {
            let ewf = ewf_image::Image::open_with_options(
                &path,
                ewf_image::OpenOptions::default()
                    .with_strictness(ewf_image::OpenStrictness::Strict),
            )
            .context("Cannot open E01 segment set")?;
            ensure!(
                ewf.info().single_files.is_none(),
                "Expected a physical E01 image"
            );
            ensure!(
                ewf.info().acquisition_complete,
                "Incomplete E01 segment set"
            );
            if !ewf.acquisition_errors().is_empty() {
                issues.push(problem(
                    "Image",
                    &path,
                    format!(
                        "E01 records {} acquisition-error ranges in the original media",
                        ewf.acquisition_errors().len()
                    ),
                ));
            }
            Image::from_disk(
                Box::new(ewf.cursor()),
                ewf.media_size(),
                ewf.bytes_per_sector().unwrap_or(512),
            )?
        }
        "dd" => {
            let open = |sector| -> io::Result<Image> {
                let file = File::open(&path)?;
                let size = file.metadata()?.len();
                Image::from_disk(Box::new(file), size, sector)
            };
            // Raw images have no container header identifying the partition table's sector size.
            match open(512) {
                // A 512-byte interpretation can land on a real 4Kn partition by chance.
                // Prefer the table geometry that agrees with its NTFS boot sectors.
                Ok(image) if image.volumes.iter().any(|v| v.start != 0 && v.bytes_per_sector() == 4096) => {
                    match open(4096) {
                        Ok(native) if native.volumes.iter().all(|v| v.bytes_per_sector() == 4096) => native,
                        _ => image,
                    }
                }
                Ok(image) => image,
                Err(first) => open(4096).with_context(|| format!(
                    "Could not open NTFS image with 512-byte sectors ({first}) or 4096-byte sectors"
                ))?,
            }
        }
        _ => bail!(
            "Expected a raw .dd image or the first .E01 segment: {}",
            path.display()
        ),
    };
    issues.extend(image.problems.iter().map(|e| problem("Image", &path, e)));
    let devices = mounted_devices(&image).unwrap_or_else(|why| {
        issues.push(Issue {
            source_id: "Image".into(),
            path: r"Windows/System32/config/SYSTEM".into(),
            status: "Excluded".into(),
            reason: format!(
                "Automatic drive mapping unavailable: {why}. Use --map-drive for known assignments."
            ),
        });
        Vec::new()
    });
    let letters = image
        .drive_letters(
            devices
                .iter()
                .map(|(letter, bytes)| (*letter, bytes.as_slice())),
            overrides,
        )
        .context("Invalid --map-drive assignment")?;
    let disk = Arc::new(image);
    let sources = disk
        .volumes
        .iter()
        .enumerate()
        .map(|(index, volume)| Source {
            id: letters[index].map_or_else(
                || format!("Volume-{}", index + 1),
                |drive| drive.letter().to_string(),
            ),
            computer: computer.into(),
            root: path.clone(),
            live: false,
            raw_device: None,
            snapshot: None,
            profile_roots: Vec::new(),
            excluded_profiles: Vec::new(),
            metadata_only: false,
            image: Some(ImageVolume {
                index,
                offset: volume.start,
                drive_letter: letters[index].map(|d| d.letter()),
                drive_letter_source: letters[index].map(|d| d.source().to_owned()),
                length: volume.len,
                disk: Some(disk.clone()),
                no_system_hive: OnceLock::new(),
            }),
        })
        .collect();
    Ok(SourceDiscovery { sources, issues })
}

// Image directory entries must never introduce a new path component on any output platform.
fn safe_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', ':', '\0'])
}

const PROFILE_BASES: &[&str] = &["users", "windows/serviceprofiles"];
const SYSTEM_PROFILES: &[&str] = &[
    "windows/system32/config/systemprofile",
    "windows/syswow64/config/systemprofile",
];

pub(crate) fn profile_relative(path: &str) -> Option<&str> {
    for (position, _) in path.match_indices('/') {
        let base = &path[..position];
        if SYSTEM_PROFILES.iter().any(|s| base.eq_ignore_ascii_case(s))
            || base.rsplit_once('/').is_some_and(|(parent, _)| {
                PROFILE_BASES.iter().any(|s| parent.eq_ignore_ascii_case(s))
            })
        {
            return Some(&path[position + 1..]);
        }
    }
    None
}

fn record_number(meta: &Fingerprint) -> Result<u64> {
    Ok(meta
        .identity
        .as_deref()
        .and_then(|id| id.strip_prefix("ntfs-record:"))
        .context("Missing NTFS record number")?
        .parse()?)
}

/// An alias has inert reparse metadata and may have explicitly selected
/// named streams. It never supplies an executable or a target to follow.
#[derive(PartialEq, Eq)]
enum Content {
    Local,
    Alias,
    Unsupported,
}

fn content(vol: &Volume, record: u64, stat: &Stat) -> io::Result<Content> {
    if !stat.reparse_point {
        return Ok(Content::Local);
    }
    Ok(match vol.reparse_point(record)? {
        // Another provider's file or folder whose data is all on the volume, such as a
        // downloaded OneDrive file or a OneDrive folder. Its provider is never called.
        Some(ReparsePoint::LocalData(_)) => Content::Local,
        Some(ReparsePoint::Wof(_)) if !stat.directory => Content::Local,
        Some(ReparsePoint::AppExecLink(_)) if !stat.directory => Content::Alias,
        // Links, junctions, mount points and data that isn't all on the volume.
        _ => Content::Unsupported,
    })
}

impl ImageVolume {
    /// One-based NTFS image number accepted by --map-drive.
    pub fn volume_number(&self) -> usize {
        self.index.saturating_add(1)
    }

    fn disk(&self) -> Result<&Arc<Image>> {
        self.disk.as_ref().context("Image source is not open")
    }

    pub(crate) fn discover(
        &self,
        source: &Source,
        rules: &Rules,
        selection: &[usize],
        counts: &mut [u64],
        issues: &mut Vec<Issue>,
    ) -> Result<Vec<PlannedFile>> {
        let disk = self.disk()?;
        let vol = &disk.volumes[self.index];
        let mut raw_paths = BTreeMap::<String, Vec<(usize, Option<String>)>>::new();
        let mut profiles = false;
        for &i in selection {
            let def = &rules.catalog.artifacts[i];
            profiles |= !rules.profiles[i].is_empty();
            for raw in &def.raw_paths {
                let (path, stream) = raw
                    .split_once(':')
                    .map_or((raw.as_str(), None), |(p, s)| (p, Some(s.to_owned())));
                if !rules.disk_path_excluded(path) && !rules.excluded_by_definition(i, path) {
                    raw_paths
                        .entry(path.to_ascii_lowercase())
                        .or_default()
                        .push((i, stream));
                }
            }
        }

        let mut files = Vec::new();
        let mut pending = vec![(ROOT_RECORD, String::new(), None::<String>)];
        let mut visited = HashSet::new();
        while let Some((directory, parent, profile)) = pending.pop() {
            let report = |path: &str, reason: String| problem(&source.id, Path::new(path), reason);
            if !visited.insert(directory) {
                issues.push(report(
                    &parent,
                    "Repeated NTFS directory record; skipping traversal".into(),
                ));
                continue;
            }
            let entries = match vol.list(directory) {
                Ok(entries) => entries,
                Err(e) => {
                    issues.push(report(
                        &parent,
                        format!("Cannot enumerate NTFS directory: {e}"),
                    ));
                    continue;
                }
            };
            for entry in entries.iter() {
                if !safe_name(&entry.name) {
                    issues.push(report(&parent, "Unsafe NTFS directory entry name".into()));
                    continue;
                }
                let path = if parent.is_empty() {
                    entry.name.clone()
                } else {
                    format!("{parent}/{}", entry.name)
                };
                let lower = path.to_ascii_lowercase();
                let profile_path = profile.as_ref().map(|p| {
                    if p.is_empty() {
                        entry.name.clone()
                    } else {
                        format!("{p}/{}", entry.name)
                    }
                });
                let mut streams = BTreeMap::<Option<String>, Vec<usize>>::new();
                if !entry.directory {
                    let matched = rules.matching_in(
                        &path,
                        profile_path.as_deref(),
                        selection.iter().copied(),
                    );
                    if !matched.is_empty() {
                        streams.insert(None, matched);
                    }
                }
                let mut descend = false;
                let mut child_profile = profile_path;
                if entry.directory {
                    let prefix = format!("{lower}/");
                    let is_profile = profiles
                        && (SYSTEM_PROFILES.contains(&lower.as_str())
                            || lower
                                .rsplit_once('/')
                                .is_some_and(|(p, _)| PROFILE_BASES.contains(&p)));
                    let profile_base = profiles
                        && PROFILE_BASES
                            .iter()
                            .chain(SYSTEM_PROFILES)
                            .any(|p| *p == lower || p.starts_with(&prefix));
                    if is_profile {
                        child_profile = Some(String::new());
                    }
                    descend = is_profile
                        || profile_base
                        || raw_paths.keys().any(|k| k.starts_with(&prefix))
                        || rules.can_descend_in(
                            &path,
                            child_profile.as_deref(),
                            selection.iter().copied(),
                        );
                }
                if let Some(raw) = raw_paths.get(&lower) {
                    for (i, stream) in raw {
                        if stream.is_some() || !entry.directory {
                            let ids = streams.entry(stream.clone()).or_default();
                            if !ids.contains(i) {
                                ids.push(*i);
                            }
                        }
                    }
                }
                if !descend && streams.is_empty() {
                    continue;
                }
                let record = entry.record;
                let stat = match vol.stat(record) {
                    Ok(stat) => stat,
                    Err(e) => {
                        issues.push(report(
                            &path,
                            format!("Cannot inspect NTFS record {record}: {e}"),
                        ));
                        continue;
                    }
                };
                if stat.directory != entry.directory {
                    issues.push(report(
                        &path,
                        format!("NTFS record {record} disagrees with directory entry on file type"),
                    ));
                    continue;
                }
                let kind = match content(vol, record, &stat) {
                    Ok(kind) => kind,
                    Err(error) => {
                        issues.push(report(
                            &path,
                            format!(
                                "Cannot inspect NTFS reparse point at record {record}: {error}"
                            ),
                        ));
                        continue;
                    }
                };
                if kind == Content::Unsupported {
                    let mut issue = report(&path, format!("NTFS reparse point at record {record}"));
                    if streams.is_empty() {
                        issue.status = "Excluded".into();
                        issue.reason.push_str(": directory traversal skipped");
                    } else {
                        issue.status = "Unsupported".into();
                        issue.reason.push_str(": reparse payload not collected");
                    }
                    issues.push(issue);
                    continue;
                }
                if descend {
                    pending.push((record, path.clone(), child_profile));
                }
                for (stream, ids) in streams {
                    let before = self.fingerprint(record, stream.as_deref(), &stat);
                    match before {
                        Ok(Some(meta)) => files.push(PlannedFile {
                            id: uuid::Uuid::new_v4().to_string(),
                            source_id: source.id.clone(),
                            source_path: source.root.join(&source.id).join(&path),
                            relative_path: path.clone().into(),
                            app_exec_link: kind == Content::Alias && stream.is_none(),
                            stream,
                            before: Some(meta),
                            max_bytes: None,
                            expected_sha256: None,
                            artifacts: ids
                                .into_iter()
                                .map(|i| {
                                    counts[i] += 1;
                                    rules.catalog.artifacts[i].id.clone()
                                })
                                .collect(),
                        }),
                        Ok(None) => {}
                        Err(e) => issues.push(report(
                            &path,
                            format!(
                                "Cannot inspect NTFS record {record} (stream {stream:?}): {e:#}"
                            ),
                        )),
                    }
                }
            }
        }
        Ok(files)
    }

    fn fingerprint(
        &self,
        record: u64,
        stream: Option<&str>,
        stat: &Stat,
    ) -> Result<Option<Fingerprint>> {
        let disk = self.disk()?;
        let size = if let Some(name) = stream {
            let Some(reader) =
                disk.stream_reader(self.index, record, &Stream::Data(name.to_owned()))?
            else {
                return Ok(None);
            };
            reader.len()
        } else {
            stat.size
        };
        Ok(Some(Fingerprint {
            size,
            identity: Some(format!("ntfs-record:{record}")),
            created_ns: filetime(stat.created.0),
            accessed_ns: filetime(stat.accessed.0),
            modified_ns: filetime(stat.modified.0),
        }))
    }

    /// Check a manually mapped destination once, even if many IIS sites name it.
    /// A lookup error cannot establish that the volume is a data partition.
    pub(crate) fn has_no_system_hive(&self) -> bool {
        *self
            .no_system_hive
            .get_or_init(|| matches!(self.local_entry("Windows/System32/config/SYSTEM"), Ok(None)))
    }

    /// Resolve an evidence-local path without opening its contents. Return the
    /// record and whether it is a directory. Do not follow reparse targets.
    pub(crate) fn local_entry(&self, relative: &str) -> Result<Option<(u64, bool)>> {
        let disk = self.disk()?;
        let vol = &disk.volumes[self.index];
        let mut record = ROOT_RECORD;
        let mut directory = true;
        for part in relative.split('/').filter(|s| !s.is_empty()) {
            if !directory {
                return Ok(None);
            }
            let entries = vol.list(record)?;
            let mut matches = entries.iter().filter(|e| e.name.eq_ignore_ascii_case(part));
            let Some(entry) = matches.next() else {
                return Ok(None);
            };
            ensure!(
                matches.next().is_none(),
                "Case-ambiguous image path: {relative}"
            );
            let stat = vol.stat(entry.record)?;
            if stat.directory != entry.directory
                || content(vol, entry.record, &stat)? != Content::Local
            {
                return Ok(None);
            }
            record = entry.record;
            directory = entry.directory;
        }
        Ok(Some((record, directory)))
    }

    /// Read a small file by its volume-relative path (case-insensitive), for
    /// configuration that guides planning. Reparse points are not followed.
    pub(crate) fn read_small(&self, relative: &str, limit: u64) -> Result<Option<Vec<u8>>> {
        let Some((record, false)) = self.local_entry(relative)? else {
            return Ok(None);
        };
        let disk = self.disk()?;
        let mut reader = disk.file_reader(self.index, record)?;
        ensure!(
            reader.len() <= limit,
            "{relative} is larger than {limit} bytes"
        );
        let mut data = Vec::new();
        io::Read::read_to_end(&mut reader, &mut data)?;
        Ok(Some(data))
    }

    /// Keep PE inspection on the same numbered NTFS record as acquisition.
    pub(crate) fn inspect_reader(
        &self,
        file: &PlannedFile,
    ) -> Result<ys_vhdx_mount::image::FileReader> {
        let before = file.before.as_ref().context("Missing NTFS fingerprint")?;
        let record = record_number(before)?;
        let disk = self.disk()?;
        let vol = &disk.volumes[self.index];
        ensure!(
            file.stream.is_none()
                && !file.app_exec_link
                && content(vol, record, &vol.stat(record)?)? == Content::Local,
            "Only regular unnamed data can be analyzed"
        );
        let reader = disk.file_reader(self.index, record)?;
        ensure!(
            reader.len() == before.size,
            "NTFS file size changed after discovery"
        );
        Ok(reader)
    }

    /// A WOF file and its backing stream can both be requested. Portable
    /// outputs cannot use the same path for a file and a stream directory.
    pub(crate) fn reparse_stream(&self, file: &PlannedFile) -> Result<bool> {
        let before = file.before.as_ref().context("Missing NTFS fingerprint")?;
        let record = record_number(before)?;
        Ok(self.disk()?.volumes[self.index].stat(record)?.reparse_point)
    }

    pub(crate) fn copy(
        &self,
        file: &PlannedFile,
        out: &mut impl Write,
    ) -> Result<(Fingerprint, Fingerprint)> {
        let before = file.before.as_ref().context("Missing NTFS fingerprint")?;
        let record = record_number(before)?;
        let disk = self.disk()?;
        let vol = &disk.volumes[self.index];
        if file.app_exec_link {
            ensure!(
                file.stream.is_none() && before.size == 0,
                "Invalid image alias selection"
            );
            let Some(ReparsePoint::AppExecLink(data)) = vol.reparse_point(record)? else {
                bail!("NTFS app execution alias changed since discovery");
            };
            let after = self
                .fingerprint(record, None, &vol.stat(record)?)?
                .context("NTFS app execution alias disappeared")?;
            ensure!(after.size == 0, "NTFS alias acquired file data");
            out.write_all(&data)?;
            return Ok((before.clone(), after));
        }
        let mut reader = match &file.stream {
            Some(name) => disk
                .stream_reader(self.index, record, &Stream::Data(name.clone()))?
                .context("NTFS stream disappeared")?,
            None => disk.file_reader(self.index, record)?,
        };
        ensure!(
            reader.len() == before.size,
            "NTFS stream size changed since discovery"
        );
        let copied = io::copy(&mut reader, out)?;
        ensure!(
            copied == before.size,
            "Short NTFS read: expected {} bytes, received {copied}",
            before.size
        );
        let stat = vol.stat(record)?;
        let kind = content(vol, record, &stat)?;
        ensure!(
            kind == Content::Local || (kind == Content::Alias && file.stream.is_some()),
            "NTFS record changed to an unsupported reparse point"
        );
        let after = self
            .fingerprint(record, file.stream.as_deref(), &stat)?
            .context("NTFS stream disappeared during collection")?;
        Ok((before.clone(), after))
    }
}
