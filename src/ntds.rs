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

//! Active Directory database, log and checkpoint folders named in the registry's
//! `Services\NTDS\Parameters`. A domain controller can keep each of them outside
//! `Windows\NTDS`, often on a volume of its own, so planning follows those folders as well
//! as the catalog's fixed `windows.dc` paths. Only the directory database's ESE files are
//! selected there, because a folder such as `Windows\Logs` also holds other logs.
use crate::{
    catalog::Rules,
    configured_paths::{self, escape_path, locate, source_letter},
    model::{Issue, Source},
};
use anyhow::{Context, Result, bail, ensure};
use registry::{
    Data, Hive, LogFile, Recovery, ValueType,
    system::{ControlSets, control_set_name},
};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const FAMILY: &str = "windows.dc";
const CONFIG: &str = "Windows/System32/config";
const PARAMETERS: &str = r"Services\NTDS\Parameters";
const LIVE_PARAMETERS: &str = r"SYSTEM\CurrentControlSet\Services\NTDS\Parameters";
/// Larger hives are not read while planning. Windows allows up to 2 GiB.
const MAX_HIVE: u64 = 512 * 1024 * 1024;
/// The value that names the database file. The others name folders.
const DATABASE: &str = "DSA Database file";
const VALUES: [&str; 3] = [DATABASE, "Database log files path", "DSA Working Directory"];
/// The directory database's ESE files: the database, its transaction logs (`edb.log`,
/// `edbNNNNN.log`, `edbtmp.log`) and reserve logs (`edbresNNNNN.jrs`), the checkpoint,
/// the temporary database and flush maps.
const ESE_FILES: [&str; 6] = [
    "ntds.dit", "edb*.log", "edb*.jrs", "edb.chk", "temp.edb", "*.jfm",
];

/// The NTDS parameters set on one system.
struct Parameters {
    /// Where they were read: `HKLM\SYSTEM\CurrentControlSet\…` or `SYSTEM\ControlSet001\…`.
    key: String,
    /// Independent read results, in `VALUES` order on both live and offline systems.
    values: [crate::platform::RegistryValueRead; VALUES.len()],
}

/// The hive `name` in `Windows/System32/config` on `source`, with its transaction logs
/// replayed when it is dirty, or `None` when the file does not exist.
pub(crate) fn read_hive(source: &Source, name: &str) -> Result<Option<(Hive, Recovery)>> {
    let Some(bytes) = configured_paths::read_file(source, &format!("{CONFIG}/{name}"), MAX_HIVE)?
    else {
        return Ok(None);
    };
    let mut logs = Vec::new();
    for extension in ["LOG", "LOG1", "LOG2"] {
        let log = format!("{name}.{extension}");
        // Without a readable log the hive is read as it is, possibly not up to date.
        if let Ok(Some(data)) =
            configured_paths::read_file(source, &format!("{CONFIG}/{log}"), MAX_HIVE)
            && !data.is_empty()
        {
            logs.push(LogFile { name: log, data });
        }
    }
    Ok(Some(Hive::open(bytes, &logs)?))
}

/// The NTDS parameters in the current control set of the SYSTEM hive on `source`, or
/// `None` when there is no hive or no parameters key (not a domain controller).
fn offline_parameters(source: &Source, issues: &mut Vec<Issue>) -> Result<Option<Parameters>> {
    let Some((hive, recovery)) = read_hive(source, "SYSTEM")? else {
        return Ok(None);
    };
    let sets = ControlSets::read(&hive);
    ensure!(
        !sets.present.is_empty(),
        "the SYSTEM hive has no control set"
    );
    // Only a domain controller has NTDS parameters. Decide that from every control set
    // first, so that a damaged Select key on another computer is not reported as an
    // Active Directory problem.
    if !sets.present.iter().any(|&set| {
        hive.key(&format!(r"{}\{PARAMETERS}", control_set_name(set)))
            .is_some()
    }) {
        return Ok(None);
    }
    // An inactive control set may point at unrelated data from an older deployment.
    let set = sets
        .current
        .filter(|set| sets.present.contains(set))
        .context(r"SYSTEM\Select\Current is missing or names an unavailable control set")?;
    let path = format!(r"{}\{PARAMETERS}", control_set_name(set));
    let Some(key) = hive.key(&path) else {
        return Ok(None);
    };
    if recovery.dirty && !recovery.recovered {
        issues.push(Issue {
            source_id: source.id.clone(),
            path: format!("{CONFIG}/SYSTEM"),
            status: "Failed".into(),
            reason: "The SYSTEM hive is dirty and transaction log replay did not recover it. Readable NTDS paths will still be collected, but may be out of date.".into(),
        });
    }
    let path = format!(r"SYSTEM\{path}");
    let (entries, problems) = key.values();
    if !problems.is_empty() || entries.len() != key.value_count() as usize {
        issues.push(Issue {
            source_id: source.id.clone(),
            path: path.clone(),
            status: "Failed".into(),
            reason: format!(
                "Cannot enumerate all NTDS parameters: {}",
                problems
                    .first()
                    .map(String::as_str)
                    .unwrap_or("incomplete value list")
            ),
        });
    }
    let values = VALUES.map(|name| {
        let mut matches = entries
            .iter()
            .filter(|v| v.name().eq_ignore_ascii_case(name));
        let Some(value) = matches.next() else {
            return Ok(None);
        };
        ensure!(matches.next().is_none(), "duplicate NTDS registry value");
        let data = value.data().map_err(anyhow::Error::msg)?;
        Ok(Some((value.data_type(), data)))
    });
    Ok(Some(Parameters { key: path, values }))
}

/// The NTDS parameters of the running Windows, from its registry. Only the volume that
/// holds the running Windows has a loaded registry; other live volumes are data volumes.
#[cfg(windows)]
fn live_parameters(source: &Source) -> Result<Option<Parameters>> {
    let windows = crate::platform::system_windows_directory()?;
    if windows_directory(&windows.to_string_lossy()).map(|(letter, _)| letter)
        != source_letter(source)
    {
        return Ok(None);
    }
    let Some(values) = crate::platform::local_machine_values(LIVE_PARAMETERS, VALUES)? else {
        return Ok(None);
    };
    Ok(Some(Parameters {
        key: format!(r"HKLM\{LIVE_PARAMETERS}"),
        values,
    }))
}

#[cfg(not(windows))]
fn live_parameters(_: &Source) -> Result<Option<Parameters>> {
    Ok(None)
}

/// The drive letter and folder of a Windows directory such as `C:\Windows`.
fn windows_directory(path: &str) -> Option<(u8, String)> {
    let path = path.trim();
    let path = path.strip_prefix(r"\\?\").unwrap_or(path);
    match path.as_bytes() {
        [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic() => Some((
            drive.to_ascii_uppercase(),
            path[3..].trim_matches(['\\', '/']).to_owned(),
        )),
        _ => None,
    }
}

/// Where Windows is on the system of `source`: the running system's Windows directory,
/// else `SystemRoot` in the SOFTWARE hive. It tells which drive an image partition was.
fn system_root(source: &Source) -> Result<(u8, String)> {
    let root = if source.is_live_read() {
        live_system_root()?
    } else {
        let (hive, recovery) =
            read_hive(source, "SOFTWARE")?.context("the SOFTWARE hive is missing")?;
        ensure!(
            !recovery.dirty || recovery.recovered,
            "the SOFTWARE hive is dirty and could not be recovered to verify SystemRoot"
        );
        let value = hive
            .key(r"Microsoft\Windows NT\CurrentVersion")
            .and_then(|key| key.value("SystemRoot"))
            .context(r"SOFTWARE has no Microsoft\Windows NT\CurrentVersion\SystemRoot")?;
        text(
            value.data_type(),
            &value.data().map_err(anyhow::Error::msg)?,
        )
        .context("SystemRoot")?
    };
    windows_directory(&root).with_context(|| format!("SystemRoot {root} is not a local folder"))
}

#[cfg(windows)]
fn live_system_root() -> Result<String> {
    Ok(crate::platform::system_windows_directory()?
        .to_string_lossy()
        .into_owned())
}

#[cfg(not(windows))]
fn live_system_root() -> Result<String> {
    bail!("a live Windows directory is only available on Windows")
}

/// The text of a REG_SZ or REG_EXPAND_SZ value, variables unexpanded.
pub(crate) fn text(kind: u32, data: &[u8]) -> Result<String> {
    let value_type = ValueType::from_code(kind);
    ensure!(
        matches!(value_type, ValueType::Sz | ValueType::ExpandSz),
        "expected REG_SZ or REG_EXPAND_SZ, found {}",
        value_type.name()
    );
    match registry::decode(kind, data) {
        Data::Text {
            value,
            lossy: false,
        } => Ok(value),
        _ => bail!("not valid UTF-16 text"),
    }
}

/// `%SystemRoot%` or `%windir%` at the start of `value` as the system volume
/// (`%SystemDrive%`) and the Windows folder read from the evidence. Without that folder,
/// [`locate`] takes it to be `Windows`.
fn expand(value: &str, windows: Option<&str>) -> String {
    let value = value.trim();
    for variable in ["%SystemRoot%", "%windir%"] {
        let (Some(windows), Some(start)) = (windows, value.get(..variable.len())) else {
            continue;
        };
        let rest = &value[variable.len()..];
        if start.eq_ignore_ascii_case(variable)
            && (rest.is_empty() || rest.starts_with(['/', '\\']))
        {
            return format!(r"%SystemDrive%\{windows}{rest}");
        }
    }
    value.to_owned()
}

/// The patterns of the ESE files in `folder`, plus the database file when it has another
/// name.
fn ese_patterns(folder: &str, database: Option<&str>) -> Vec<String> {
    let base = escape_path(folder);
    ESE_FILES
        .iter()
        .map(|name| (*name).to_owned())
        .chain(database.map(globset::escape))
        .map(|name| {
            if base.is_empty() {
                name
            } else {
                format!("{base}/{name}")
            }
        })
        .collect()
}

/// Check the configured path itself. A glob alone silently matches nothing for
/// a missing folder. Do not open a live, potentially locked, database to test it.
fn target_is_dir(source: &Source, relative: &str) -> Result<Option<bool>> {
    if relative.is_empty() {
        return Ok(Some(true));
    }
    if let Some(image) = &source.image {
        return Ok(image.local_entry(relative)?.map(|(_, dir)| dir));
    }
    let Some(path) =
        crate::discovery::find_case_path(&source.root, std::path::Path::new(relative))?
    else {
        return Ok(None);
    };
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.is_file() || meta.is_dir(),
        "expected a regular file or directory"
    );
    Ok(Some(meta.is_dir()))
}

struct Discovery<'a> {
    covers_default_folder: bool,
    sources: &'a [Source],
    patterns: BTreeMap<String, BTreeSet<String>>,
    issues: &'a mut Vec<Issue>,
}

impl Discovery<'_> {
    /// Plan the ESE files in each folder that `parameters` name on `system`.
    fn follow(&mut self, system: &Source, parameters: Parameters) {
        let mut texts = Vec::new();
        for (name, result) in VALUES.into_iter().zip(parameters.values) {
            let path = format!(r"{}\{name}", parameters.key);
            let (kind, data) = match result {
                Ok(Some(value)) => value,
                Ok(None) => continue,
                Err(error) => {
                    self.issues.push(Issue {
                        source_id: system.id.clone(),
                        path,
                        status: "Failed".into(),
                        reason: format!("Cannot read NTDS parameter {name}: {error:#}"),
                    });
                    continue;
                }
            };
            match text(kind, &data) {
                Ok(value) => texts.push((name, path, value)),
                Err(error) => self.excluded(system, path, format!("{error:#}")),
            }
        }
        if texts.is_empty() {
            return;
        }
        let root = (source_letter(system).is_none()
            || texts.iter().any(|(_, _, value)| value.contains('%')))
        .then(|| system_root(system));
        let (letter, windows) = match &root {
            Some(Ok((letter, windows))) => (Some(*letter), Some(windows.as_str())),
            _ => (None, None),
        };
        for (name, path, value) in texts {
            let (target, relative) =
                match locate(&expand(&value, windows), system, letter, self.sources) {
                    Ok(location) => location,
                    Err(error) => {
                        let mut reason = format!("{error:#}");
                        if source_letter(system).is_none()
                            && let Some(Err(root)) = &root
                        {
                            reason.push_str(&format!(
                                "; the Windows volume's drive letter is unknown: {root:#}"
                            ));
                        }
                        self.excluded(system, path, reason);
                        continue;
                    }
                };
            let (folder, database) = if name == DATABASE {
                // Do not collapse a trailing separator or dot into an apparent
                // filename, which would collect the parent folder's logs.
                if relative.is_empty()
                    || matches!(value.trim().rsplit(['/', '\\']).next(), Some("" | "."))
                {
                    self.excluded(system, path, format!("expected a file path: {value}"));
                    continue;
                }
                let (dir, file) = relative.rsplit_once('/').unwrap_or(("", &relative));
                (dir, Some(file))
            } else {
                (relative.as_str(), None)
            };
            // Only the standard locations on this installation are implicit.
            // A catalog glob can match a custom path even when it doesn't exist.
            if self.covers_default_folder
                && target.id == system.id
                && folder.eq_ignore_ascii_case("Windows/NTDS")
                && database.is_none_or(|file| file.eq_ignore_ascii_case("ntds.dit"))
            {
                continue;
            }
            let state = target_is_dir(target, &relative);
            let wrong_kind = matches!(&state, Ok(Some(dir)) if *dir != database.is_none());
            let problem = match state {
                Ok(Some(_)) if !wrong_kind => None,
                Ok(Some(true)) => Some("expected a database file, found a directory".to_owned()),
                Ok(Some(false)) => Some("expected a directory, found a file".to_owned()),
                Ok(None) => Some("path is missing or cannot be followed".to_owned()),
                Err(e) => Some(format!("{e:#}")),
            };
            if let Some(reason) = problem {
                self.issues.push(Issue {
                    source_id: system.id.clone(),
                    path,
                    status: "Failed".into(),
                    reason: format!(
                        "Cannot confirm the configured NTDS location {value} on {}: {reason}",
                        target.id
                    ),
                });
                // A missing DB can still have useful logs alongside it, but
                // an actual directory is never a database filename.
                if wrong_kind {
                    continue;
                }
            }
            self.patterns
                .entry(target.id.clone())
                .or_default()
                .extend(ese_patterns(folder, database));
        }
    }

    fn excluded(&mut self, system: &Source, path: String, reason: String) {
        self.issues.push(Issue {
            source_id: system.id.clone(),
            path,
            status: "Excluded".into(),
            reason: format!("NTDS folder not collected automatically: {reason}"),
        });
    }
}

/// Add the ESE files in the folders that each system's NTDS parameters name to
/// `windows.dc` in `configured`, the rules kept per source.
pub(crate) fn configured_rules(
    rules: &Rules,
    sources: &[Source],
    only: &[String],
    systems: &crate::compatibility::Systems,
    configured: &mut BTreeMap<String, Rules>,
    issues: &mut Vec<Issue>,
) -> Result<()> {
    if !configured_paths::selected(rules, only, FAMILY) {
        return Ok(());
    }
    let family = rules
        .catalog
        .artifacts
        .iter()
        .find(|a| a.id == FAMILY)
        .context("windows.dc is missing from the catalog")?;
    let mut discovery = Discovery {
        covers_default_folder: family
            .patterns
            .iter()
            .any(|p| p.eq_ignore_ascii_case("Windows/NTDS/**")),
        sources,
        patterns: BTreeMap::new(),
        issues,
    };
    for system in sources.iter().filter(|s| {
        !s.metadata_only
            && systems
                .get(&s.id)
                .and_then(|t| t.excluded(FAMILY))
                .is_none()
    }) {
        let (read, location) = if system.is_live_read() {
            (live_parameters(system), format!(r"HKLM\{LIVE_PARAMETERS}"))
        } else {
            (
                offline_parameters(system, discovery.issues),
                format!("{CONFIG}/SYSTEM"),
            )
        };
        match read {
            Ok(Some(parameters)) => discovery.follow(system, parameters),
            Ok(None) => {}
            Err(error) => discovery.issues.push(Issue {
                source_id: system.id.clone(),
                path: location,
                status: "Failed".into(),
                reason: format!(
                    "Cannot read the NTDS parameters; Active Directory files outside Windows/NTDS may be missing: {error:#}"
                ),
            }),
        }
    }
    configured_paths::extend(configured, rules, FAMILY, discovery.patterns)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        catalog::DEFAULT_CATALOG,
        discovery,
        model::Plan,
        persistence::engine::checks::registry_tests::{Node, hive_bytes},
    };
    use std::{fs, path::Path};
    use tempfile::TempDir;

    const LOGS: &str = "Database log files path";
    const WORKING: &str = "DSA Working Directory";
    const SYSTEM: &str = "Windows/System32/config/SYSTEM";
    const SOFTWARE: &str = "Windows/System32/config/SOFTWARE";

    fn put(root: &Path, path: &str, content: impl AsRef<[u8]>) {
        let file = root.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, content).unwrap();
    }

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn sz(name: &str, value: &str) -> (String, u32, Vec<u8>) {
        (name.to_owned(), 1, utf16(value))
    }

    fn expand_sz(name: &str, value: &str) -> (String, u32, Vec<u8>) {
        (name.to_owned(), 2, utf16(value))
    }

    /// A SYSTEM hive whose current control set (002) has `values` in `NTDS\Parameters`.
    /// Control set 001 names other folders, which must be ignored.
    fn system_hive(values: &[(String, u32, Vec<u8>)]) -> Vec<u8> {
        hive_bytes(&system_tree(values), "SYSTEM")
    }

    fn system_tree(values: &[(String, u32, Vec<u8>)]) -> Node {
        let mut tree = Node::default();
        tree.number("Select", "Current", 2);
        tree.number("Select", "LastKnownGood", 1);
        tree.text(
            r"ControlSet001\Services\NTDS\Parameters",
            LOGS,
            r"C:\StaleLogs",
        );
        tree.text(
            r"ControlSet002\Control\ComputerName\ComputerName",
            "ComputerName",
            "DC01",
        );
        for (name, kind, data) in values {
            tree.put(
                r"ControlSet002\Services\NTDS\Parameters",
                name,
                *kind,
                data.clone(),
            );
        }
        tree
    }

    fn software_hive(system_root: &str) -> Vec<u8> {
        let mut tree = Node::default();
        tree.text(
            r"Microsoft\Windows NT\CurrentVersion",
            "SystemRoot",
            system_root,
        );
        hive_bytes(&tree, "SOFTWARE")
    }

    fn sources(root: &Path, ids: &[&str]) -> Vec<Source> {
        ids.iter()
            .map(|id| {
                let dir = root.join(id);
                fs::create_dir_all(&dir).unwrap();
                discovery::directory_source(&dir, id, "DC01").unwrap()
            })
            .collect()
    }

    fn configured(sources: &[Source]) -> (BTreeMap<String, Rules>, Vec<Issue>) {
        let rules = Rules::load(DEFAULT_CATALOG).unwrap();
        let (mut configured, mut issues) = (BTreeMap::new(), Vec::new());
        configured_rules(
            &rules,
            sources,
            &[],
            &Default::default(),
            &mut configured,
            &mut issues,
        )
        .unwrap();
        (configured, issues)
    }

    fn plan(sources: &[Source]) -> Plan {
        discovery::build_plan(
            sources.to_vec(),
            &Rules::load(DEFAULT_CATALOG).unwrap(),
            &[FAMILY.to_owned()],
            false,
        )
        .unwrap()
    }

    fn dc(plan: &Plan, source: &str, path: &str) -> bool {
        plan.files.iter().any(|f| {
            f.source_id == source
                && f.relative_path == Path::new(path)
                && f.artifacts.iter().any(|a| a == FAMILY)
        })
    }

    #[test]
    fn missing_or_stale_current_does_not_follow_an_inactive_control_set() {
        for current in [None, Some(2)] {
            let temp = TempDir::new().unwrap();
            let sources = sources(temp.path(), &["C"]);
            let mut tree = Node::default();
            if let Some(current) = current {
                tree.number("Select", "Current", current);
            }
            tree.text(
                r"ControlSet001\Services\NTDS\Parameters",
                LOGS,
                r"C:\StaleLogs",
            );
            put(&sources[0].root, SYSTEM, hive_bytes(&tree, "SYSTEM"));
            put(&sources[0].root, "StaleLogs/edb.log", "stale");
            put(&sources[0].root, "Windows/NTDS/ntds.dit", "default");
            let plan = plan(&sources);
            assert!(!dc(&plan, "C", "StaleLogs/edb.log"));
            assert!(dc(&plan, "C", "Windows/NTDS/ntds.dit"));
            assert!(
                plan.issues
                    .iter()
                    .any(|i| i.status == "Failed" && i.reason.contains(r"Select\Current"))
            );
        }
    }

    #[test]
    fn missing_or_wrong_kind_paths_report_the_value_without_losing_valid_logs() {
        let temp = TempDir::new().unwrap();
        let sources = sources(temp.path(), &["C", "D"]);
        put(
            &sources[0].root,
            SYSTEM,
            system_hive(&[
                sz(DATABASE, r"D:\AD\database.dit"),
                sz(WORKING, r"D:\Working"),
                sz(LOGS, r"D:\Logs"),
            ]),
        );
        put(&sources[1].root, "AD/edb.chk", "still useful");
        put(&sources[1].root, "Working", "a file, not a directory");
        put(&sources[1].root, "Logs/edb.log", "log");
        let plan = plan(&sources);
        assert!(dc(&plan, "D", "AD/edb.chk"));
        assert!(dc(&plan, "D", "Logs/edb.log"));
        assert_eq!(plan.issues.len(), 2, "{:?}", plan.issues);
        for (name, path) in [(DATABASE, r"D:\AD\database.dit"), (WORKING, r"D:\Working")] {
            assert!(
                plan.issues.iter().any(|i| i.status == "Failed"
                    && i.path.ends_with(name)
                    && i.reason.contains(path)),
                "{:?}",
                plan.issues
            );
        }
    }

    #[test]
    fn covered_custom_locations_still_need_validation() {
        let temp = TempDir::new().unwrap();
        let sources = sources(temp.path(), &["C", "D"]);
        put(
            &sources[0].root,
            SYSTEM,
            system_hive(&[
                sz(DATABASE, r"C:\Windows\NTDS\Archive\New.dit"),
                sz(LOGS, r"C:\Windows\NTDS\NewLogs"),
                sz(WORKING, r"D:\Windows\NTDS"),
            ]),
        );
        put(&sources[0].root, "Windows/NTDS/edb.chk", "still useful");
        put(&sources[0].root, "Windows/NTDS/NewLogs", "a file");
        let result = plan(&sources);
        assert!(dc(&result, "C", "Windows/NTDS/edb.chk"));
        assert_eq!(result.issues.len(), 3, "{:?}", result.issues);
        for (name, reason) in [
            (DATABASE, "path is missing"),
            (LOGS, "expected a directory"),
            (WORKING, "path is missing"),
        ] {
            assert!(
                result.issues.iter().any(|i| i.status == "Failed"
                    && i.path.ends_with(name)
                    && i.reason.contains(reason)),
                "{:?}",
                result.issues
            );
        }
    }

    #[test]
    fn unreadable_ntds_value_does_not_hide_the_other_locations() {
        let temp = TempDir::new().unwrap();
        let sources = sources(temp.path(), &["C", "D"]);
        let original = system_hive(&[
            sz(DATABASE, r"D:\AD\directory.dit"),
            sz(LOGS, r"D:\Logs"),
            sz(WORKING, r"D:\Working"),
        ]);
        let (hive, _) = Hive::open(original.clone(), &[]).unwrap();
        let key = hive.key(r"ControlSet002\Services\NTDS\Parameters").unwrap();
        let db = key.value(DATABASE).unwrap();
        // Locate the VK record after the base block and cell length. Damage
        // either its data pointer or the record itself, leaving the others intact.
        let vk = 4096 + db.offset() as usize + 4;
        assert_eq!(&original[vk..vk + 2], b"vk");
        put(&sources[1].root, "Logs/edb.log", "log");
        put(&sources[1].root, "Working/edb.chk", "checkpoint");
        for damage_record in [false, true] {
            let mut bytes = original.clone();
            if damage_record {
                bytes[vk] = 0;
            } else {
                bytes[vk + 8..vk + 12].copy_from_slice(&u32::MAX.to_le_bytes());
            }
            put(&sources[0].root, SYSTEM, bytes);
            let result = plan(&sources);
            assert!(dc(&result, "D", "Logs/edb.log"));
            assert!(dc(&result, "D", "Working/edb.chk"));
            assert_eq!(result.issues.len(), 1, "{:?}", result.issues);
            let issue = &result.issues[0];
            assert_eq!(issue.status, "Failed");
            assert!(
                issue
                    .path
                    .ends_with(if damage_record { PARAMETERS } else { DATABASE }),
                "{issue:?}"
            );
        }
    }

    #[test]
    fn malformed_database_path_cannot_widen_selection_to_the_parent() {
        let temp = TempDir::new().unwrap();
        let sources = sources(temp.path(), &["C", "D"]);
        put(&sources[1].root, "edb.log", "unrelated");
        for value in [r"D:\NewDb\", r"D:\NewDb\."] {
            put(
                &sources[0].root,
                SYSTEM,
                system_hive(&[sz(DATABASE, value)]),
            );
            let plan = plan(&sources);
            assert!(!dc(&plan, "D", "edb.log"));
            assert!(
                plan.issues
                    .iter()
                    .any(|i| i.path.ends_with(DATABASE) && i.reason.contains(value)),
                "{:?}",
                plan.issues
            );
        }
    }

    #[test]
    fn dirty_system_without_a_usable_log_does_not_silently_claim_complete_coverage() {
        let temp = TempDir::new().unwrap();
        let sources = sources(temp.path(), &["C"]);
        let mut hive = system_hive(&[sz(LOGS, r"C:\Logs")]);
        let seq = u32::from_le_bytes(hive[8..12].try_into().unwrap());
        hive[4..8].copy_from_slice(&(seq + 1).to_le_bytes());
        let checksum = hive[..508]
            .as_chunks::<4>()
            .0
            .iter()
            .fold(0u32, |sum, b| sum ^ u32::from_le_bytes(*b));
        hive[508..512].copy_from_slice(&checksum.to_le_bytes());
        put(&sources[0].root, SYSTEM, hive);
        put(
            &sources[0].root,
            "Windows/System32/config/SYSTEM.LOG1",
            "truncated",
        );
        put(&sources[0].root, "Logs/edb.log", "log");
        let plan = plan(&sources);
        assert!(dc(&plan, "C", "Logs/edb.log"));
        assert!(
            plan.issues
                .iter()
                .any(|i| i.path == SYSTEM && i.status == "Failed" && i.reason.contains("dirty")),
            "{:?}",
            plan.issues
        );
    }

    #[test]
    fn snapshot_ntds_and_iis_configuration_share_rules_only_with_the_same_set() {
        let temp = TempDir::new().unwrap();
        let mut sources = sources(
            temp.path(),
            &["C-VSS-system", "D-VSS-matching", "D-VSS-other", "D"],
        );
        let config = r#"<configuration><system.applicationHost><sites><siteDefaults>
            <logFile directory="D:\WebLogs"/>
        </siteDefaults></sites></system.applicationHost></configuration>"#;
        put(&sources[0].root, crate::iis::CONFIG, config);
        put(
            &sources[0].root,
            SYSTEM,
            system_hive(&[sz(LOGS, r"D:\TransactionLogs")]),
        );
        for source in &sources[1..] {
            put(&source.root, "WebLogs/W3SVC1/web.log", "request");
            put(&source.root, "TransactionLogs/edb.log", "log");
        }
        for (source, set) in sources.iter_mut().zip(["set-a", "SET-A", "set-b"]) {
            source.live = true;
            source.snapshot = Some(crate::vss::Snapshot {
                snapshot_id: source.id.clone(),
                snapshot_set_id: set.into(),
                provider_id: "provider".into(),
                original_volume: source.id[..1].to_owned(),
                original_root: source.root.clone(),
                device_object: source.root.clone(),
                created_utc: crate::model::utc_now(),
                attributes: 16,
                consistency: "CrashConsistent".into(),
                writers_participated: None,
                owned_by_collector: Some(false),
            });
        }
        let rules = Rules::load(DEFAULT_CATALOG).unwrap();
        let plan = discovery::build_plan(
            sources,
            &rules,
            &["windows.dc".into(), "windows.iis".into()],
            false,
        )
        .unwrap();
        assert!(plan.issues.is_empty(), "{:?}", plan.issues);
        // The IIS config itself is also selected on C:.
        assert_eq!(plan.files.len(), 3, "{:?}", plan.files);
        assert!(plan.files.iter().all(|f| {
            (f.source_id == "C-VSS-system" && f.relative_path == Path::new(crate::iis::CONFIG))
                || f.source_id == "D-VSS-matching"
        }));
        assert!(dc(&plan, "D-VSS-matching", "TransactionLogs/edb.log"));
        assert!(
            plan.files
                .iter()
                .any(|f| f.relative_path == Path::new("WebLogs/W3SVC1/web.log"))
        );
    }

    #[test]
    fn database_value_that_is_really_a_directory_does_not_select_the_parent() {
        let temp = TempDir::new().unwrap();
        let sources = sources(temp.path(), &["C"]);
        put(
            &sources[0].root,
            SYSTEM,
            system_hive(&[sz(DATABASE, r"C:\Dir")]),
        );
        put(&sources[0].root, "Dir/something", "test");
        put(&sources[0].root, "edb.log", "unrelated");
        let plan = plan(&sources);
        assert!(!dc(&plan, "C", "edb.log"));
        assert!(
            plan.issues
                .iter()
                .any(|i| i.path.ends_with(DATABASE) && i.reason.contains("found a directory"))
        );
    }

    #[test]
    fn default_or_absent_parameters_change_nothing() {
        let temp = TempDir::new().unwrap();
        let sources = sources(temp.path(), &["C", "D"]);
        let c = &sources[0].root;
        // No SYSTEM hive (a data volume), then a member server, then a default DC.
        assert_eq!(configured(&sources).0.len(), 0);
        put(c, SYSTEM, system_hive(&[]));
        let (rules, issues) = configured(&sources);
        assert!(rules.is_empty() && issues.is_empty(), "{issues:?}");
        put(
            c,
            SYSTEM,
            system_hive(&[
                sz(DATABASE, r"C:\Windows\NTDS\ntds.dit"),
                sz(LOGS, r"c:\windows\ntds\"),
                expand_sz(WORKING, r"%SystemRoot%\NTDS"),
            ]),
        );
        let (rules, issues) = configured(&sources);
        assert!(rules.is_empty() && issues.is_empty(), "{issues:?}");
        put(c, "Windows/NTDS/ntds.dit", "database");
        put(c, "StaleLogs/edb.log", "control set 001 only");
        let plan = plan(&sources);
        assert!(plan.issues.is_empty(), "{:?}", plan.issues);
        assert!(dc(&plan, "C", "Windows/NTDS/ntds.dit"));
        assert!(!dc(&plan, "C", "StaleLogs/edb.log"));
    }

    #[test]
    fn database_and_logs_on_other_drives_select_only_their_ese_files() {
        let temp = TempDir::new().unwrap();
        let sources = sources(temp.path(), &["C", "D", "E"]);
        put(
            &sources[0].root,
            SYSTEM,
            system_hive(&[
                sz(DATABASE, r"D:\NTDS\ntds.dit"),
                sz(LOGS, r"E:\"),
                sz(WORKING, r"\\?\D:\NTDS\"),
            ]),
        );
        let present = [
            ("D", "NTDS/ntds.dit"),
            ("D", "NTDS/ntds.jfm"),
            ("D", "NTDS/edb.chk"),
            ("D", "NTDS/temp.edb"),
            ("E", "edb.log"),
            ("E", "edb0000A.log"),
            ("E", "edbtmp.log"),
            ("E", "edbres00001.jrs"),
            ("E", "EDBRES00002.JRS"),
        ];
        let absent = [
            ("D", "NTDS/notes.txt"),
            ("D", "NTDS/Backup/ntds.dit"),
            ("D", "ntds.dit"),
            ("E", "Archive/edb00001.log"),
            ("E", "backup.log"),
            ("C", "NTDS/ntds.dit"),
        ];
        for (id, path) in present.iter().chain(&absent) {
            put(&temp.path().join(id), path, "sample");
        }
        let plan = plan(&sources);
        assert!(plan.issues.is_empty(), "{:?}", plan.issues);
        for (id, path) in present {
            assert!(dc(&plan, id, path), "{id}/{path}");
        }
        for (id, path) in absent {
            assert!(!dc(&plan, id, path), "{id}/{path}");
        }
        let (rules, _) = configured(&sources);
        assert_eq!(rules.keys().collect::<Vec<_>>(), ["D", "E"]);
    }

    #[test]
    fn logs_in_a_shared_windows_folder_select_only_ese_files() {
        let temp = TempDir::new().unwrap();
        let sources = sources(temp.path(), &["C"]);
        let c = &sources[0].root;
        put(
            c,
            SYSTEM,
            system_hive(&[
                sz(LOGS, r"C:\Windows\Logs"),
                sz(WORKING, r"C:\Windows\Logs"),
            ]),
        );
        for path in [
            "Windows/Logs/edb.log",
            "Windows/Logs/edb00002.log",
            "Windows/Logs/edbres00001.jrs",
            "Windows/Logs/edb.chk",
            "Windows/Logs/temp.edb",
        ] {
            put(c, path, "ese");
        }
        for path in [
            "Windows/Logs/CBS/CBS.log",
            "Windows/Logs/DISM/dism.log",
            "Windows/Logs/WindowsUpdate/edb.log",
            "Windows/Logs/setupact.log",
        ] {
            put(c, path, "other");
        }
        let plan = plan(&sources);
        assert!(plan.issues.is_empty(), "{:?}", plan.issues);
        let collected: BTreeSet<_> = plan
            .files
            .iter()
            .map(|f| crate::paths::relative_text(&f.relative_path).unwrap())
            .collect();
        assert_eq!(
            collected,
            BTreeSet::from(
                [
                    "Windows/Logs/edb.chk",
                    "Windows/Logs/edb.log",
                    "Windows/Logs/edb00002.log",
                    "Windows/Logs/edbres00001.jrs",
                    "Windows/Logs/temp.edb",
                ]
                .map(str::to_owned)
            )
        );
    }

    #[test]
    fn unlabeled_volumes_use_systemroot_for_the_windows_drive() {
        let temp = TempDir::new().unwrap();
        let sources = sources(temp.path(), &["Volume-1", "Volume-2"]);
        let system = &sources[0].root;
        put(
            system,
            SYSTEM,
            system_hive(&[
                sz(DATABASE, r"E:\NTDS\ntds.dit"),
                sz(LOGS, r"C:\Windows\Logs"),
                expand_sz(WORKING, r"%windir%\Checkpoint"),
            ]),
        );
        put(system, "Windows/Logs/edb.log", "log");
        put(system, "WINNT/Checkpoint/edb.chk", "checkpoint");
        put(&sources[1].root, "NTDS/ntds.dit", "database");

        // Without SystemRoot, C: names no volume and %windir% is taken to be Windows.
        let (rules, issues) = configured(&sources);
        let logs = issues.iter().find(|i| i.path.ends_with(LOGS)).unwrap();
        assert_eq!(logs.status, "Excluded");
        assert!(logs.reason.contains(r"C:\Windows\Logs"), "{}", logs.reason);
        assert!(
            logs.reason.contains("drive letter is unknown"),
            "{}",
            logs.reason
        );
        assert!(rules["Volume-1"].catalog.artifacts.iter().any(|a| {
            a.patterns
                .contains(&"Windows/Checkpoint/edb.chk".to_owned())
        }));

        put(system, SOFTWARE, software_hive(r"C:\WINNT"));
        let plan = plan(&sources);
        assert!(dc(&plan, "Volume-1", "Windows/Logs/edb.log"));
        assert!(dc(&plan, "Volume-1", "WINNT/Checkpoint/edb.chk"));
        assert!(!dc(&plan, "Volume-2", "NTDS/ntds.dit"));
        // The database's drive is not in the evidence: reported with the value it came from.
        assert_eq!(plan.issues.len(), 1, "{:?}", plan.issues);
        let issue = &plan.issues[0];
        assert_eq!(
            (
                issue.source_id.as_str(),
                issue.status.as_str(),
                issue.path.as_str()
            ),
            (
                "Volume-1",
                "Excluded",
                r"SYSTEM\ControlSet002\Services\NTDS\Parameters\DSA Database file"
            )
        );
        assert!(
            issue.reason.contains(r"E:\NTDS\ntds.dit"),
            "{}",
            issue.reason
        );
        assert!(!issue.reason.contains("drive letter is unknown"));
    }

    #[test]
    fn unusable_values_are_reported_and_the_rest_followed() {
        let temp = TempDir::new().unwrap();
        let sources = sources(temp.path(), &["C", "D"]);
        put(
            &sources[0].root,
            SYSTEM,
            system_hive(&[
                sz(DATABASE, r"F:\NTDS\ntds.dit"),
                sz(LOGS, r"\\fileserver\ntdslogs"),
                (WORKING.to_owned(), 4, 7u32.to_le_bytes().to_vec()),
            ]),
        );
        let (rules, issues) = configured(&sources);
        assert!(rules.is_empty());
        let reasons: Vec<_> = issues
            .iter()
            .map(|i| {
                assert_eq!((i.source_id.as_str(), i.status.as_str()), ("C", "Excluded"));
                (i.path.rsplit('\\').next().unwrap(), i.reason.as_str())
            })
            .collect();
        assert_eq!(reasons.len(), 3, "{reasons:?}");
        for (name, expected) in [
            (DATABASE, r"F:\NTDS\ntds.dit is unavailable"),
            (LOGS, "network or device path"),
            (WORKING, "found REG_DWORD"),
        ] {
            assert!(
                reasons
                    .iter()
                    .any(|(n, reason)| *n == name && reason.contains(expected)),
                "{name}: {reasons:?}"
            );
        }

        // One bad value does not stop the others.
        put(
            &sources[0].root,
            SYSTEM,
            system_hive(&[sz(DATABASE, r"D:\DB\ntds.dit"), sz(LOGS, r"Q:\Logs")]),
        );
        put(&sources[1].root, "DB/ntds.dit", "database");
        let plan = plan(&sources);
        assert!(dc(&plan, "D", "DB/ntds.dit"));
        assert_eq!(plan.issues.len(), 1, "{:?}", plan.issues);
    }

    #[test]
    fn a_renamed_database_file_is_selected_with_the_ese_files() {
        let temp = TempDir::new().unwrap();
        let sources = sources(temp.path(), &["C", "D"]);
        put(
            &sources[0].root,
            SYSTEM,
            system_hive(&[sz(DATABASE, r"D:\AD [main]\directory.dit")]),
        );
        let d = &sources[1].root;
        put(d, "AD [main]/directory.dit", "database");
        put(d, "AD [main]/edb.chk", "checkpoint");
        put(d, "AD [main]/other.dit", "other");
        put(d, "AD m/directory.dit", "glob lookalike");
        let plan = plan(&sources);
        assert!(plan.issues.is_empty(), "{:?}", plan.issues);
        assert!(dc(&plan, "D", "AD [main]/directory.dit"));
        assert!(dc(&plan, "D", "AD [main]/edb.chk"));
        assert!(!dc(&plan, "D", "AD [main]/other.dit"));
        assert!(!dc(&plan, "D", "AD m/directory.dit"));
    }

    #[test]
    fn an_unreadable_system_hive_is_a_discovery_failure_not_an_error() {
        let temp = TempDir::new().unwrap();
        let sources = sources(temp.path(), &["C"]);
        let c = &sources[0].root;
        put(c, SYSTEM, "not a hive");
        put(c, "Windows/NTDS/ntds.dit", "database");
        let plan = plan(&sources);
        assert!(dc(&plan, "C", "Windows/NTDS/ntds.dit"));
        assert_eq!(plan.issues.len(), 1, "{:?}", plan.issues);
        let issue = &plan.issues[0];
        assert_eq!(
            (
                issue.source_id.as_str(),
                issue.status.as_str(),
                issue.path.as_str()
            ),
            ("C", "Failed", SYSTEM)
        );
        assert!(
            issue.reason.contains("not a registry hive"),
            "{}",
            issue.reason
        );

        // A hive without control sets cannot say where the files are either.
        let mut tree = Node::default();
        tree.text("Setup", "SystemPartition", r"\Device\HarddiskVolume1");
        put(c, SYSTEM, hive_bytes(&tree, "SYSTEM"));
        let (_, issues) = configured(&sources);
        assert!(issues[0].reason.contains("no control set"), "{issues:?}");

        // Narrowing the selection away from windows.dc skips the hive entirely.
        let plan = discovery::build_plan(
            sources.clone(),
            &Rules::load(DEFAULT_CATALOG).unwrap(),
            &["windows.iis".to_owned()],
            false,
        )
        .unwrap();
        assert!(plan.issues.is_empty(), "{:?}", plan.issues);
    }

    // fstool is a 64-bit-only dependency; the directory tests above cover the same mapping.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn image_partitions_map_the_windows_drive_from_systemroot() {
        test_partition_mapping(false);
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn gpt_drive_letters_locate_the_configured_ntds_and_iis_files() {
        test_partition_mapping(true);
    }

    #[cfg(target_pointer_width = "64")]
    fn test_partition_mapping(with_ids: bool) {
        use fstool::{
            block::{BlockDevice, FileBackend},
            fs::{FileMeta, ntfs::Ntfs},
            part::{Gpt, Partition, PartitionKind, PartitionTable, slice_partition},
        };
        let temp = TempDir::new().unwrap();
        let image = temp.path().join("dc.dd");
        let mut tree = system_tree(&[
            sz(DATABASE, r"D:\NTDS\ntds.dit"),
            sz(LOGS, r"C:\Windows\Logs"),
            sz(WORKING, r"C:\Windows\NTDS"),
        ]);
        let software = software_hive(r"C:\Windows");
        {
            let mut disk = FileBackend::create(&image, 40 << 20).unwrap();
            let table = Gpt::build(vec![
                Partition::new(2048, 32768, PartitionKind::MicrosoftBasicData),
                Partition::new(34816, 32768, PartitionKind::MicrosoftBasicData),
            ])
            .unwrap();
            table.write(&mut disk).unwrap();
            if with_ids {
                // The same Basic Data type on both, different unique partition IDs.
                for (index, letter) in [(0, "C"), (1, "D")] {
                    let mut guid = [0u8; 16];
                    disk.read_at(1024 + 128 * index + 16, &mut guid).unwrap();
                    tree.put(
                        "MountedDevices",
                        &format!(r"\DosDevices\{letter}:"),
                        3,
                        [b"DMIO:ID:".as_slice(), &guid].concat(),
                    );
                }
                tree.put(
                    "MountedDevices",
                    r"\DosDevices\X:",
                    3,
                    [b"DMIO:ID:".as_slice(), &[0xaa; 16]].concat(),
                );
            }
            let system = hive_bytes(&tree, "SYSTEM");
            type Files<'a> = &'a [(&'a str, &'a [u8])];
            let volumes: [(&[&str], Files); 2] = [
                (
                    &[
                        "/Windows",
                        "/Windows/System32",
                        "/Windows/System32/config",
                        "/Windows/System32/inetsrv",
                        "/Windows/System32/inetsrv/config",
                        "/Windows/Logs",
                        "/Windows/Logs/CBS",
                        "/Windows/NTDS",
                    ],
                    &[
                        ("/Windows/System32/config/SYSTEM", &system),
                        ("/Windows/System32/inetsrv/config/applicationHost.config", br#"<configuration><system.applicationHost><sites><siteDefaults><logFile directory="D:\CustomIIS"/></siteDefaults></sites></system.applicationHost></configuration>"#),
                        ("/Windows/System32/config/SOFTWARE", &software),
                        ("/Windows/Logs/edb.log", b"log"),
                        ("/Windows/Logs/edbres00001.jrs", b"reserve"),
                        ("/Windows/Logs/CBS/CBS.log", b"other"),
                        ("/Windows/Logs/setupact.log", b"other"),
                        ("/Windows/NTDS/edb.chk", b"checkpoint"),
                    ],
                ),
                (&["/NTDS","/CustomIIS","/CustomIIS/W3SVC1"], &[("/NTDS/ntds.dit", b"database"),("/CustomIIS/W3SVC1/u_ex260101.log",b"example")]),
            ];
            for (index, (folders, files)) in volumes.into_iter().enumerate() {
                let mut volume = slice_partition(&table, &mut disk, index).unwrap();
                let mut ntfs = Ntfs::format(&mut volume, &Default::default()).unwrap();
                for folder in folders {
                    ntfs.create_dir(&mut volume, folder, FileMeta::default())
                        .unwrap();
                }
                for (path, bytes) in files {
                    ntfs.create_file_from_reader(
                        &mut volume,
                        path,
                        &mut &bytes[..],
                        bytes.len() as u64,
                        FileMeta::default(),
                    )
                    .unwrap();
                }
                ntfs.flush(&mut volume).unwrap();
            }
            disk.sync().unwrap();
        }
        let sources = crate::disk_image::sources(&image, "DC01").unwrap().sources;
        assert_eq!(sources.len(), 2);
        let system = &sources[0];
        assert_eq!(target_is_dir(system, "windows/logs").unwrap(), Some(true));
        assert_eq!(
            target_is_dir(system, "windows/LOGS/edb.LOG").unwrap(),
            Some(false)
        );
        assert_eq!(target_is_dir(system, "Windows/Missing").unwrap(), None);
        // Explicit assignments must also supersede SOFTWARE's SystemRoot
        // fallback, even when the original Windows volume is now unlettered.
        let moved = crate::disk_image::sources_with_drives(
            &image,
            "DC01",
            &["C=Volume-2".parse().unwrap()],
        )
        .unwrap()
        .sources;
        assert_eq!(moved[0].id, "Volume-1");
        let (target, _) = locate(r"C:\NTDS", &moved[0], Some(b'C'), &moved).unwrap();
        assert_eq!(target.id, "C");
        let (target, _) = locate(r"%SystemDrive%\Windows", &moved[0], Some(b'C'), &moved).unwrap();
        assert_eq!(target.id, "Volume-1");

        let manual = crate::disk_image::sources_with_drives(
            &image,
            "DC01",
            &["D=Volume-2".parse().unwrap()],
        )
        .unwrap();
        let manual_plan = plan(&manual.sources);
        assert!(dc(&manual_plan, "D", "NTDS/ntds.dit"));
        assert_eq!(
            manual.sources[1]
                .image
                .as_ref()
                .unwrap()
                .drive_letter_source
                .as_deref(),
            Some("Manual")
        );
        let plan = plan(&sources);
        if with_ids {
            assert!(plan.issues.is_empty(), "{:?}", plan.issues);
            assert_eq!(sources[0].id, "C");
            assert_eq!(sources[1].id, "D");
            assert_eq!(
                sources[1]
                    .image
                    .as_ref()
                    .unwrap()
                    .drive_letter_source
                    .as_deref(),
                Some("MountedDevices")
            );
            assert!(dc(&plan, "D", "NTDS/ntds.dit"));
            assert!(dc(&plan, "C", "Windows/Logs/edb.log"));
            assert!(dc(&plan, "C", "Windows/NTDS/edb.chk"));
            let web = discovery::build_plan(
                sources,
                &Rules::load(DEFAULT_CATALOG).unwrap(),
                &["windows.iis".to_owned()],
                false,
            )
            .unwrap();
            assert!(web.files.iter().any(|f| f.source_id == "D"
                && f.relative_path == Path::new("CustomIIS/W3SVC1/u_ex260101.log")));
            return;
        }
        let mut collected: Vec<_> = plan
            .files
            .iter()
            .map(|f| {
                format!(
                    "{}/{}",
                    f.source_id,
                    crate::paths::relative_text(&f.relative_path).unwrap()
                )
            })
            .collect();
        collected.sort();
        assert_eq!(
            collected,
            [
                "Volume-1/Windows/Logs/edb.log",
                "Volume-1/Windows/Logs/edbres00001.jrs",
                "Volume-1/Windows/NTDS/edb.chk",
            ]
        );
        // Without MountedDevices only the system drive is established by SOFTWARE.
        assert_eq!(plan.issues.len(), 1, "{:?}", plan.issues);
        assert_eq!(plan.issues[0].source_id, "Volume-1");
        assert!(plan.issues[0].path.ends_with(DATABASE));
        assert!(plan.issues[0].reason.contains(r"D:\NTDS\ntds.dit"));
    }

    #[test]
    fn values_and_system_roots_parse_as_windows_paths() {
        assert_eq!(
            windows_directory(r"c:\Windows\"),
            Some((b'C', "Windows".to_owned()))
        );
        assert_eq!(
            windows_directory(r"\\?\D:\WINNT"),
            Some((b'D', "WINNT".to_owned()))
        );
        assert_eq!(windows_directory(r"\Windows"), None);
        assert_eq!(
            expand(r"%SYSTEMROOT%\NTDS", Some("WINNT")),
            r"%SystemDrive%\WINNT\NTDS"
        );
        assert_eq!(
            expand("%windir%", Some("Windows")),
            r"%SystemDrive%\Windows"
        );
        assert_eq!(expand(r"%windir%NTDS", Some("Windows")), r"%windir%NTDS");
        assert_eq!(expand(r"%SystemRoot%\NTDS", None), r"%SystemRoot%\NTDS");
        assert_eq!(text(1, &utf16(r"D:\NTDS")).unwrap(), r"D:\NTDS");
        assert!(text(7, &utf16(r"D:\NTDS")).is_err());
        assert!(text(1, &[0x00, 0xd8, 0, 0]).is_err());
        assert_eq!(
            ese_patterns("AD [1]", Some("ntds.dit")).last().unwrap(),
            "AD [[]1[]]/ntds.dit"
        );
        assert_eq!(ese_patterns("", None)[0], "ntds.dit");
    }

    #[test]
    fn a_damaged_select_key_on_another_computer_is_not_an_ntds_problem() {
        let temp = TempDir::new().unwrap();
        let sources = sources(temp.path(), &["C"]);
        let mut tree = Node::default();
        tree.text(
            r"ControlSet001\Control\ComputerName\ComputerName",
            "ComputerName",
            "WS01",
        );
        put(&sources[0].root, SYSTEM, hive_bytes(&tree, "SYSTEM"));
        let plan = plan(&sources);
        assert!(plan.issues.is_empty(), "{:?}", plan.issues);
    }

    #[cfg(target_pointer_width = "64")]
    fn two_installations(image: &Path, with_software: bool) {
        use fstool::{
            block::{BlockDevice, FileBackend},
            fs::{FileMeta, ntfs::Ntfs},
            part::{Gpt, Partition, PartitionKind, PartitionTable, slice_partition},
        };

        let mut first = Node::default();
        first.number("Select", "Current", 1);
        first.text(
            r"ControlSet001\Control\ComputerName\ComputerName",
            "ComputerName",
            "A",
        );
        let systems = [
            hive_bytes(&first, "SYSTEM"),
            system_hive(&[sz(LOGS, r"C:\Logs2")]),
        ];
        let software = software_hive(r"C:\Windows");
        {
            let mut disk = FileBackend::create(image, 40 << 20).unwrap();
            let table = Gpt::build(vec![
                Partition::new(2048, 32768, PartitionKind::MicrosoftBasicData),
                Partition::new(34816, 32768, PartitionKind::MicrosoftBasicData),
            ])
            .unwrap();
            table.write(&mut disk).unwrap();
            for (index, system) in systems.into_iter().enumerate() {
                let mut volume = slice_partition(&table, &mut disk, index).unwrap();
                let mut ntfs = Ntfs::format(&mut volume, &Default::default()).unwrap();
                for folder in [
                    "/Windows",
                    "/Windows/System32",
                    "/Windows/System32/config",
                    "/Windows/System32/inetsrv",
                    "/Windows/System32/inetsrv/config",
                    "/IIS2",
                    "/IIS2/W3SVC1",
                    "/Logs2",
                ] {
                    ntfs.create_dir(&mut volume, folder, FileMeta::default())
                        .unwrap();
                }
                let log: &[u8] = if index == 0 { b"first" } else { b"second" };
                let mut files = vec![
                    ("/Windows/System32/config/SYSTEM", system.as_slice()),
                    ("/Logs2/edb.log", log),
                    ("/IIS2/W3SVC1/u_ex261023.log", log),
                ];
                if index == 0 || with_software {
                    files.push(("/Windows/System32/config/SOFTWARE", &software));
                }
                if index == 1 {
                    files.push(("/Windows/System32/inetsrv/config/applicationHost.config",
                        br#"<configuration><system.applicationHost><sites><siteDefaults><logFile directory="C:\IIS2"/></siteDefaults></sites></system.applicationHost></configuration>"#));
                }
                for (path, bytes) in files {
                    ntfs.create_file_from_reader(
                        &mut volume,
                        path,
                        &mut &bytes[..],
                        bytes.len() as u64,
                        FileMeta::default(),
                    )
                    .unwrap();
                }
                ntfs.flush(&mut volume).unwrap();
            }
            disk.sync().unwrap();
        }
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn a_letter_assigned_to_another_installation_does_not_resolve_this_ones_paths() {
        let temp = TempDir::new().unwrap();
        let image = temp.path().join("two.dd");
        two_installations(&image, true);
        let found = crate::disk_image::sources(&image, "DC01").unwrap();
        let unlettered = plan(&found.sources);
        assert!(dc(&unlettered, "Volume-2", "Logs2/edb.log"));
        assert!(!dc(&unlettered, "Volume-1", "Logs2/edb.log"));
        check_manual_assignments(&image);
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn missing_software_does_not_allow_cross_installation_collection() {
        let temp = TempDir::new().unwrap();
        let image = temp.path().join("two.dd");
        two_installations(&image, false);
        check_manual_assignments(&image);
    }

    #[cfg(target_pointer_width = "64")]
    fn check_manual_assignments(image: &Path) {
        let rules = Rules::load(DEFAULT_CATALOG).unwrap();
        let collect = |mappings: &[&str]| {
            let letters = mappings
                .iter()
                .map(|m| m.parse().unwrap())
                .collect::<Vec<_>>();
            let found = crate::disk_image::sources_with_drives(image, "DC01", &letters).unwrap();
            discovery::build_plan(
                found.sources,
                &rules,
                &[FAMILY.into(), "windows.iis".into()],
                false,
            )
            .unwrap()
        };
        let iis_log = Path::new("IIS2/W3SVC1/u_ex261023.log");
        // Only the second OS names these folders. Both disks contain matching files.
        for mappings in [&["C=Volume-1"][..], &["C=Volume-1", "D=Volume-2"]] {
            let result = collect(mappings);
            assert!(!dc(&result, "C", "Logs2/edb.log"));
            assert!(!result.files.iter().any(|f| f.relative_path == iis_log));
            for path in [LOGS, crate::iis::CONFIG] {
                assert!(
                    result.issues.iter().any(|i| i.source_id != "C"
                        && i.path.ends_with(path)
                        && i.status == "Excluded"
                        && i.reason.contains("ambiguous drive")),
                    "{:?}",
                    result.issues
                );
            }
        }
        let own = collect(&["C=Volume-2"]);
        assert!(own.issues.is_empty(), "{:?}", own.issues);
        assert!(dc(&own, "C", "Logs2/edb.log"));
        assert!(
            own.files
                .iter()
                .any(|f| f.source_id == "C" && f.relative_path == iis_log)
        );
    }
}
