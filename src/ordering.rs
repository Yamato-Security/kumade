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

//! Acquisition planning, bounded copying and evidence verification.

//! Bounded parallelism inside strict volatility barriers, including native ADS dependencies.
use crate::model::*;
use std::collections::{BTreeMap, HashMap};
pub const LABELS: [&str; 10] = [
    "USN journal and rapidly rotating Windows files",
    "NTFS transaction log",
    "MFT and mirror",
    "Windows event logs",
    "Registry and recovery logs",
    "Active databases and queues",
    "Execution traces",
    "Other forensic artifacts",
    "Bulk user data and caches",
    "Paging, hibernation and existing memory dumps",
];
pub fn disk_priority(item: &PlannedFile) -> usize {
    let path = item
        .relative_path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let usn = crate::metadata::is_usn_journal(&item.relative_path, item.stream.as_deref());
    priority(&path, &item.artifacts, usn, item.before.as_ref())
}

/// The group an artifact definition's files are acquired in, judged from its ID alone.
/// The collection wizard asks about categories in this order.
pub fn artifact_priority(id: &str) -> usize {
    priority("", std::slice::from_ref(&id.to_owned()), false, None)
}

/// These files can be replaced within seconds. Never promote the rest of a
/// profile or package cache ahead of the journal, even with --all-artifacts.
pub(crate) fn rotating_file(
    path: &str,
    artifacts: &[String],
    before: Option<&Fingerprint>,
) -> bool {
    artifacts.iter().any(|id| {
        id == "windows.system-logs.search"
            || (id == "windows.search"
                && path
                    .split(['/', '\\'])
                    .any(|part| part.eq_ignore_ascii_case("GatherLogs")))
            || (id == "windows.appx-packages.user"
                && before.is_some_and(|f| f.size <= 1024 * 1024)
                && delivery_cache(path))
    })
}

fn delivery_cache(path: &str) -> bool {
    let mut components = path.split(['/', '\\']);
    components.any(|part| part.eq_ignore_ascii_case("AppData"))
        && [
            "Local",
            "Packages",
            "Microsoft.Windows.ContentDeliveryManager_cw5n1h2txyewy",
            "LocalState",
            "TargetedContentCache",
        ]
        .iter()
        .all(|name| {
            components
                .next()
                .is_some_and(|part| part.eq_ignore_ascii_case(name))
        })
        && components.next().is_some()
}

fn priority(
    path: &str,
    artifacts: &[String],
    usn_journal: bool,
    before: Option<&Fingerprint>,
) -> usize {
    let name = path.rsplit('/').next().unwrap_or("");
    let has = |id: &str| artifacts.iter().any(|a| a == id);
    if has("windows.ntfs.usn")
        || has("windows.storage.usn-exports")
        || usn_journal
        || rotating_file(path, artifacts, before)
    {
        0
    } else if has("windows.ntfs.logfile") || name == "$logfile" {
        1
    } else if has("windows.ntfs.mft")
        || has("windows.ntfs.mirror")
        || matches!(name, "$mft" | "$mftmirr")
    {
        2
    } else if has("windows.eventlogs") || path.ends_with(".evtx") {
        3
    } else if artifacts.iter().any(|a| a.starts_with("windows.registry."))
        || has("windows.amcache")
        || has("windows.storage.bcd")
        || has("windows.storage.package-hives")
        || has("windows.software.bcd")
        || has("windows.software.mandatory-profiles")
        || has("windows.software.package-registry")
        || (artifacts
            .iter()
            .any(|id| id.starts_with("windows.appx-packages."))
            && package_hive(path, name))
    {
        4
    } else if [
        "windows.srum",
        "windows.sum",
        "windows.bits",
        "windows.wmi",
        "windows.activities",
        "windows.notifications",
        "windows.account-history.aws",
        "windows.execution-traces.capability",
        "windows.execution-traces.event-transcript",
        "windows.execution-traces.search",
        "windows.execution-traces.onedrive",
        "windows.command-output.temporary",
        "windows.print-jobs.shadow",
        "windows.print-jobs.spool",
    ]
    .iter()
    .any(|id| has(id))
        || artifacts.iter().any(|a| {
            a.starts_with("windows.browsers.") || a.starts_with("windows.browser-activity.")
        })
        || (artifacts.iter().any(|a| {
            a.starts_with("windows.browser-content.") || a.starts_with("windows.browser-profiles.")
        }) && browser_database(path, name))
        || server_database(path, has)
        || software_database(path, has)
        || security_database(path, name, has)
        || remote_database(path, name, artifacts)
        || file_activity_database(name, artifacts)
        || (has("windows.execution-traces.everything") && database_name(name) == "everything.db")
        // Preserve Signal's companion settings in the same stage as its database.
        || (path.ends_with("/signal/config.json") && has("windows.comms.signal"))
        // Keep each client's IndexedDB files together, including new Outlook's
        // offline mail. An arbitrary attachment named *.db stays in bulk.
        || (path.contains("/indexeddb/")
            && (has("windows.comms-content.outlook")
                || artifacts.iter().any(|id| id.starts_with("windows.comms."))))
        || (artifacts.iter().any(|id| {
            id.starts_with("windows.ai.")
                || id.starts_with("windows.apps.")
                || id.starts_with("windows.app-content.")
                || id.starts_with("windows.comms.")
        }) && application_database(path, name))
    {
        5
    } else if ["windows.prefetch", "windows.pca", "windows.powershell"]
        .iter()
        .any(|id| has(id))
        || artifacts.iter().any(|id| {
            id.starts_with("windows.execution-traces.")
                || id.starts_with("windows.command-history.")
                || id.starts_with("windows.command-output.")
                || matches!(
                    id.as_str(),
                    "windows.clipboard.windows" | "windows.clipboard.master"
                )
        })
    {
        6
    } else if has("windows.paging")
        || has("windows.crashdumps")
        || crate::catalog::DISK_MEMORY_FAMILIES
            .iter()
            .any(|id| has(id))
    {
        9
    } else if [
        "windows.outlook",
        "windows.office-cache",
        "windows.thunderbird",
        "windows.collaboration",
        "windows.recycle",
        "windows.shellcache",
        "windows.ai.recall",
    ]
    .iter()
    .any(|id| has(id))
        || artifacts.iter().any(|id| {
            id.starts_with("windows.app-content.")
                || id.starts_with("windows.comms-content.")
                || id.starts_with("windows.browser-content.")
                || id.starts_with("windows.browser-profiles.")
                || id.starts_with("windows.server-content.")
        })
        // A broad selection must not delay an existing, more specific match
        // such as Notepad's tab state, Windows Search or npm diagnostic logs.
        || (!artifacts.is_empty() && artifacts.iter().all(|id| {
            id.starts_with("windows.software-content.")
                || id.starts_with("windows.appx-packages.")
                || id.starts_with("windows.storage-content.")
                || id.starts_with("windows.wsl.")
                || id.starts_with("windows.vss-store-files.")
                || id.starts_with("windows.security-content.")
                || id.starts_with("windows.mobile-backups.")
                || id.starts_with("windows.remote-content.")
                || id.starts_with("windows.remote-binaries.")
                || id.starts_with("windows.wer-content.")
                || id.starts_with("windows.startup-binaries.")
                || id.starts_with("windows.driver-files.")
                || id.starts_with("windows.wmi-backups.")
                || id.starts_with("windows.sync-content.")
                || id == "windows.clipboard.images"
                || (id.starts_with("windows.file-content.") && id != "windows.file-content.staging")
        }))
    {
        8
    } else {
        7
    }
}

// A database-looking filename in synced content or a transfer payload is
// still bulk data. Only the clients' own indexes and journals go first.
fn file_activity_database(name: &str, artifacts: &[String]) -> bool {
    let base = database_name(name);
    artifacts.iter().any(|id| match id.as_str() {
        "windows.file-activity.file-history" => !name.ends_with(".xml"),
        id if id.starts_with("windows.file-activity.")
            || id.starts_with("windows.transfer-history.") =>
        {
            base == "metadata_sqlite_db"
                || [".db", ".db3", ".dbx", ".sqlite", ".sqlite3"]
                    .iter()
                    .any(|ext| base.ends_with(ext))
        }
        _ => false,
    })
}

// Keep session databases and their recovery files together. A received
// attachment called Session.db in a transfer inbox is still bulk content.
fn remote_database(path: &str, name: &str, artifacts: &[String]) -> bool {
    artifacts.iter().any(|id| match id.as_str() {
        "windows.remote-logs.quick-assist" => {
            matches!(
                database_name(name),
                "history" | "network action predictor" | "dips"
            )
        }
        "windows.remote-content.quick-assist" => path.contains("/session storage/"),
        "windows.remote-content.teamviewer" => database_name(name) == "tvchatfilecache.db",
        "windows.remote-content.remsupp" => path.contains("/local storage/leveldb/"),
        id if id.starts_with("windows.remote-logs.")
            || id.starts_with("windows.remote-profiles.") =>
        {
            let base = database_name(name);
            base.ends_with(".db") || base.ends_with(".sqlite3") || base.ends_with(".sqlite")
        }
        _ => false,
    })
}

// Keep live product databases and their journals together. A quarantined
// file can have the same name as a database, so check the product and directory.
fn security_database(path: &str, name: &str, has: impl Fn(&str) -> bool) -> bool {
    (has("windows.security-logs.avg") && path.starts_with("programdata/avg/antivirus/fileinfo2.db"))
        || (has("windows.security-logs.hitmanpro")
            && path.starts_with("programdata/hitmanpro.alert/excalibur.db"))
        || (has("windows.security-logs.bitdefender") && path.starts_with("program files"))
        || (has("windows.security-logs.carbon-black")
            && path.starts_with("programdata/bit9/parity agent/cache."))
        || (has("windows.security-content.symantec")
            && path.contains("/data/cmnclnt/ccsubsdk/")
            && !name.ends_with(".vbn"))
}

// A recursive package selection can be the only definition for a hive.
// Match its directory and the same base names and companions as the catalog.
fn package_hive(path: &str, name: &str) -> bool {
    let folder = path.strip_suffix(name).unwrap_or_default();
    let hive = |base: &str| {
        name.strip_prefix(base).is_some_and(|suffix| {
            suffix.is_empty()
                || suffix.starts_with('.')
                || (suffix.starts_with('{') && suffix.contains("}."))
        })
    };
    if folder.ends_with("/systemappdata/helium/") {
        hive("user.dat") || hive("userclasses.dat") || hive("registry.dat")
    } else if folder.ends_with("/settings/") {
        hive("settings.dat")
    } else {
        (path.starts_with("windows/systemapps/") || path.starts_with("program files/windowsapps/"))
            && hive("registry.dat")
    }
}

// A full package can include everything from a settings database to a VM disk.
// Prioritize known database directories and their recovery files, not arbitrary downloads.
fn software_database(path: &str, has: impl Fn(&str) -> bool) -> bool {
    has("windows.software.apprepository")
        || has("windows.software.updates")
        || has("windows.software.catroot")
        || has("windows.software.security")
        || (has("windows.software.tiles") && path.contains("/tiledatalayer/database/"))
        || has("windows.software-content.cortana")
        || ((has("windows.software-content.store-cache") || has("windows.appx-packages.user"))
            && path.contains("/appdata/cachestorage/"))
        || (has("windows.appx-packages.user")
            && path.contains("/packages/microsoft.windows.cortana_")
            && (path.contains("/appdata/indexed db/")
                || path.contains("/localstate/esedatabase_cortanacoreinstance/")))
}

// Keep SQLite journals and LevelDB directories in the same acquisition stage
// as their databases. A large Recall ImageStore can wait for the bulk pass.
fn application_database(path: &str, name: &str) -> bool {
    if path.contains("/leveldb/") || path.contains(".indexeddb.leveldb/") {
        return true;
    }
    let base = database_name(name);
    base.ends_with(".db")
        || base.ends_with(".sqlite")
        || base.ends_with(".vscdb")
        || base.ends_with(".sidb")
        || base.ends_with(".exb")
        || base.ends_with(".ibds")
        || base.ends_with(".idbs")
}

fn database_name(name: &str) -> &str {
    ["-wal", "-shm", "-journal"]
        .iter()
        .find_map(|suffix| name.strip_suffix(suffix))
        .unwrap_or(name)
}

// A full profile can be selected on its own. Acquire the history stores and
// their journals early even then, leaving bulky cache trees for the bulk pass.
fn browser_database(path: &str, name: &str) -> bool {
    if [
        "/cache/",
        "/cache2/",
        "/cache_data/",
        "/code cache/",
        "/inetcache/",
        "/temporary internet files/",
        "/extensions/",
    ]
    .iter()
    .any(|component| path.contains(component))
    {
        return false;
    }
    application_database(path, name)
        // Chromium updates its Safe Browsing store and replaces its numbered
        // data files together. A later profile pass can miss that generation.
        || path.ends_with("/user data/local state")
        || (path.rsplit_once('/').is_some_and(|(dir, _)| dir.ends_with("/safe browsing"))
            && (name.ends_with(".store") || name.contains(".store.")))
        || path.contains("/webcache/")
        || path.contains("/indexeddb/")
        || path.contains("/session storage/")
        || path.contains("/sessions/")
        || path.contains("/dbstore/")
        || matches!(
            database_name(name),
            "history"
                | "archived history"
                | "360history"
                | "downloadmetadata"
                | "download metadata"
                | "media history"
                | "top sites"
                | "favicons"
                | "shortcuts"
                | "extension activity"
                | "cookies"
                | "web data"
                | "login data"
                | "network action predictor"
                | "quotamanager"
                | "reporting and nel"
                | "collectionssqlite"
                | "webassistdatabase"
                | "syncdata.sqlite3"
                | "publisher_info_db"
                | "calendar"
                | "contacts"
        )
}

/// Keep active databases with their recovery files, including MongoDB journals.
/// Text logs, published certificates and bulk exports can be collected later.
fn server_database(path: &str, has: impl Fn(&str) -> bool) -> bool {
    (has("windows.sql") && (path.ends_with(".mdf") || path.ends_with(".ldf")))
        || (has("windows.adcs") && path.starts_with("windows/system32/certlog/"))
        || (!path.is_empty() && has("windows.server-content.mongodb"))
}
/// A native file and all its ADS share the earliest priority of the group.
/// The base/stream barrier then applies *within* that priority, never after all disk files.
pub fn batches(files: &[PlannedFile], native: bool) -> Vec<(usize, Vec<&PlannedFile>)> {
    let mut priorities = HashMap::new();
    for f in files {
        priorities
            .entry((&f.source_id, &f.relative_path))
            .and_modify(|p: &mut usize| *p = (*p).min(disk_priority(f)))
            .or_insert(disk_priority(f));
    }
    let mut groups = BTreeMap::new();
    for f in files {
        let p = priorities[&(&f.source_id, &f.relative_path)];
        groups
            .entry((p, usize::from(native && f.stream.is_some())))
            .or_insert_with(Vec::new)
            .push(f);
    }
    groups
        .into_iter()
        .map(|((p, _), mut batch)| {
            if p == 0 {
                // Even on a single worker, do not wait for a multi-GiB journal
                // before opening the small files that can rotate in seconds.
                batch.sort_by_key(|f| {
                    !rotating_file(
                        &f.relative_path.to_string_lossy(),
                        &f.artifacts,
                        f.before.as_ref(),
                    )
                });
            }
            (p, batch)
        })
        .collect()
}
pub fn live_priority(name: &str) -> u8 {
    match name {
        "Processes" => 0,
        "TcpConnections" | "UdpEndpoints" | "DnsCache" | "LogonSessions" | "LogonAssociations"
        | "SmbSessions" | "SmbConnections" | "SmbOpenFiles" => 1,
        "Routes" | "Neighbors" | "IpAddresses" | "IpConfiguration" => 2,
        "WindowsPackages" | "AppxPackages" | "InstalledSoftware" | "Hotfixes" => 4,
        _ => 3,
    }
}
