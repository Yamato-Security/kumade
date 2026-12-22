// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5

//! Offline host identity comes only from acquired, hash-matched registry hives.
//! Never query the collector OS or an unselected hive to fill a missing field.
use crate::{
    configured_paths,
    model::{Plan, Record, Source, sha256},
};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, SecondsFormat, Utc};
use registry::{Hive, LogFile, system_info};
use serde_json::{Value, json};
use std::{collections::HashMap, path::Path};

const MAX_HIVE: u64 = 512 * 1024 * 1024;

fn timestamp(ft: u64) -> Option<String> {
    let (sec, ns) = registry::filetime(ft)?;
    Some(DateTime::<Utc>::from_timestamp(sec, ns)?.to_rfc3339_opts(SecondsFormat::AutoSi, true))
}

fn read(source: &Source, root: &Path, row: &Record, relative: &str) -> Result<Vec<u8>> {
    let expected = row.sha256.as_deref().context("Missing hive digest")?;
    ensure!(
        row.bytes_read <= MAX_HIVE,
        "Hive exceeds the report reader's size limit"
    );
    if let Some(path) = &row.relative_output_path
        && root.join(path).is_file()
    {
        return super::inventory::read_checked(root, path, expected, row.bytes_read);
    }
    // ZIP and streaming modes have no extracted copy. Only use read-only
    // offline input if its bytes still agree with the acquisition.
    let data = configured_paths::read_file(source, relative, row.bytes_read)?
        .context("Hive unavailable")?;
    ensure!(sha256(&data) == expected, "Hive changed since collection");
    Ok(data)
}

fn describe(
    source: &Source,
    root: &Path,
    name: &str,
    files: &HashMap<String, &Record>,
) -> Result<Value> {
    let Some(record) = files.get(name) else {
        return Ok(Value::Null);
    };
    let path = |n: &str| format!("Windows/System32/config/{n}");
    let data = read(source, root, record, &path(name))?;
    let mut logs = Vec::new();
    for suffix in ["LOG", "LOG1", "LOG2"] {
        let log = format!("{name}.{suffix}");
        if let Some(r) = files.get(&log)
            && r.bytes_read > 0
        {
            logs.push(LogFile {
                data: read(source, root, r, &path(&log))?,
                name: log,
            });
        }
    }
    let (hive, recovery) = Hive::open(data, &logs)?;
    ensure!(
        !recovery.dirty || recovery.recovered,
        "Dirty hive, transaction log recovery incomplete"
    );
    let mut fields = if name == "SYSTEM" {
        let sys = system_info::system(&hive);
        ensure!(sys.is_current, "No current control set");
        json!({"name":sys.computer_name.or(sys.hostname),"domain":sys.domain,
               "architecture":sys.processor_architecture,"timezone":sys.time_zone.as_ref().and_then(|tz|tz.name()),
               "shutdown":sys.last_shutdown.and_then(timestamp)})
    } else {
        let os = system_info::software(&hive);
        let profiles: Vec<_> = os
            .profiles
            .iter()
            .map(|p| json!({"sid":p.sid,"path":p.path}))
            .collect();
        let version = os.version.map(|v| {
            let installed = v.install_time.and_then(timestamp).or_else(|| {
                v.install_date
                    .and_then(|s| DateTime::<Utc>::from_timestamp(s.into(), 0))
                    .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true))
            });
            json!({"product":v.product_name,"release":v.display_version.or(v.release_id),
                "build":v.current_build,"update":v.ubr,"installed":installed})
        });
        json!({"profiles":profiles,"version":version,
               "lastUser":os.last_logged_on.and_then(|s|s.user.or(s.sam_user))})
    };
    fields["replayed"] = Value::Bool(recovery.recovered);
    Ok(fields)
}

pub(super) fn offline(source: &Source, plan: &Plan, records: &[Record], root: &Path) -> Value {
    if source.live {
        return Value::Null;
    }
    let candidates: HashMap<_, _> = plan
        .files
        .iter()
        .filter(|f| f.source_id == source.id && f.stream.is_none())
        .filter_map(|f| {
            let path = f
                .relative_path
                .to_str()?
                .replace('\\', "/")
                .to_ascii_uppercase();
            let leaf = path.strip_prefix("WINDOWS/SYSTEM32/CONFIG/")?;
            matches!(leaf.split('.').next(), Some("SYSTEM" | "SOFTWARE"))
                .then(|| (f.id.as_str(), leaf.to_owned()))
        })
        .collect();
    if candidates.is_empty() {
        return Value::Null;
    }
    let files: HashMap<_, _> = records
        .iter()
        .filter(|r| {
            matches!(r.status.as_str(), "Acquired" | "Transferred") && !r.changed_during_read
        })
        .filter_map(|r| Some((candidates.get(r.observation_id.as_str())?.clone(), r)))
        .collect();
    let hive = |name| {
        describe(source, root, name, &files).unwrap_or_else(|e| json!({"warning":e.to_string()}))
    };
    json!({"system":hive("SYSTEM"),"software":hive("SOFTWARE")})
}
