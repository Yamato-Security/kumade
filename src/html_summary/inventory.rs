// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5

//! Normalize the provider's three output formats to the same table. Only
//! explicitly registered, sealed outputs are eligible. Never walk the target.
use super::{Block, Omission, forge};
use crate::{live_info, model::sha256, paths, platform};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs::File, io::Read, path::Path};

pub(super) fn read_checked(root: &Path, name: &str, digest: &str, limit: u64) -> Result<Vec<u8>> {
    checked_bytes(open_table(root, name)?, digest, limit)
}

pub(super) fn open_table(root: &Path, name: &str) -> Result<File> {
    let file = platform::open_source(&paths::safe_join(root, name)?)?;
    platform::validate_open_file(&file, root)?;
    ensure!(file.metadata()?.is_file(), "Not a regular file");
    Ok(file)
}

pub(super) fn checked_bytes(file: File, digest: &str, limit: u64) -> Result<Vec<u8>> {
    ensure!(
        file.metadata()?.len() <= limit,
        "File size changed, cannot verify SHA-256"
    );
    let mut data = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut data)?;
    ensure!(
        data.len() as u64 <= limit && sha256(&data) == digest,
        "SHA-256 mismatch"
    );
    Ok(data)
}

fn process_summary(data: &[u8]) -> Result<(Value, forge::Source)> {
    let mut summary: Value = serde_json::from_slice(data)?;
    let rules = summary
        .get_mut("RuleSource")
        .and_then(|v| serde_json::from_value(v.take()).ok());
    Ok((
        json!({"scanned":summary["Scanned"], "incomplete":summary["Incomplete"],
        "detections":summary["Detections"],"matches":summary["MatchedProcesses"]}),
        forge::Source::from_rules(rules.as_ref()),
    ))
}

fn cells(row: &Value, fields: &[String]) -> Result<Vec<String>> {
    let obj = row.as_object().context("Expected a LiveInfo object")?;
    fields
        .iter()
        .map(|field| {
            Ok(match obj.get(field).context("Missing LiveInfo field")? {
                Value::Null => String::new(),
                Value::String(s) => s.clone(),
                // Stringify before JavaScript sees large Windows integers.
                value => value.to_string(),
            })
        })
        .collect()
}

fn table(entry: &live_info::Entry, spec: &live_info::Dataset, data: &[u8]) -> Result<Block> {
    let fields: Vec<_> = ["Computer", "CollectedUtc", "Provider"]
        .into_iter()
        .map(String::from)
        .chain(spec.fields.iter().cloned())
        .collect();
    let rows: Vec<Vec<String>> = match entry.output_file.rsplit_once('.').map(|(_, ext)| ext) {
        Some("csv") => {
            let mut reader = csv::Reader::from_reader(data);
            ensure!(
                reader.headers()?.iter().eq(fields.iter()),
                "Unexpected LiveInfo headers"
            );
            reader
                .records()
                .map(|row| Ok(row?.iter().map(str::to_owned).collect()))
                .collect::<Result<_>>()?
        }
        Some("json") => serde_json::from_slice::<Vec<Value>>(data)?
            .into_iter()
            .map(|row| cells(&row, &fields))
            .collect::<Result<_>>()?,
        Some("jsonl") => serde_json::Deserializer::from_slice(data)
            .into_iter::<Value>()
            .map(|row| cells(&row?, &fields))
            .collect::<Result<_>>()?,
        _ => anyhow::bail!("Unknown LiveInfo format"),
    };
    ensure!(entry.rows == rows.len(), "LiveInfo row count mismatch");
    Block::encode(&(fields, rows))
}

#[derive(Default)]
pub(super) struct Inventory {
    // Keep the original indices so a rejected table cannot shift later tables
    // into the wrong provider's slot.
    pub tables: Vec<(usize, Block)>,
    pub process: Option<Value>,
    pub process_rules: forge::Source,
    pub alerts: Vec<(&'static str, Block)>,
    pub omissions: Vec<Omission>,
}

impl Inventory {
    pub(super) fn include<T>(
        &mut self,
        file: &str,
        bytes: Result<Vec<u8>>,
        decode: impl FnOnce(&[u8]) -> Result<T>,
    ) -> Option<T> {
        // Never parse unverified bytes. A format error on verified data is a
        // report limitation, distinct from a failure to verify the evidence.
        let (unverified, reason) = match bytes {
            Err(error) => (true, error.to_string()),
            Ok(data) => match decode(&data) {
                Ok(value) => return Some(value),
                Err(_) => (false, "Verified file could not be displayed".to_owned()),
            },
        };
        self.omissions.push(Omission {
            file: file.to_owned(),
            unverified,
            reason,
        });
        None
    }

    pub fn capture(
        root: &Path,
        entries: &[live_info::Entry],
        seals: &BTreeMap<String, String>,
    ) -> Self {
        let mut result = Self::default();
        let summary = paths::scan_result("YaraScan/Summary.json");
        if let Some(hash) = seals.get(&summary) {
            let bytes = read_checked(root, &summary, hash, 16 * 1024 * 1024);
            if let Some((stats, rules)) = result.include(&summary, bytes, process_summary) {
                result.process = Some(stats);
                result.process_rules = rules;
            }
        }
        if entries.is_empty() {
            return result;
        }
        let specs = live_info::datasets();
        for (i, entry) in entries.iter().enumerate() {
            let Some(spec) = specs.iter().find(|d| d.name == entry.provider) else {
                result.omissions.push(Omission {
                    file: entry.output_file.clone(),
                    unverified: true,
                    reason: "Unknown LiveInfo dataset".into(),
                });
                continue;
            };
            let bytes = read_dataset(root, entry, seals);
            let block = result.include(&entry.output_file, bytes, |data| table(entry, spec, data));
            if let Some(block) = block {
                result.tables.push((i, block));
            }
        }
        result
    }
}

fn read_dataset(
    root: &Path,
    entry: &live_info::Entry,
    seals: &BTreeMap<String, String>,
) -> Result<Vec<u8>> {
    let file = &entry.output_file;
    ensure!(
        matches!(
            file.strip_prefix(&format!("LiveInfo/{}.", entry.provider)),
            Some("csv" | "json" | "jsonl")
        ) && seals.get(file) == Some(&entry.sha256),
        "Dataset missing from the collection seal or SHA-256 mismatch"
    );
    let data = read_checked(root, file, &entry.sha256, entry.bytes)?;
    ensure!(data.len() as u64 == entry.bytes, "File size mismatch");
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::GzDecoder;
    use std::fs;

    #[test]
    fn changed_files_are_excluded_without_reassigning_later_tables() {
        let temp = tempfile::tempdir().unwrap();
        let root = platform::canonicalize(temp.path()).unwrap();
        fs::create_dir(root.join("LiveInfo")).unwrap();
        let mut entries = Vec::new();
        let mut seals = BTreeMap::new();
        for name in ["HostInfo", "Processes", "OperatingSystem"] {
            let file = format!("LiveInfo/{name}.json");
            fs::write(root.join(&file), b"[]").unwrap();
            let digest = sha256(b"[]");
            seals.insert(file.clone(), digest.clone());
            entries.push(live_info::Entry {
                provider: name.into(),
                status: "Empty".into(),
                rows: 0,
                started_utc: String::new(),
                finished_utc: String::new(),
                elapsed_seconds: 0.0,
                output_file: file,
                bytes: 2,
                sha256: digest,
                message: String::new(),
            });
        }
        // Same size, different hash. The missing middle table must never be
        // replaced with OperatingSystem, even when the process scan also failed.
        fs::write(root.join(&entries[1].output_file), b"{}").unwrap();
        let scan = paths::scan_result("YaraScan/Summary.json");
        let file = root.join(&scan);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, b"{}").unwrap();
        seals.insert(scan.clone(), sha256(b"[]"));
        let inventory = Inventory::capture(&root, &entries, &seals);
        assert!(inventory.process.is_none());
        assert_eq!(inventory.omissions.len(), 2);
        assert!(inventory.omissions.iter().all(|item| item.unverified));
        assert_eq!(inventory.omissions[0].file, scan);
        assert_eq!(inventory.omissions[1].file, entries[1].output_file);
        assert!(matches!(inventory.tables.as_slice(), [(0, _), (2, _)]));
    }

    #[test]
    fn all_inventory_formats_round_trip_unicode_nested_data_and_large_integers() {
        let spec = live_info::datasets()
            .into_iter()
            .find(|s| s.name == "Processes")
            .unwrap();
        let fields: Vec<_> = ["Computer", "CollectedUtc", "Provider"]
            .into_iter()
            .map(String::from)
            .chain(spec.fields.iter().cloned())
            .collect();
        let mut row = json!({});
        for field in &fields {
            row[field] = Value::Null;
        }
        row["Provider"] = json!("Processes");
        row["Computer"] = json!("WS01");
        row["CollectedUtc"] = json!("2026-12-22T01:23:45Z");
        row["CommandLine"] = json!("テスト,\n\"quotes\" </script>");
        row["ProcessId"] = json!(1234);
        row["WorkingSetSize"] = json!(u64::MAX);
        row["Owner"] = json!({"Nested":[true,false]});
        let expected = cells(&row, &fields).unwrap();
        let mut csv = csv::Writer::from_writer(Vec::new());
        csv.write_record(&fields).unwrap();
        csv.write_record(&expected).unwrap();
        for (ext, data) in [
            ("json", serde_json::to_vec(&vec![&row]).unwrap()),
            ("jsonl", serde_json::to_vec(&row).unwrap()),
            ("csv", csv.into_inner().unwrap()),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let root = platform::canonicalize(temp.path()).unwrap();
            let output_file = format!("LiveInfo/Processes.{ext}");
            let file = root.join(&output_file);
            fs::create_dir(file.parent().unwrap()).unwrap();
            fs::write(&file, &data).unwrap();
            let digest = sha256(&data);
            let mut entry = live_info::Entry {
                provider: "Processes".into(),
                status: "Success".into(),
                rows: 1,
                started_utc: String::new(),
                finished_utc: String::new(),
                elapsed_seconds: 1.0,
                output_file: output_file.clone(),
                bytes: data.len() as u64,
                sha256: digest.clone(),
                message: String::new(),
            };
            assert!(read_dataset(&root, &entry, &BTreeMap::new()).is_err());
            let seals = BTreeMap::from([(output_file, digest)]);
            let inventory = Inventory::capture(&root, std::slice::from_ref(&entry), &seals);
            assert!(inventory.omissions.is_empty());
            let (_, encoded) = &inventory.tables[0];
            let table: Value = serde_json::from_reader(GzDecoder::new(&encoded.0[..])).unwrap();
            assert_eq!(table, json!([fields, [expected]]));
            assert!(
                table[1][0]
                    .as_array()
                    .unwrap()
                    .contains(&json!(u64::MAX.to_string()))
            );
            entry.rows = 2;
            let malformed = Inventory::capture(&root, std::slice::from_ref(&entry), &seals);
            assert!(malformed.tables.is_empty());
            assert!(!malformed.omissions[0].unverified);
            entry.rows = 1;
            fs::write(&file, vec![0; data.len()]).unwrap();
            let changed = Inventory::capture(&root, &[entry], &seals);
            assert!(changed.tables.is_empty());
            assert!(changed.omissions[0].unverified);
            assert_eq!(changed.omissions[0].reason, "SHA-256 mismatch");
        }
    }
}
