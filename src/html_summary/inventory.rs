// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5

//! Normalize the provider's three output formats to the same table. Only
//! explicitly registered, sealed outputs are eligible. Never walk the target.
use super::Block;
use crate::{live_info, model::sha256, paths, platform};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{collections::BTreeMap, io::Read, path::Path};

pub(super) fn read_checked(root: &Path, name: &str, digest: &str, limit: u64) -> Result<Vec<u8>> {
    let file = platform::open_source(&paths::safe_join(root, name)?)?;
    platform::validate_open_file(&file, root)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= limit,
        "Invalid report input size for {name}"
    );
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data)?;
    ensure!(
        data.len() as u64 <= limit && sha256(&data) == digest,
        "Report input changed: {name}"
    );
    Ok(data)
}

pub(super) fn process_summary(
    root: &Path,
    seals: &BTreeMap<String, String>,
) -> Result<Option<Value>> {
    let name = paths::scan_result("YaraScan/Summary.json");
    let Some(hash) = seals.get(&name) else {
        return Ok(None);
    };
    let summary: Value =
        serde_json::from_slice(&read_checked(root, &name, hash, 16 * 1024 * 1024)?)?;
    Ok(Some(
        json!({"scanned":summary["Scanned"], "incomplete":summary["Incomplete"],
        "detections":summary["Detections"],"matches":summary["MatchedProcesses"]}),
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

pub(super) fn blocks(
    root: &Path,
    entries: &[live_info::Entry],
    seals: &BTreeMap<String, String>,
) -> Result<Vec<Block>> {
    if entries.is_empty() {
        return Ok(vec![]);
    }
    let specs = live_info::datasets();
    entries
        .iter()
        .map(|e| {
            let spec = specs
                .iter()
                .find(|d| d.name == e.provider)
                .context("Unknown LiveInfo dataset")?;
            ensure!(
                e.output_file
                    .starts_with(&format!("LiveInfo/{}.", e.provider))
                    && seals.get(&e.output_file) == Some(&e.sha256),
                "Unsealed LiveInfo dataset"
            );
            let data = read_checked(root, &e.output_file, &e.sha256, e.bytes)?;
            ensure!(data.len() as u64 == e.bytes, "LiveInfo size mismatch");
            table(e, spec, &data).with_context(|| format!("Reading LiveInfo {}", e.provider))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::GzDecoder;
    use std::fs;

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
            assert!(blocks(&root, std::slice::from_ref(&entry), &BTreeMap::new()).is_err());
            let seals = BTreeMap::from([(output_file, digest)]);
            let encoded = blocks(&root, std::slice::from_ref(&entry), &seals).unwrap();
            let table: Value = serde_json::from_reader(GzDecoder::new(&encoded[0].0[..])).unwrap();
            assert_eq!(table, json!([fields, [expected]]));
            assert!(
                table[1][0]
                    .as_array()
                    .unwrap()
                    .contains(&json!(u64::MAX.to_string()))
            );
            entry.rows = 2;
            assert!(blocks(&root, std::slice::from_ref(&entry), &seals).is_err());
            entry.rows = 1;
            fs::write(&file, vec![0; data.len()]).unwrap();
            assert!(blocks(&root, &[entry], &seals).is_err());
        }
    }
}
