// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5

//! Report only the collector's known, sealed scan tables. In particular, do not
//! follow paths from detections to open or embed any matching files.
use super::{
    Block, Omission,
    inventory::{Inventory, checked_bytes, open_table},
};
use crate::{collect, paths, persistence, yara_scan};
use anyhow::{Context, Result, ensure};
use flate2::{Compression, write::GzEncoder};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::Path,
};

const FILES: &str = "alerts-files";
const PROCESSES: &str = "alerts-process";
const PERSISTENCE: &str = "alerts-persistence";

// Bound both the collector's working set and the size of each table the
// browser must decode. An intact but oversized CSV is a display limitation,
// not an integrity failure. Retain it in the evidence and verify it as a stream.
const MAX_TABLE: u64 = 64 * 1024 * 1024;

fn read_table(root: &Path, name: &str, digest: &str, limit: u64) -> Result<Option<Vec<u8>>> {
    let file = open_table(root, name)?;
    let length = file.metadata()?.len();
    if length > limit {
        let (bytes, hash) = collect::hash_reader(file.take(length.saturating_add(1)))?;
        ensure!(bytes == length && hash == digest, "SHA-256 mismatch");
        return Ok(None);
    }
    Ok(Some(checked_bytes(file, digest, length)?))
}

/// All three integrated scans write CSV. Stream the original records into the
/// compressed block so we don't hold another copy of every field in memory.
fn encode(data: &[u8], id: &str, expected: u64) -> Result<Block> {
    let mut reader = csv::Reader::from_reader(data);
    let headers = reader.headers()?.clone();
    let required: &[&str] = match id {
        FILES => &["FilePath", "SourceId", "Rule", "Level", "Score", "Quality"],
        PROCESSES => &["ProcessName", "PID", "Rule", "Level", "Score", "Quality"],
        PERSISTENCE => &["CheckID", "Severity", "Disposition", "Path", "Value"],
        _ => anyhow::bail!("Unknown alert source"),
    };
    ensure!(
        required.iter().all(|k| headers.iter().any(|s| s == *k))
            && headers
                .iter()
                .enumerate()
                .all(|(i, k)| !headers.iter().take(i).any(|v| v == k)),
        "Invalid scan fields"
    );
    let severity = headers.iter().position(|name| name == "Severity");
    let disposition = headers.iter().position(|name| name == "Disposition");
    let mut output = GzEncoder::new(Vec::new(), Compression::fast());
    let mut count = 0;
    output.write_all(b"[")?;
    let mut row = csv::StringRecord::new();
    while reader.read_record(&mut row)? {
        if id == PERSISTENCE {
            let label = row
                .get(severity.context("Missing severity")?)
                .context("Missing value")?;
            let severity = persistence::Severity::of(label);
            ensure!(label == severity.label(), "Unknown persistence severity");
            let disposition = row.get(disposition.context("Missing disposition")?);
            ensure!(
                matches!(
                    (disposition, severity),
                    (
                        Some("Alert"),
                        persistence::Severity::Medium | persistence::Severity::High
                    ) | (Some("Review"), persistence::Severity::Medium)
                        | (
                            Some("Inventory"),
                            persistence::Severity::Low | persistence::Severity::Info
                        )
                ),
                "Invalid persistence triage"
            );
        }
        if count > 0 {
            output.write_all(b",")?;
        }
        let fields: BTreeMap<_, _> = headers.iter().zip(row.iter()).collect();
        serde_json::to_writer(&mut output, &fields)?;
        count += 1;
    }
    ensure!(count == expected, "Scan table and summary disagree");
    output.write_all(b"]")?;
    Ok(Block(output.finish()?))
}

impl Inventory {
    pub(super) fn capture_alerts(
        &mut self,
        root: &Path,
        seals: &BTreeMap<String, String>,
        files: Option<u64>,
        persistence: Option<u64>,
    ) {
        let process = self.process.as_ref().and_then(|p| p["detections"].as_u64());
        for (id, name, expected) in [
            (FILES, yara_scan::files::REPORT_FILES[0], files),
            (PROCESSES, "YaraScan/YaraDetections.csv", process),
            (PERSISTENCE, persistence::REPORT_FILES[0], persistence),
        ] {
            let Some(expected) = expected else { continue };
            let file = paths::scan_result(name);
            let data = seals
                .get(&file)
                .context("Missing sealed detection table")
                .and_then(|hash| read_table(root, &file, hash, MAX_TABLE));
            let data = match data {
                Ok(None) => {
                    self.omissions.push(Omission {
                        file,
                        unverified: false,
                        reason: "Verified scan table exceeds 64 MiB. Review the original CSV."
                            .into(),
                    });
                    continue;
                }
                Ok(Some(bytes)) => Ok(bytes),
                Err(error) => Err(error),
            };
            if let Some(block) = self.include(&file, data, |bytes| encode(bytes, id, expected)) {
                self.alerts.push((id, block));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::sha256;
    use flate2::read::GzDecoder;
    use serde_json::{Value, json};
    use std::fs;

    fn unpack(block: &Block) -> Value {
        serde_json::from_reader(GzDecoder::new(&block.0[..])).unwrap()
    }

    #[test]
    fn hunter_keeps_all_three_queues_and_rejects_inconsistent_tables() {
        let csv = b"CheckID,Technique,Severity,Disposition,Path,Value\n\
            info,Inventory,INFO,Inventory,P,A\nlow,Startup,LOW,Inventory,P,B\n\
            first,Task,MEDIUM,Review,P,\"a,b\"\nsecond,Service,HIGH,Alert,P,\"a\nb\"\n";
        let rows = unpack(&encode(csv, PERSISTENCE, 4).unwrap());
        assert_eq!(rows.as_array().unwrap().len(), 4);
        assert_eq!(rows[2]["Value"], "a,b");
        assert_eq!(rows[3]["Value"], "a\nb");
        assert!(encode(csv, PERSISTENCE, 2).is_err());
        assert!(encode(csv, FILES, 4).is_err());
        for pair in ["?,Review", "MEDIUM,Other", "INFO,Alert", "HIGH,Inventory"] {
            let csv = format!("CheckID,Severity,Disposition,Path,Value\na,{pair},p,v");
            assert!(encode(csv.as_bytes(), PERSISTENCE, 1).is_err());
        }
        assert!(
            encode(
                b"CheckID,Severity,Disposition,Path,Value,Value\n",
                PERSISTENCE,
                0
            )
            .is_err()
        );
    }

    #[test]
    fn process_alerts_require_both_seals_and_preserve_other_scans() {
        let tmp = tempfile::tempdir().unwrap();
        let root = crate::platform::canonicalize(tmp.path()).unwrap();
        let summary = paths::scan_result("YaraScan/Summary.json");
        let detections = paths::scan_result("YaraScan/YaraDetections.csv");
        let files = paths::scan_result(yara_scan::files::REPORT_FILES[0]);
        fs::create_dir_all(root.join(&summary).parent().unwrap()).unwrap();
        let mut seals = BTreeMap::new();
        for (name, contents) in [
            (
                &summary,
                r#"{"Detections":1,"MatchedProcesses":1,"Scanned":1,"Incomplete":0}"#,
            ),
            (
                &detections,
                "ProcessName,PID,Rule,Level,Score,Quality\napp.exe,31,Example,Medium,75,-30\n",
            ),
            (&files, "SourceId,FilePath,Rule,Level,Score,Quality\n"),
        ] {
            fs::write(root.join(name), contents).unwrap();
            seals.insert(name.clone(), sha256(contents.as_bytes()));
        }
        let capture = || {
            let mut tables = Inventory::capture(&root, &[], &seals);
            tables.capture_alerts(&root, &seals, Some(0), None);
            tables
        };
        let good = capture();
        assert!(good.omissions.is_empty());
        assert_eq!(good.alerts.len(), 2);
        assert_eq!(good.alerts[0].0, FILES);
        assert_eq!(unpack(&good.alerts[0].1), json!([]));
        assert_eq!(good.alerts[1].0, PROCESSES);
        assert_eq!(unpack(&good.alerts[1].1)[0]["Quality"], "-30");

        // Even when too large for the UI, check the digest and distinguish
        // a display omission from an actual modification.
        assert!(
            read_table(&root, &detections, &seals[&detections], 4)
                .unwrap()
                .is_none()
        );
        fs::write(root.join(&detections), b"different scan data").unwrap();
        assert!(read_table(&root, &detections, &seals[&detections], 4).is_err());
        let changed = capture();
        assert!(matches!(changed.alerts.as_slice(), [(FILES, _)]));
        assert_eq!(changed.omissions[0].file, detections);
        assert!(changed.omissions[0].unverified);
        fs::write(root.join(&summary), b"{}").unwrap();
        let no_summary = capture();
        assert!(matches!(no_summary.alerts.as_slice(), [(FILES, _)]));
        assert!(no_summary.process.is_none());
        assert_eq!(no_summary.omissions.len(), 1);
        assert_eq!(no_summary.omissions[0].file, summary);
    }
}
