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

use crate::{
    case_metadata::CaseMetadata,
    collect::hash_file,
    metadata,
    model::{Plan, Record, SCHEMA_VERSION, Summary},
    paths,
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::HashSet,
    fs::File,
    io::{BufRead, BufReader, Read},
    path::Path,
};

/// Parse only the bytes that were actually compared with the sealed digest.
pub(crate) fn checked_bytes(file: File, digest: &str, limit: u64) -> Result<Vec<u8>> {
    ensure!(
        file.metadata()?.len() <= limit,
        "File size changed, cannot verify SHA-256"
    );
    let mut data = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut data)?;
    ensure!(
        data.len() as u64 <= limit && crate::model::sha256(&data) == digest,
        "SHA-256 mismatch"
    );
    Ok(data)
}

pub fn verify(root: &Path) -> Result<(usize, bool)> {
    verify_with_case(root).map(|(count, complete, _)| (count, complete))
}

/// Return only case details from the records of a successfully verified run.
pub fn verify_with_case(root: &Path) -> Result<(usize, bool, CaseMetadata)> {
    verify_with(root, |_| Ok(None))
}

// The standalone command creates a new directory containing only LiveInfo.
// If any other evidence remains, the inventory seal cannot verify the collection.
fn inventory_only(root: &Path) -> Result<bool> {
    if !root.join("LiveInfo/Seal.json").is_file() {
        return Ok(false);
    }
    for entry in root.read_dir()? {
        let entry = entry?;
        if entry.file_name() != "LiveInfo" || !entry.file_type()?.is_dir() {
            return Ok(false);
        }
    }
    Ok(true)
}

// Recovery can bind streamed payloads to durable upload acknowledgements.
// Ordinary verification always opens and hashes the actual restored files.
pub(crate) fn verify_with(
    root: &Path,
    acknowledged: impl Fn(&Record) -> Result<Option<(u64, String)>>,
) -> Result<(usize, bool, CaseMetadata)> {
    let root = crate::platform::canonicalize(root)?;
    if inventory_only(&root)? {
        let (datasets, failed) = crate::live_info::verify(&root)?;
        return Ok((datasets, failed == 0, CaseMetadata::default()));
    }
    // Collections from Kumade 1.1 and earlier keep their records at the root.
    let layout = paths::Layout::of(&root);
    let record = |name: &str| layout.record(name);
    let open_record =
        |name: &str| -> Result<File> { Ok(File::open(paths::safe_join(&root, &record(name))?)?) };
    ensure!(
        root.join(record("Seal.json")).is_file(),
        "Collection has no completed seal"
    );
    let seal: serde_json::Value = serde_json::from_reader(open_record("Seal.json")?)?;
    if seal["Kind"] == "KumadeEarlyVolatile" {
        let (count, complete) = crate::early::verify(&root)?;
        return Ok((count, complete, CaseMetadata::default()));
    }
    ensure!(
        seal["SchemaVersion"] == SCHEMA_VERSION,
        "Unsupported seal schema"
    );
    let digests = seal["MetadataSHA256"]
        .as_object()
        .context("Missing sealed metadata inventory")?;
    for file in [
        "Plan.json",
        "Run.json",
        "Manifest.jsonl",
        "Manifest.csv",
        "Coverage.csv",
        "DiscoveryIssues.csv",
        "Errors.csv",
        "Summary.json",
    ] {
        ensure!(
            digests.contains_key(&record(file)),
            "Missing required seal digest: {}",
            record(file)
        );
    }
    // Read the case records once so a change between hashing and display
    // cannot substitute different details. Keep large manifests streaming.
    let run_path = record("Run.json");
    let summary_path = record("Summary.json");
    let case_record = |name: &str| {
        let digest = digests[name].as_str().context("Invalid sealed digest")?;
        let file = crate::platform::open_source(&paths::safe_join(&root, name)?)?;
        crate::platform::validate_open_file(&file, &root)?;
        checked_bytes(file, digest, crate::sftp_verify::MAX_METADATA)
            .with_context(|| format!("Sealed metadata differs: {name}"))
    };
    let run: serde_json::Value = serde_json::from_slice(&case_record(&run_path)?)?;
    let summary: Summary = serde_json::from_slice(&case_record(&summary_path)?)?;
    summary
        .case_metadata
        .check_run(&CaseMetadata::deserialize(&run)?)?;
    for (file, expected) in digests {
        if file == &run_path || file == &summary_path {
            continue;
        }
        let expected = expected.as_str().context("Invalid sealed digest")?;
        ensure!(
            hash_file(&paths::safe_join(&root, file)?)?.1 == expected,
            "Sealed metadata differs: {file}"
        );
    }
    ensure!(
        run["RemoteDelivery"].is_null(),
        "Use `kumade verify-delivery` for SFTP or `kumade verify-s3` for S3 to verify the uploaded evidence"
    );
    if run["EvidenceLayout"] == "DriveRoots" {
        ensure!(
            digests.contains_key("client_info.json"),
            "Missing sealed host boundary"
        );
    }
    if run["LiveInfoEnabled"] == true {
        for name in [
            "LiveInfo/Manifest.json",
            "LiveInfo/Manifest.csv",
            "LiveInfo/Seal.json",
        ] {
            ensure!(
                digests.contains_key(name),
                "Missing sealed live-info inventory"
            );
        }
        let (_, failed) = crate::live_info::verify(&root)?;
        let manifest: serde_json::Value =
            serde_json::from_reader(File::open(root.join("LiveInfo/Manifest.json"))?)?;
        for row in manifest["Entries"]
            .as_array()
            .context("Invalid live-info manifest")?
        {
            let name = row["OutputFile"]
                .as_str()
                .context("Missing live-info output filename")?;
            ensure!(
                digests.contains_key(name),
                "Live-info file omitted from the collection seal"
            );
        }
        ensure!(
            failed == summary.live_info_failed_providers,
            "Live-info failure count differs"
        );
        ensure!(
            failed == 0 || summary.completeness == "Partial",
            "Failed live inventory must be partial"
        );
    }
    let native_streams = run["NativeNTFSStreams"].as_bool().unwrap_or(false);
    if native_streams {
        #[cfg(windows)]
        crate::platform::enable_backup_privilege()?;
        for name in metadata::FILES {
            ensure!(
                digests.contains_key(&record(name)),
                "Missing NTFS metadata inventory seal"
            );
        }
    }
    ensure!(
        seal["RunId"].as_str() == Some(summary.run_id.as_str()),
        "Run identity mismatch"
    );
    let plan: Plan = serde_json::from_reader(open_record("Plan.json")?)?;
    let scan_result = |name: &str| layout.scan_result(name);
    if run["UnsignedPEDeferred"] == true {
        ensure!(
            plan.unsigned_pe.is_some(),
            "Missing unsigned PE scan in the final plan"
        );
    }
    if let Some(scan) = &plan.unsigned_pe {
        for name in crate::unsigned_pe::FILES {
            ensure!(
                digests.contains_key(&scan_result(name)),
                "Missing sealed PE signature report: {name}"
            );
        }
        ensure!(
            scan.sources.iter().all(|s| s.errors == 0) || summary.completeness == "Partial",
            "Incomplete PE scan must make collection partial"
        );
    }
    if run["FileYaraDeferred"] == true {
        ensure!(
            plan.file_scan.is_some(),
            "Missing file YARA scan in the final plan"
        );
    }
    if let Some(scan) = &plan.file_scan {
        for name in crate::yara_scan::files::REPORT_FILES {
            ensure!(
                digests.contains_key(&scan_result(name)),
                "Missing sealed file YARA report: {name}"
            );
        }
        ensure!(
            scan.status == "Success" || summary.completeness == "Partial",
            "Incomplete file scan must make collection partial"
        );
    }
    if run["PersistenceDeferred"] == true {
        ensure!(
            plan.persistence.is_some(),
            "Missing persistence hunt in the final plan"
        );
    }
    if let Some(report) = &plan.persistence {
        let wmi = report
            .has_wmi_text()
            .then_some(crate::persistence::WMI_FILE);
        for name in crate::persistence::REPORT_FILES.into_iter().chain(wmi) {
            ensure!(
                digests.contains_key(&scan_result(name)),
                "Missing sealed persistence report: {name}"
            );
        }
        ensure!(
            report.status == "Complete" || summary.completeness == "Partial",
            "Incomplete persistence hunt must make collection partial"
        );
    }
    if run["EntropyDeferred"] == true
        || run["FileYaraDeferred"] == true
        || run["PersistenceDeferred"] == true
    {
        ensure!(
            digests.contains_key(&record("InitialPlan.json")),
            "Missing initial acquisition plan"
        );
    }
    if plan.entropy_scan.is_some() {
        for name in crate::entropy::FILES {
            ensure!(
                digests.contains_key(&scan_result(name)),
                "Missing sealed entropy report: {name}"
            );
        }
    }
    if run["ProcessScanEnabled"] == true {
        let status = summary
            .process_scan_status
            .as_deref()
            .context("Missing process-scan status")?;
        ensure!(
            matches!(status, "Success" | "Partial" | "Failed"),
            "Invalid process-scan status"
        );
        let required = scan_result(&format!(
            "{}/{}",
            crate::yara_scan::COLLECTION_FOLDER,
            if status == "Failed" {
                "Failure.json"
            } else {
                "Summary.json"
            }
        ));
        ensure!(
            digests.contains_key(&required),
            "Missing sealed process-scan completion report"
        );
        if status != "Failed" {
            let scan: serde_json::Value =
                serde_json::from_reader(File::open(paths::safe_join(&root, &required)?)?)?;
            let incomplete = scan["Incomplete"]
                .as_u64()
                .context("Invalid process-scan incomplete count")?;
            ensure!(
                (status == "Success") == (incomplete == 0),
                "Process-scan status disagrees with its summary"
            );
        }
        ensure!(
            status == "Success" || summary.completeness == "Partial",
            "Incomplete process scan must make collection partial"
        );
    }
    let expected: HashSet<_> = plan.files.iter().map(|f| f.id.clone()).collect();
    let analysis_hashes: std::collections::HashMap<_, _> = plan
        .files
        .iter()
        .filter_map(|f| f.expected_sha256.as_ref().map(|h| (&f.id, h)))
        .collect();
    let reader = BufReader::new(open_record("Manifest.jsonl")?);
    let mut observations = HashSet::new();
    let mut checked = 0;
    let mut acquired = 0;
    let mut failed = 0;
    let mut partial = 0;
    let mut memory = 0;
    let pagefiles = crate::pagefile::load(&root)?;
    ensure!(
        !root.join(crate::pagefile::INVENTORY).exists()
            || digests.contains_key(crate::pagefile::INVENTORY),
        "Unsealed paired-pagefile inventory"
    );
    let mut expected_pagefiles: std::collections::HashMap<_, _> =
        pagefiles.iter().map(|r| (&r.observation_id, r)).collect();
    for (index, line) in reader.lines().enumerate() {
        let record: Record = serde_json::from_str(&line?)
            .with_context(|| format!("Invalid manifest line {}", index + 1))?;
        ensure!(
            record.schema_version == SCHEMA_VERSION,
            "Unsupported manifest schema"
        );
        ensure!(
            observations.insert(record.observation_id.clone()),
            "Duplicate observation identity"
        );
        if record.artifact_ids == "windows.memory" && plan.memory_requested {
            memory += 1;
        } else if let Some(pagefile) = expected_pagefiles.remove(&record.observation_id) {
            ensure!(
                serde_json::to_value(pagefile)? == serde_json::to_value(&record)?,
                "Paired pagefile manifest differs from sealed inventory"
            );
        } else {
            ensure!(
                expected.contains(&record.observation_id),
                "Manifest observation is absent from the plan"
            );
        }
        let transferred = run["HybridS3"] == true && record.status == "Transferred";
        if (record.status == "Acquired" || transferred)
            && let Some(expected_hash) = analysis_hashes.get(&record.observation_id)
        {
            ensure!(
                record.sha256.as_ref() == Some(*expected_hash),
                "Acquired file differs from the discovery analysis hash"
            );
        }
        match record.status.as_str() {
            "Acquired" => acquired += 1,
            "Transferred" if transferred => acquired += 1,
            "Partial" => partial += 1,
            "Failed" => failed += 1,
            "NotPresent" => {}
            _ => anyhow::bail!("Unknown manifest result status"),
        }
        if let Some(path) = &record.relative_output_path {
            let (bytes, digest) = match acknowledged(&record)? {
                Some(result) => result,
                None => {
                    let payload = if native_streams {
                        metadata::payload_path(&root, path, record.stream_name.as_deref())?
                    } else {
                        paths::safe_join(&root, path)?
                    };
                    hash_file(&payload)?
                }
            };
            ensure!(
                bytes == record.bytes_read && record.sha256.as_ref() == Some(&digest),
                "Payload failed verification: {path}"
            );
            checked += 1;
        } else {
            ensure!(
                record.status != "Acquired" && !transferred,
                "Acquired record has no payload"
            );
        }
    }
    ensure!(
        memory == usize::from(plan.memory_requested)
            && expected_pagefiles.is_empty()
            && observations.len() == expected.len() + memory + pagefiles.len(),
        "Manifest does not account for all planned tasks"
    );
    ensure!(
        summary.collected == acquired && summary.failed == failed && summary.partial == partial,
        "Summary counters do not match the manifest"
    );
    if native_streams {
        let inventory = BufReader::new(open_record(metadata::FILES[0])?);
        let mut errors = 0u64;
        for line in inventory.lines() {
            let row: metadata::Snapshot = serde_json::from_str(&line?)?;
            if matches!(
                row.restore_status.as_str(),
                "Partial" | "CaptureFailed" | "SourceChanged"
            ) {
                errors += 1;
            }
        }
        ensure!(
            errors == summary.metadata_errors,
            "NTFS metadata error count differs from the inventory"
        );
        ensure!(
            errors == 0 || summary.completeness == "Partial",
            "Metadata loss must be reported as partial"
        );
    }
    Ok((
        checked,
        summary.completeness == crate::model::COMPLETE_STATE,
        summary.case_metadata,
    ))
}
