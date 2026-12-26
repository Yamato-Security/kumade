// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5

use crate::model::Plan;
use anyhow::Result;
use serde::Serialize;
use std::{fs::File, io::Write};

fn table(
    mut file: File,
    headers: &[&str],
    fill: impl FnOnce(&mut csv::Writer<File>) -> Result<()>,
) -> Result<()> {
    // Excel on Windows uses the BOM to recognize UTF-8 paths.
    file.write_all(b"\xEF\xBB\xBF")?;
    let mut writer = csv::WriterBuilder::new()
        .has_headers(false)
        .from_writer(file);
    writer.write_record(headers)?;
    fill(&mut writer)?;
    writer.flush()?;
    writer.get_ref().sync_all()?;
    Ok(())
}

pub(super) fn write(plan: &Plan, mut stage: impl FnMut(&str) -> Result<File>) -> Result<()> {
    table(
        stage("Plan-Files.csv")?,
        &[
            "Id",
            "SourceId",
            "SourcePath",
            "RelativePath",
            "Stream",
            "Artifacts",
            "SizeBytes",
            "ModifiedUtc",
            "CreatedUtc",
            "AccessedUtc",
            "Identity",
            "ExpectedSHA256",
        ],
        |out| {
            for file in &plan.files {
                let before = file.before.as_ref();
                out.serialize((
                    &file.id,
                    &file.source_id,
                    &file.source_path,
                    &file.relative_path,
                    &file.stream,
                    file.artifacts.join(";"),
                    before.map(|v| v.size),
                    before.and_then(|v| v.modified_ns.as_ref()),
                    before.and_then(|v| v.created_ns.as_ref()),
                    before.and_then(|v| v.accessed_ns.as_ref()),
                    before.and_then(|v| v.identity.as_ref()),
                    &file.expected_sha256,
                ))?;
            }
            Ok(())
        },
    )?;
    table(
        stage("Sources.csv")?,
        &[
            "SourceId",
            "Computer",
            "Root",
            "Live",
            "MetadataOnly",
            "RawDevice",
            "ProfileRoots",
            "ExcludedProfiles",
            "SnapshotId",
            "SnapshotSetId",
            "ProviderId",
            "OriginalVolume",
            "OriginalRoot",
            "DeviceObject",
            "SnapshotCreatedUtc",
            "Attributes",
            "Consistency",
            "WritersParticipated",
            "OwnedByCollector",
            "ImageOffsetBytes",
            "ImageLengthBytes",
            "ImageDriveLetter",
            "ImageDriveLetterSource",
        ],
        |out| {
            for source in &plan.sources {
                let snap = source.snapshot.as_ref();
                out.serialize((
                    (
                        &source.id,
                        &source.computer,
                        &source.root,
                        source.live,
                        source.metadata_only,
                        &source.raw_device,
                        serde_json::to_string(&source.profile_roots)?,
                        serde_json::to_string(&source.excluded_profiles)?,
                    ),
                    (
                        snap.map(|s| &s.snapshot_id),
                        snap.map(|s| &s.snapshot_set_id),
                        snap.map(|s| &s.provider_id),
                        snap.map(|s| &s.original_volume),
                        snap.map(|s| &s.original_root),
                        snap.map(|s| &s.device_object),
                        snap.map(|s| &s.created_utc),
                        snap.map(|s| s.attributes),
                        snap.map(|s| &s.consistency),
                        snap.and_then(|s| s.writers_participated),
                        snap.and_then(|s| s.owned_by_collector),
                    ),
                    (
                        source.image.as_ref().map(|v| v.offset),
                        source.image.as_ref().map(|v| v.length),
                        source.image.as_ref().and_then(|v| v.drive_letter),
                        source
                            .image
                            .as_ref()
                            .and_then(|v| v.drive_letter_source.as_deref()),
                    ),
                ))?;
            }
            Ok(())
        },
    )?;
    fn rows<T: Serialize>(out: &mut csv::Writer<File>, rows: &[T]) -> Result<()> {
        for row in rows {
            out.serialize(row)?;
        }
        Ok(())
    }
    table(
        stage("Coverage.csv")?,
        &["SourceId", "ArtifactId", "Discovered", "Status", "Reason"],
        |out| rows(out, &plan.coverage),
    )?;
    table(
        stage("DiscoveryIssues.csv")?,
        &["SourceId", "Path", "Status", "Reason"],
        |out| rows(out, &plan.issues),
    )?;
    table(
        stage("Plan-Summary.csv")?,
        &[
            "SchemaVersion",
            "CreatedUtc",
            "CatalogSHA256",
            "Sources",
            "PlannedFilesStreams",
            "KnownBytes",
            "UnknownSizes",
            "CoverageRows",
            "DiscoveryIssues",
            "MemoryRequested",
            "LiveSource",
            "PairedPagefiles",
            "PairedSwapfile",
            "LiveInfo",
            "ProcessYara",
            "EntropyScanRequested",
            "UnsignedPEScanRequested",
            "FileYaraScanRequested",
            "MemoryOutputFile",
            "FileYaraRules",
            "ProcessYaraRules",
            "AllArtifacts",
            "IncludedCategories",
            "ExcludedCategories",
            "IncludedSensitivity",
            "ExcludedSensitivity",
            "MaxSize",
            "OmittedByPolicy",
            "TargetOS",
        ],
        |out| {
            let live = plan.live_acquisition.as_ref();
            let policy = plan.policy.as_ref();
            let options = policy.map(|p| &p.options);
            out.serialize((
                (
                    plan.schema_version,
                    &plan.created_utc,
                    &plan.catalog_sha256,
                    plan.sources.len(),
                    plan.files.len(),
                    plan.known_bytes,
                    plan.unknown_sizes,
                    plan.coverage.len(),
                    plan.issues.len(),
                ),
                (
                    plan.memory_requested,
                    live.map(|v| v.live_source),
                    live.map(|v| v.paired_pagefiles),
                    live.map(|v| v.paired_swapfile),
                    live.map(|v| v.live_info),
                    live.map(|v| v.process_yara),
                    plan.entropy_scan.is_some(),
                    plan.unsigned_pe.is_some(),
                    plan.file_scan.is_some(),
                    live.and_then(|v| v.memory_output_file.as_deref()),
                ),
                (
                    policy.and_then(|p| p.file_yara_rules.as_deref()),
                    policy.and_then(|p| p.process_yara_rules.as_deref()),
                    options.map(|o| o.all_artifacts),
                    options.map(|o| o.include_category.join(",")),
                    options.map(|o| o.exclude_category.join(",")),
                    options.map(|o| o.include_sensitivity.join(",")),
                    options.map(|o| o.exclude_sensitivity.join(",")),
                    options.map(|o| o.max_size.join(",")),
                    policy.map(|p| p.omitted),
                    options.map(|o| &o.target_os),
                ),
            ))?;
            Ok(())
        },
    )
}
