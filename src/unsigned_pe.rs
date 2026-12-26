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

//! Optional, volume-local PE signature triage. Analyse a preserved copy when
//! possible. Never consult the analyst's machine for catalogs or signer trust.

use crate::{
    catalog::{Catalog, Definition, Rules},
    discovery::{self, CopyInput},
    entropy,
    model::{Coverage, Fingerprint, Issue, Plan, PlannedFile, Record, Source},
    paths,
    pe_signature::{self, Catalogs, Classification},
    persistence::engine::resolver::MAX_CERTIFICATE_BYTES,
    raw::{RawVolume, ReadSeek},
    ui,
};
use anyhow::{Context, Result, ensure};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    fs::File,
    io::{BufWriter, Write},
    path::PathBuf,
};

pub const ARTIFACT: &str = "windows.binaries.unsigned_pe";
const CATALOG: &str = "internal.signatures.catalog";
pub const FILES: [&str; 3] = [
    "UnsignedPE.csv",
    "UnsignedPE.jsonl",
    "UnsignedPESummary.json",
];
type Copies = HashMap<(String, PathBuf), CopyInput>;

#[derive(Debug, Clone, Default)]
pub struct Settings {
    pub patterns: Vec<String>,
    pub excludes: Vec<String>,
    pub outputs: Vec<PathBuf>,
}

impl Settings {
    fn patterns(&self) -> Vec<String> {
        if self.patterns.is_empty() {
            vec!["**/*.exe".into()]
        } else {
            self.patterns.clone()
        }
    }

    // Reuse catalog discovery (including its native NTFS image reader and
    // reparse-point and source boundaries). CatRoot is an input to analysis,
    // never selected for copying merely because the scan is enabled.
    fn rules(&self) -> Result<Rules> {
        let definition = |id: &str, patterns| Definition {
            id: id.into(),
            name: id.into(),
            category: "PE analysis".into(),
            patterns,
            exclude_patterns: Vec::new(),
            profile_roots: vec![],
            profile_patterns: vec![],
            raw_paths: vec![],
        };
        let catalog = Catalog {
            schema_version: 1,
            artifacts: vec![
                definition(ARTIFACT, self.patterns()),
                definition(CATALOG, vec!["Windows/System32/CatRoot/*/*.cat".into()]),
            ],
        };
        let digest = crate::model::sha256(&serde_json::to_vec(&catalog)?);
        let mut rules = Rules::compile(catalog, digest)?;
        // Filter at discovery so a wide custom glob cannot trigger reads or
        // reparse warnings for unrelated files. CatRoot still needs its .cat files.
        if !self.patterns.is_empty() {
            for pattern in &mut rules.files[0] {
                pattern.require_extension("exe");
            }
        }
        for pattern in &self.excludes {
            rules.exclude_disk_path(pattern)?;
        }
        Ok(rules)
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Counts {
    pub source_id: String,
    pub catalogs_indexed: u64,
    pub catalogs_unverified: u64,
    pub inspected: u64,
    #[serde(rename = "NonPE")]
    pub non_pe: u64,
    #[serde(default, rename = "SkippedDLLs")]
    pub skipped_dlls: u64,
    pub embedded: u64,
    pub catalog_signed: u64,
    pub unsigned_candidates: u64,
    pub signature_review: u64,
    pub additional_files: u64,
    pub additional_bytes: u64,
    pub errors: u64,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Report {
    pub patterns: Vec<String>,
    pub excludes: Vec<String>,
    pub sources: Vec<Counts>,
    #[serde(skip)]
    rows: Vec<Row>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "PascalCase")]
struct Row {
    computer: String,
    source_id: String,
    relative_path: String,
    size: u64,
    #[serde(rename = "SHA256")]
    sha256: String,
    signature_status: &'static str,
    catalog_coverage: &'static str,
    machine: String,
    is_managed: bool,
    #[serde(rename = "CLRFlags")]
    clr_flags: Option<String>,
    method: String,
    observation_id: String,
    already_planned: bool,
    collection_status: Option<String>,
    relative_output_path: Option<String>,
    #[serde(rename = "AcquiredSHA256")]
    acquired_sha256: Option<String>,
    hash_matches_analysis: Option<bool>,
}

impl Report {
    pub fn candidates(&self) -> u64 {
        self.sources
            .iter()
            .map(|c| c.unsigned_candidates + c.signature_review)
            .sum()
    }

    #[cfg(windows)]
    pub(crate) fn metadata_reserve(&self) -> u64 {
        self.rows
            .iter()
            .map(|row| 4096 + 12 * row.relative_path.len() as u64)
            .sum()
    }

    pub(crate) fn write_reports(
        &self,
        records: &[Record],
        mut create: impl FnMut(&str) -> Result<File>,
    ) -> Result<()> {
        let by_id: HashMap<_, _> = records.iter().map(|r| (&r.observation_id, r)).collect();
        let mut csv = csv::WriterBuilder::new()
            .has_headers(false)
            .from_writer(create(FILES[0])?);
        csv.write_record([
            "Computer",
            "SourceId",
            "RelativePath",
            "Size",
            "SHA256",
            "SignatureStatus",
            "CatalogCoverage",
            "Machine",
            "IsManaged",
            "CLRFlags",
            "Method",
            "ObservationId",
            "AlreadyPlanned",
            "CollectionStatus",
            "RelativeOutputPath",
            "AcquiredSHA256",
            "HashMatchesAnalysis",
        ])?;
        let mut json = BufWriter::new(create(FILES[1])?);
        for row in &self.rows {
            let mut row = row.clone();
            if let Some(r) = by_id.get(&row.observation_id) {
                row.collection_status = Some(r.status.clone());
                row.relative_output_path = r.relative_output_path.clone();
                row.acquired_sha256 = r.sha256.clone();
                row.hash_matches_analysis = r.sha256.as_ref().map(|h| h == &row.sha256);
            }
            csv.serialize(&row)?;
            serde_json::to_writer(&mut json, &row)?;
            writeln!(json)?;
        }
        csv.flush()?;
        json.flush()?;
        serde_json::to_writer_pretty(create(FILES[2])?, self)?;
        Ok(())
    }
}

fn inspect<T>(
    source: &Source,
    file: &PlannedFile,
    copy: Option<&CopyInput>,
    cache: &mut HashMap<PathBuf, RawVolume>,
    read: impl Fn(&mut dyn ReadSeek, u64) -> Result<T>,
) -> Result<(T, Fingerprint, String)> {
    if let Some(copy) = copy {
        let input = Source {
            root: copy.root.clone(),
            image: None,
            raw_device: None,
            snapshot: None,
            live: false,
            ..source.clone()
        };
        let (result, fp, _) = discovery::inspect_file(
            &input,
            &copy.path,
            copy.path.strip_prefix(&copy.root)?,
            cache,
            read,
        )?;
        return Ok((
            result,
            copy.before.clone().unwrap_or(fp),
            "CollectedCopy".into(),
        ));
    }
    if let Some(image) = &source.image {
        let mut reader = image.inspect_reader(file)?;
        let fp = file.before.clone().context("Missing image file size")?;
        return Ok((read(&mut reader, fp.size)?, fp, "ImageNTFS".into()));
    }
    discovery::inspect_file(source, &file.source_path, &file.relative_path, cache, read)
}

fn issue(file: &PlannedFile, error: impl std::fmt::Display) -> Issue {
    Issue {
        source_id: file.source_id.clone(),
        path: file.relative_path.display().to_string(),
        status: "Failed".into(),
        reason: format!("Unsigned EXE scan: {error:#}"),
    }
}

/// Load only the source's CatRoot. This is lazy and shared across YARA hits
/// on this volume, and never consults the examiner's Windows installation.
pub(crate) fn yara_catalogs(source: &Source, excludes: &[String]) -> Catalogs {
    let settings = Settings {
        excludes: excludes.to_vec(),
        ..Default::default()
    };
    let Ok(plan) = settings.rules().and_then(|rules| {
        discovery::build_plan(vec![source.clone()], &rules, &[CATALOG.to_owned()], false)
    }) else {
        return Catalogs::default();
    };
    let mut counts = Counts::default();
    let mut index = index_catalogs(
        source,
        &plan.files,
        &Copies::default(),
        &mut counts,
        &mut Vec::new(),
    );
    index.checked = counts.catalogs_indexed > 0
        && counts.catalogs_unverified == 0
        && plan.issues.is_empty()
        && excludes.is_empty();
    index
}

fn index_catalogs(
    source: &Source,
    files: &[PlannedFile],
    copies: &Copies,
    counts: &mut Counts,
    issues: &mut Vec<Issue>,
) -> Catalogs {
    let mut catalogs = Catalogs::default();
    let mut cache = HashMap::new();
    for file in files
        .iter()
        .filter(|f| f.artifacts.iter().any(|a| a == CATALOG))
    {
        let copy = copies.get(&(source.id.clone(), file.relative_path.clone()));
        let result = inspect(source, file, copy, &mut cache, |r, len| {
            if len > MAX_CERTIFICATE_BYTES {
                return Ok(None);
            }
            let mut bytes = vec![0; len as usize];
            r.read_exact(&mut bytes)?;
            if let Some(copy) = copy {
                ensure!(
                    crate::model::sha256(&bytes) == copy.sha256,
                    "Preserved catalog changed"
                );
            }
            Ok(Some(bytes))
        });
        match result {
            Ok((Some(bytes), _, _)) if catalogs.add(&bytes) => counts.catalogs_indexed += 1,
            Ok(_) => counts.catalogs_unverified += 1,
            Err(e) => {
                counts.catalogs_unverified += 1;
                counts.errors += 1;
                issues.push(issue(file, e));
            }
        }
    }
    catalogs
}

fn selected_file(
    plan: &mut Plan,
    mut file: PlannedFile,
    existing: Option<usize>,
    sha256: &str,
    counts: &mut Counts,
) -> Result<Option<String>> {
    if let Some(index) = existing {
        let entry = &mut plan.files[index];
        if entry
            .expected_sha256
            .as_deref()
            .is_some_and(|s| s != sha256)
        {
            counts.errors += 1;
            plan.issues
                .push(issue(entry, "File content differs between analyses"));
        } else {
            entry.expected_sha256 = Some(sha256.into());
        }
        if !entry.artifacts.iter().any(|a| a == ARTIFACT) {
            entry.artifacts.push(ARTIFACT.into());
        }
        return Ok(Some(entry.id.clone()));
    }
    file.artifacts = vec![ARTIFACT.into()];
    file.expected_sha256 = Some(sha256.into());
    if !crate::selection::allow_extra(plan, &mut file)? {
        return Ok(None);
    }
    let size = file.before.as_ref().context("Missing PE size")?.size;
    plan.known_bytes = plan
        .known_bytes
        .checked_add(size)
        .context("PE selection size overflow")?;
    counts.additional_bytes += size;
    counts.additional_files += 1;
    let id = file.id.clone();
    plan.files.push(file);
    Ok(Some(id))
}

pub fn augment_plan(
    plan: &mut Plan,
    settings: &Settings,
    threads: usize,
    quiet: bool,
) -> Result<()> {
    augment_with_copies(plan, settings, threads, quiet, &HashMap::new())
}

pub(crate) fn augment_with_copies(
    plan: &mut Plan,
    settings: &Settings,
    threads: usize,
    quiet: bool,
    copies: &Copies,
) -> Result<()> {
    let rules = settings.rules()?;
    let mut output_excludes = BTreeMap::new();
    entropy::add_output_exclusions(&mut output_excludes, &plan.sources, &settings.outputs)?;
    let mut report = Report {
        patterns: settings.patterns(),
        excludes: settings.excludes.clone(),
        ..Default::default()
    };
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()?;
    let progress = ui::scan_spinner(quiet);
    for source in plan.sources.clone() {
        if source.metadata_only {
            plan.coverage.push(Coverage {
                source_id: source.id,
                artifact_id: ARTIFACT.into(),
                discovered: 0,
                status: "Excluded".into(),
                reason: "NTFS metadata only".into(),
            });
            continue;
        }
        progress.set_message(format!(
            "{}: discovering PE files and signature catalogs",
            source.id
        ));
        let mut rules = rules.clone();
        for pattern in output_excludes.get(&source.id).into_iter().flatten() {
            rules.exclude_disk_path(pattern)?;
        }
        let discovered = discovery::build_plan(vec![source.clone()], &rules, &[], false)?;
        let mut counts = Counts {
            source_id: source.id.clone(),
            ..Default::default()
        };
        for mut problem in discovered.issues {
            if problem.status == "Excluded" {
                continue;
            }
            counts.errors += 1;
            problem.reason = format!("Unsigned EXE discovery: {}", problem.reason);
            plan.issues.push(problem);
        }
        let mut files: BTreeMap<_, _> = discovered
            .files
            .into_iter()
            .filter(|f| !f.app_exec_link)
            .map(|f| (f.relative_path.clone(), f))
            .collect();
        let mut existing = HashMap::new();
        for (index, f) in plan
            .files
            .iter()
            .enumerate()
            .filter(|(_, f)| f.source_id == source.id && f.stream.is_none() && !f.app_exec_link)
        {
            existing.insert(f.relative_path.clone(), index);
            // A live file may already be gone. Analyse the acquired bytes under
            // their original source name, even if the second walk missed it.
            if copies.contains_key(&(source.id.clone(), f.relative_path.clone()))
                && !files.contains_key(&f.relative_path)
            {
                let ids = rules.matching(&paths::relative_text(&f.relative_path)?, None);
                if !ids.is_empty() {
                    let mut item = f.clone();
                    item.artifacts = ids
                        .iter()
                        .map(|i| rules.catalog.artifacts[*i].id.clone())
                        .collect();
                    files.insert(item.relative_path.clone(), item);
                }
            }
        }
        let mut files: Vec<_> = files.into_values().collect();
        progress.set_message(format!("{}: checking signature catalogs", source.id));
        let catalogs = index_catalogs(&source, &files, copies, &mut counts, &mut plan.issues);
        let coverage = if counts.catalogs_indexed == 0 {
            "Unavailable"
        } else if counts.catalogs_unverified != 0 {
            "Partial"
        } else {
            "Indexed"
        };
        files.retain(|f| f.artifacts.iter().any(|a| a == ARTIFACT));
        progress.set_message(format!("{}: checking EXE signatures", source.id));
        let results: Vec<_> = pool.install(|| {
            files
                .into_par_iter()
                .map_init(HashMap::new, |cache, mut file| {
                    let copy = copies.get(&(source.id.clone(), file.relative_path.clone()));
                    let result = inspect(&source, &file, copy, cache, |reader, size| {
                        pe_signature::classify(reader, size, &catalogs)
                    });
                    progress.inc(1);
                    match result {
                        Ok((
                            Some(Classification::Candidate {
                                sha256,
                                machine,
                                clr_flags,
                                review,
                            }),
                            fp,
                            method,
                        )) => {
                            if copy.is_some_and(|c| c.sha256 != sha256) {
                                return Err(issue(
                                    &file,
                                    "Preserved binary changed before analysis",
                                ));
                            }
                            let row = Row {
                                computer: source.computer.clone(),
                                source_id: source.id.clone(),
                                relative_path: paths::relative_text(&file.relative_path)
                                    .map_err(|e| issue(&file, e))?,
                                size: fp.size,
                                sha256,
                                signature_status: if review {
                                    "SignatureReview"
                                } else {
                                    "UnsignedCandidate"
                                },
                                catalog_coverage: coverage,
                                machine: format!("0x{machine:04X}"),
                                is_managed: clr_flags.is_some(),
                                clr_flags: clr_flags.map(|v| format!("0x{v:08X}")),
                                method,
                                observation_id: String::new(),
                                already_planned: false,
                                collection_status: None,
                                relative_output_path: None,
                                acquired_sha256: None,
                                hash_matches_analysis: None,
                            };
                            file.before = Some(fp);
                            Ok(Outcome::Candidate(Box::new((file, row))))
                        }
                        Ok((Some(Classification::Dll), _, _)) => Ok(Outcome::Dll),
                        Ok((Some(Classification::Catalog(_)), _, _)) => Ok(Outcome::Catalog),
                        Ok((Some(Classification::Embedded(_)), _, _)) => Ok(Outcome::Embedded),
                        Ok((None, _, _)) => Ok(Outcome::NonPe),
                        Err(e) => Err(issue(&file, e)),
                    }
                })
                .collect()
        });
        counts.inspected = results.len() as u64;
        for result in results {
            match result {
                Ok(Outcome::Dll) => counts.skipped_dlls += 1,
                Ok(Outcome::Catalog) => counts.catalog_signed += 1,
                Ok(Outcome::Embedded) => counts.embedded += 1,
                Ok(Outcome::NonPe) => counts.non_pe += 1,
                Ok(Outcome::Candidate(item)) => {
                    let (file, mut row) = *item;
                    if row.signature_status == "SignatureReview" {
                        counts.signature_review += 1;
                    } else {
                        counts.unsigned_candidates += 1;
                    }
                    let index = existing.get(&file.relative_path).copied();
                    row.already_planned = index.is_some();
                    if let Some(id) = selected_file(plan, file, index, &row.sha256, &mut counts)? {
                        row.observation_id = id;
                    } else {
                        row.collection_status = Some("Excluded".into());
                    }
                    report.rows.push(row);
                }
                Err(error) => {
                    counts.errors += 1;
                    plan.issues.push(error);
                }
            }
        }
        let discovered = counts.unsigned_candidates + counts.signature_review;
        let status = if counts.errors > 0 {
            "Unknown"
        } else if discovered > 0 {
            "Planned"
        } else {
            "NotPresent"
        };
        plan.coverage.push(Coverage {
            source_id: source.id,
            artifact_id: ARTIFACT.into(),
            discovered,
            status: status.into(),
            reason: format!(
                "{} unsigned candidates, {} signatures requiring review, {} catalogs indexed, \
                 {} unverified, {} errors. Offline signature integrity only, signer trust not evaluated.",
                counts.unsigned_candidates, counts.signature_review, counts.catalogs_indexed,
                counts.catalogs_unverified, counts.errors
            ),
        });
        report.sources.push(counts);
    }
    progress.finish_and_clear();
    plan.unsigned_pe = Some(report);
    Ok(())
}

enum Outcome {
    Dll,
    Catalog,
    Embedded,
    NonPe,
    Candidate(Box<(PlannedFile, Row)>),
}
