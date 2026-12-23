// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5
use super::{Format, Outcome, REPORT_FILES, Report};
use crate::{collect, model::Record};
use anyhow::Result;
use serde::Serialize;
use std::{
    collections::HashMap,
    fs::File,
    io::{BufWriter, Write},
    path::Path,
};

const FILE_FIELDS: &[&str] = &[
    "Computer",
    "SourceId",
    "FilePath",
    "Size",
    "SHA256",
    "Method",
    "Status",
    "Matches",
    "ElapsedMs",
    "Note",
];
const HIT_FIELDS: &[&str] = &[
    "Computer",
    "SourceId",
    "FilePath",
    "Size",
    "SHA256",
    "Method",
    "ScanStatus",
    "Rule",
    "Namespace",
    "Tags",
    "Metadata",
    "MatchLocations",
    "ObservationId",
    "CollectionStatus",
    "RelativeOutputPath",
    "AcquiredSHA256",
    "HashMatchesAnalysis",
    "Level",
    "Score",
    "Quality",
    "Signed",
    "OriginalFileName",
    "Publisher",
    "ImpHash",
    "SignerGroup",
    "SignatureEvidence",
];

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct Detection<'a> {
    computer: &'a str,
    source_id: &'a str,
    file_path: &'a str,
    size: Option<u64>,
    #[serde(rename = "SHA256")]
    sha256: &'a str,
    method: &'a str,
    scan_status: &'a str,
    rule: &'a str,
    namespace: &'a str,
    tags: &'a str,
    metadata: &'a str,
    match_locations: &'a str,
    observation_id: Option<&'a str>,
    collection_status: Option<&'a str>,
    relative_output_path: Option<&'a str>,
    #[serde(rename = "AcquiredSHA256")]
    acquired_sha256: Option<&'a str>,
    hash_matches_analysis: Option<bool>,
    level: &'static str,
    score: Option<u8>,
    quality: Option<i64>,
    signed: &'static str,
    original_file_name: &'a str,
    publisher: &'a str,
    imp_hash: &'a str,
    signer_group: &'static str,
    signature_evidence: &'static str,
}

enum Table {
    Csv(Box<csv::Writer<File>>),
    Jsonl(BufWriter<File>),
}

impl Table {
    fn create(file: File, format: Format, fields: &[&str]) -> Result<Self> {
        Ok(match format {
            Format::Csv => {
                let mut w = csv::WriterBuilder::new()
                    .has_headers(false)
                    .from_writer(file);
                w.write_record(fields)?;
                Self::Csv(Box::new(w))
            }
            Format::Jsonl => Self::Jsonl(BufWriter::new(file)),
        })
    }

    fn row(&mut self, row: &impl Serialize) -> Result<()> {
        match self {
            Self::Csv(w) => w.serialize(row)?,
            Self::Jsonl(w) => {
                serde_json::to_writer(&mut *w, row)?;
                w.write_all(b"\n")?;
            }
        }
        Ok(())
    }

    fn hits(&mut self, outcome: &Outcome, record: Option<&Record>) -> Result<()> {
        let file = &outcome.file;
        let acquired_sha256 = record.and_then(|r| r.sha256.as_deref());
        for hit in &outcome.hits {
            self.row(&Detection {
                computer: &file.computer,
                source_id: &file.source_id,
                file_path: &file.file_path,
                size: file.size,
                sha256: &file.sha256,
                method: &file.method,
                scan_status: file.status,
                rule: &hit.rule,
                namespace: &hit.namespace,
                tags: &hit.tags,
                metadata: &hit.metadata,
                match_locations: &hit.match_locations,
                observation_id: outcome.observation_id.as_deref(),
                collection_status: record
                    .map(|r| r.status.as_str())
                    .or_else(|| outcome.policy_excluded.then_some("Excluded")),
                relative_output_path: record.and_then(|r| r.relative_output_path.as_deref()),
                acquired_sha256,
                hash_matches_analysis: acquired_sha256.map(|hash| hash == file.sha256),
                level: hit.rating.level,
                score: hit.rating.score,
                quality: hit.rating.quality,
                signed: outcome.details.signature.signed,
                original_file_name: &outcome.details.original_file_name,
                publisher: &outcome.details.signature.signer,
                imp_hash: &outcome.details.imp_hash,
                signer_group: outcome.details.signature.group,
                signature_evidence: outcome.details.signature.evidence,
            })?;
        }
        Ok(())
    }

    fn finish(self) -> Result<()> {
        let file = match self {
            Self::Csv(w) => w.into_inner().map_err(|e| e.into_error())?,
            Self::Jsonl(w) => w.into_inner().map_err(|e| e.into_error())?,
        };
        file.sync_all()?;
        Ok(())
    }
}

pub(super) struct Tables {
    files: Table,
    hits: Table,
}
impl Tables {
    pub fn new(root: &Path, format: Format) -> Result<Self> {
        let extension = match format {
            Format::Csv => "csv",
            Format::Jsonl => "jsonl",
        };
        let create = |name, fields| {
            Table::create(
                File::create_new(root.join(format!("{name}.{extension}")))?,
                format,
                fields,
            )
        };
        Ok(Self {
            files: create("YaraFiles", FILE_FIELDS)?,
            hits: create("YaraDetections", HIT_FIELDS)?,
        })
    }
    pub fn write(&mut self, outcome: &Outcome) -> Result<()> {
        self.files.row(&outcome.file)?;
        self.hits.hits(outcome, None)
    }
    pub fn finish(self) -> Result<()> {
        self.files.finish()?;
        self.hits.finish()
    }
}
impl Report {
    // A single path can match many rules. Reserve space per detection, not
    // just per payload, before enlarging a VHDX or the E01 staging volume.
    #[cfg(any(test, windows))]
    pub(crate) fn metadata_reserve(&self) -> u64 {
        let mut bytes = 1024 * 1024_u64;
        for outcome in &self.matches {
            let file = &outcome.file;
            for hit in &outcome.hits {
                // Allow for CSV quoting, percent encoding in the output path,
                // two hashes, identifiers and the remaining fixed fields.
                let text = file.computer.len()
                    + outcome.details.signature.signer.len()
                    + outcome.details.original_file_name.len()
                    + outcome.details.imp_hash.len()
                    + file.source_id.len()
                    + hit.rule.len()
                    + hit.namespace.len()
                    + hit.tags.len()
                    + hit.metadata.len()
                    + hit.match_locations.len();
                bytes =
                    bytes.saturating_add(1024 + 2 * text as u64 + 6 * file.file_path.len() as u64);
            }
        }
        bytes
    }

    pub(crate) fn write_reports(
        &self,
        records: &[Record],
        mut create: impl FnMut(&str) -> Result<File>,
    ) -> Result<()> {
        let by_id: HashMap<_, _> = records.iter().map(|r| (&r.observation_id, r)).collect();
        let mut table = Table::create(create(REPORT_FILES[0])?, Format::Csv, HIT_FIELDS)?;
        for outcome in &self.matches {
            let record = outcome
                .observation_id
                .as_ref()
                .and_then(|id| by_id.get(id).copied());
            table.hits(outcome, record)?;
        }
        table.finish()?;
        collect::write_json(create(REPORT_FILES[1])?, self)
    }
}
