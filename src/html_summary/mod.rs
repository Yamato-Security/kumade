// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5

//! The report is an opt-in, local view of a completed run. It is never a member
//! of the evidence set. Keep only compressed metadata while a container is
//! finalized or a remote delivery is being confirmed.
mod alerts;
mod host;
mod inventory;

use crate::{
    catalog::Rules,
    collect, live_info,
    model::{FamilyCoverage, Issue, Plan, Record, Summary},
    paths, platform, reduction,
    yara_rules::forge,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use flate2::{Compression, write::GzEncoder};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
    sync::OnceLock,
};

/// Reject the former -H snapshot arguments and existing destinations, including
/// dangling symlinks. Resolve the parent without ever following the final name.
pub fn output_path(path: &Path) -> Result<PathBuf> {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .context("Expected an HTML filename")?;
    ensure!(
        path.extension()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("html") || s.eq_ignore_ascii_case("htm"))
            && !name.contains([':', '\\'])
            && !paths::is_windows_device_name(name),
        "Use -H or --html-summary with a new .html filename. For historical VSS snapshots use -s or --vss-snapshots"
    );
    let parent = paths::resolve_future(path.parent().context("Expected an HTML filename")?)?;
    let output = parent.join(name);
    match output.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(output),
        Ok(_) => anyhow::bail!("HTML summary already exists: {}", output.display()),
        Err(e) => Err(e)
            .with_context(|| format!("Checking HTML summary destination {}", output.display())),
    }
}

#[derive(Serialize)]
struct Delivery {
    destination: String,
    files: Option<u64>,
    bytes: u64,
}

/// Dedicated to one run. The container writers use clones of the same Options.
/// Capture failures are returned on publication, after evidence and receipts
/// have been safely committed, never in place of an acquisition failure.
#[derive(Default)]
pub struct Report {
    pub(crate) sigma: crate::sigma_scan::report::Collection,
    snapshot: OnceLock<Result<Snapshot>>,
    delivery: OnceLock<Delivery>,
}

impl Report {
    /// A report for a collection with `threads` acquisition workers.
    pub fn new(threads: usize) -> Self {
        Self {
            sigma: crate::sigma_scan::report::Collection::new(threads),
            ..Self::default()
        }
    }
}

/// A dataset excluded from the HTML report. Never include its row contents.
#[derive(Serialize)]
pub struct Omission {
    pub file: String,
    pub unverified: bool,
    pub reason: String,
}

struct Snapshot {
    context: Block,
    manifest: Vec<Block>,
    inventory: inventory::Inventory,
    used: Option<u64>,
}

struct Block(Vec<u8>);

impl Block {
    fn json(bytes: &[u8]) -> Result<Self> {
        let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
        gzip.write_all(bytes)?;
        Ok(Self(gzip.finish()?))
    }

    fn encode(data: &(impl Serialize + ?Sized)) -> Result<Self> {
        let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
        serde_json::to_writer(&mut gzip, data)?;
        Ok(Self(gzip.finish()?))
    }

    // The base64 alphabet cannot terminate the inert script element. The
    // identifier is generated here, never taken from evidence or catalog text.
    fn write(&self, out: &mut impl Write, id: &str) -> Result<()> {
        write!(out, r#"<script type="application/octet-stream" id="{id}">"#)?;
        let mut encoder = base64::write::EncoderWriter::new(&mut *out, &STANDARD);
        encoder.write_all(&self.0)?;
        let out = encoder.finish()?;
        writeln!(out, "</script>")?;
        Ok(())
    }
}

#[derive(Serialize)]
struct Observation<'a> {
    #[serde(flatten)]
    record: &'a Record,
    // A late scan can add another reason to a file after its journal row
    // was written. Preserve the original row and the final plan membership.
    matches: Option<&'a [String]>,
    relative: Option<String>,
}

#[derive(Serialize)]
struct ContextData<'a> {
    sources: Vec<Value>,
    issues: &'a [Issue],
    coverage: &'a [FamilyCoverage],
    providers: &'a [live_info::Entry],
    omissions: &'a [Omission],
    scans: Value,
    planned: usize,
    known: u64,
    unknown: u64,
    used: Option<u64>,
    memory: &'a Option<crate::model::LiveAcquisition>,
    policy: &'a Option<crate::selection::Policy>,
}

impl Snapshot {
    fn capture(
        root: &Path,
        plan: &Plan,
        records: &[Record],
        coverage: &[FamilyCoverage],
        providers: &[live_info::Entry],
        seals: &BTreeMap<String, String>,
        sigma: Result<Option<crate::sigma_scan::report::Summary>>,
    ) -> Result<Self> {
        let files: HashMap<_, _> = plan
            .files
            .iter()
            .map(|file| (file.id.as_str(), file))
            .collect();
        let mut manifest = Vec::new();
        for chunk in records.chunks(4096) {
            let rows: Vec<_> = chunk
                .iter()
                .map(|record| {
                    let file = files.get(record.observation_id.as_str());
                    Observation {
                        record,
                        matches: file.map(|f| f.artifacts.as_slice()),
                        relative: file.map(|f| {
                            paths::source_label(&f.relative_path)
                                .replace(std::path::MAIN_SEPARATOR, "/")
                        }),
                    }
                })
                .collect();
            manifest.push(Block::encode(&rows)?);
        }
        drop(files);
        let sources = plan
            .sources
            .iter()
            .map(|s| {
                json!({
                    "id":s.id, "computer":s.computer, "root":paths::source_label(s.live_root()),
                    "live":s.live, "image":s.image, "snapshot":s.snapshot,
                    "metadataOnly":s.metadata_only,
                    "host":host::offline(s, plan, records, root),
                })
            })
            .collect();
        let mut inventory = inventory::Inventory::capture(root, providers, seals);
        inventory.capture_alerts(
            root,
            seals,
            plan.file_scan.as_ref().map(|f| {
                (
                    f.detections,
                    forge::Source::from_rules(f.rule_source.as_ref()),
                )
            }),
            plan.persistence.as_ref().map(|p| p.findings),
        );
        let sigma = match sigma {
            Ok(Some(scan)) => {
                if let Some(data) = &scan.json {
                    inventory.alerts.push(("alerts-sigma", Block::json(data)?));
                }
                json!(scan)
            }
            Ok(None) => Value::Null,
            Err(error) => {
                let reason = error.to_string();
                inventory.omissions.push(Omission {
                    file: "Sigma analysis".into(),
                    unverified: error.is::<crate::sigma_scan::report::IntegrityError>(),
                    reason: reason.clone(),
                });
                json!({"status":"Unavailable","warning":reason})
            }
        };
        let scans = json!({
            "sigma":sigma,
            "persistence": plan.persistence.as_ref().map(|p| json!({
                "directory": alerts::hunter_links(),
                "computer":p.computer, "status":p.status, "alerts":p.alerts, "needsReview":p.needs_review,
                "inventory":p.inventory, "findings":p.findings,
                "added":p.selected_new, "error":p.error, "severity":p.by_severity,
            })),
            "unsigned":plan.unsigned_pe.as_ref().map(|u| json!({
                "candidates": u.candidates(), "review":u.sources.iter().map(|s|s.signature_review).sum::<u64>(),
                "added":u.sources.iter().map(|s|s.additional_files).sum::<u64>(),
                "errors":u.sources.iter().map(|s|s.errors).sum::<u64>(),
            })),
            "files":plan.file_scan.as_ref().map(|f| json!({
                "status":f.status, "matches":f.matched_files, "detections":f.detections,
                "added":f.selected_new, "scanned":f.scanned, "incomplete":f.incomplete, "error":f.error,
            })),
            "entropy":plan.entropy_scan.as_ref().map(|s|&s.counts),
            "process":inventory.process
        });
        let context = Block::encode(&ContextData {
            sources,
            issues: &plan.issues,
            coverage,
            providers,
            omissions: &inventory.omissions,
            scans,
            planned: plan.files.len(),
            known: plan.known_bytes,
            unknown: plan.unknown_sizes,
            used: plan.source_volume_used_bytes,
            memory: &plan.live_acquisition,
            policy: &plan.policy,
        })?;
        Ok(Self {
            context,
            manifest,
            inventory,
            used: plan.source_volume_used_bytes,
        })
    }
}

impl Report {
    pub(crate) fn capture(
        &self,
        root: &Path,
        plan: &Plan,
        records: &[Record],
        coverage: &[FamilyCoverage],
        live: Option<&live_info::Outcome>,
        seals: &BTreeMap<String, String>,
    ) {
        let providers = live.map_or(&[][..], |o| o.entries.as_slice());
        self.snapshot.get_or_init(|| {
            Snapshot::capture(
                root,
                plan,
                records,
                coverage,
                providers,
                seals,
                self.sigma.finish(plan, records),
            )
        });
    }

    /// Count the final delivered objects, never temporary staging files.
    pub fn saved(&self, destination: &str, files: Option<u64>, bytes: u64) {
        self.delivery.get_or_init(|| Delivery {
            destination: destination.to_owned(),
            files,
            bytes,
        });
    }

    /// Errors remain visible even if publishing the report also failed.
    pub fn omissions(&self) -> &[Omission] {
        match self.snapshot.get() {
            Some(Ok(snapshot)) => &snapshot.inventory.omissions,
            _ => &[],
        }
    }

    pub fn publish(
        &self,
        output: &Path,
        reserve: u64,
        summary: &Summary,
        rules: &Rules,
        selected: &[String],
        settings: &Value,
    ) -> Result<()> {
        let snapshot = self
            .snapshot
            .get()
            .context("Missing acquisition records")?
            .as_ref()
            .map_err(|e| anyhow::anyhow!("{e:#}"))?;
        let delivery = self.delivery.get().context("Missing delivery statistics")?;
        let mut scope = BTreeMap::new();
        for d in &rules.catalog.artifacts {
            scope.insert(
                d.id.as_str(),
                json!({
                  "selector": d.selector(), "os":crate::compatibility::requirement(&d.id),
                  "stage": crate::ordering::artifact_priority(&d.id)+1
                }),
            );
        }
        for (id, selector) in crate::selection::EXTRA {
            scope
                .entry(id)
                .or_insert_with(|| json!({"selector":selector}));
        }
        let head = Block::encode(&json!({
            "scope":scope,
            "summary":summary.without_case(), "delivery":delivery, "settings":settings,
            "reduction":reduction::description(snapshot.used,delivery.bytes),
            "catalog":rules.catalog.artifacts, "selected":selected,
            "categories":crate::wizard::ordered_categories(rules, |_| true),
            "builtin":rules.sha256 == crate::model::sha256(crate::catalog::DEFAULT_CATALOG.as_bytes()),
            "chunks":snapshot.manifest.len(),
        }))?;
        let mut blocks = vec![
            ("run".to_owned(), &head),
            ("context".to_owned(), &snapshot.context),
        ];
        blocks.extend(
            snapshot
                .manifest
                .iter()
                .enumerate()
                .map(|(i, b)| (format!("rows-{i}"), b)),
        );
        blocks.extend(
            snapshot
                .inventory
                .tables
                .iter()
                .map(|(i, b)| (format!("live-{i}"), b)),
        );
        blocks.extend(
            snapshot
                .inventory
                .alerts
                .iter()
                .map(|(i, b)| (i.to_string(), b)),
        );
        publish_document(output, reserve, &blocks)
    }
}

/// Use the same offline shell, CSP and permission checks for the independent
/// Sigma command without pretending a filesystem collection took place.
pub(crate) fn publish_sigma(
    output: &Path,
    started: &str,
    summary: &crate::sigma_scan::report::Summary,
) -> Result<()> {
    let head = Block::encode(
        &json!({"sigmaOnly":true,"summary":{"StartedUtc":started,"FinishedUtc":crate::model::utc_now(),"Version":env!("CARGO_PKG_VERSION")},"settings":[],"chunks":0}),
    )?;
    let context = Block::encode(&json!({"sources":[],"omissions":[],"scans":{"sigma":summary}}))?;
    let hits = summary.json.as_deref().map(Block::json).transpose()?;
    let mut blocks = vec![("run".to_owned(), &head), ("context".to_owned(), &context)];
    if let Some(data) = &hits {
        blocks.push(("alerts-sigma".to_owned(), data));
    }
    publish_document(output, 0, &blocks)
}

fn publish_document(output: &Path, reserve: u64, blocks: &[(String, &Block)]) -> Result<()> {
    let estimate = blocks.iter().fold(STATIC_BYTES as u64, |n, (_, part)| {
        n.saturating_add(128 + (part.0.len() as u64).div_ceil(3) * 4)
    });
    let parent = output.parent().context("Missing HTML summary directory")?;
    ensure!(
        output_path(output)? == output,
        "HTML summary directory changed during collection"
    );
    collect::check_destination_space(parent, estimate, reserve)?;
    fs::create_dir_all(parent)?;
    ensure!(
        platform::canonicalize(parent)? == parent,
        "HTML summary directory changed during collection"
    );
    let mut pending = tempfile::Builder::new()
        .prefix(".kumade-report-")
        .tempfile_in(parent)?;
    #[cfg(windows)]
    platform::protect_html_report(pending.path())?;
    {
        let mut out = BufWriter::new(pending.as_file_mut());
        let script = SCRIPT.replace("\r\n", "\n");
        let digest = STANDARD.encode(Sha256::digest(script.as_bytes()));
        write!(
            out,
            r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; base-uri 'none'; form-action 'none'; script-src 'sha256-{digest}'; style-src 'unsafe-inline'; img-src data:">
<meta name="referrer" content="no-referrer"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Kumade · Collection summary</title><style>{STYLE}</style></head>
<body>{PAGE}"#
        )?;
        for (id, block) in blocks {
            block.write(&mut out, id)?;
        }
        write!(out, "<script>{script}</script></body></html>")?;
        out.flush()?;
    }
    pending.as_file().sync_all()?;
    pending.persist_noclobber(output)?;
    Ok(())
}

const PAGE: &str = include_str!("report.html");
const STYLE: &str = concat!(include_str!("report.css"), "\n", include_str!("alerts.css"));
const SCRIPT: &str = concat!(
    "(async () => {\n'use strict';\n",
    include_str!("guide.js"),
    "\n",
    include_str!("ui.js"),
    "\n",
    include_str!("artifacts.js"),
    "\n",
    include_str!("live.js"),
    "\n",
    include_str!("sigma.js"),
    "\n",
    include_str!("alerts.js"),
    "\n",
    include_str!("report.js"),
    "\n})();"
);
const STATIC_BYTES: usize = PAGE.len() + STYLE.len() + SCRIPT.len() + 2048;
