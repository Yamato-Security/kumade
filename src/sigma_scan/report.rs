// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5

//! Optional Sigma view for collect -H and sigma-scan -H. The acquisition
//! observer sees only the bytes accepted by the destination writer. It never
//! reopens a live file, stages a log, or changes the result of a copy.
use super::*;
use crate::model::{Plan, Record, hex};
use rayon::prelude::*;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Mutex, OnceLock, mpsc},
};

pub(super) const MAX_BYTES: usize = 64 * 1024 * 1024;
const MAX_ROWS: usize = 100_000;

#[derive(Debug)]
pub(crate) struct IntegrityError;

impl std::fmt::Display for IntegrityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IIS observation digest did not match the manifest")
    }
}
impl std::error::Error for IntegrityError {}

// A local multi-document file can have repeated titles and no IDs. Use
// the load order (detections, then correlations) only inside this report.
// Reserve '@' so a custom ID cannot collide with a generated key.
fn rule_key(id: Option<&str>, index: usize) -> String {
    match id {
        Some(id) if !id.is_empty() && !id.starts_with('@') => id.to_owned(),
        _ => format!("@{index}"),
    }
}

/// Limit the JSON that a browser has to expand, independently of the normal
/// on-disk tables. Do not report "no matches" for an unavailable table.
#[derive(Default)]
pub(super) struct Rows {
    json: Vec<u8>,
    count: usize,
    matched: HashSet<String>,
    limited: bool,
}

impl Rows {
    pub(super) fn push(&mut self, mut row: Map<String, Value>, index: usize) -> Result<()> {
        self.count += 1;
        if self.limited {
            return Ok(());
        }
        let id = row.get("RuleID").and_then(Value::as_str);
        let key = rule_key(id, index);
        if Some(key.as_str()) != id {
            row.insert("ReportRuleKey".into(), json!(key));
        }
        let data = serde_json::to_vec(&row)?;
        if self.count > MAX_ROWS || self.json.len() + data.len() + 2 > MAX_BYTES {
            self.limited = true;
            self.json.clear();
            return Ok(());
        }
        self.json.push(if self.count == 1 { b'[' } else { b',' });
        self.json.extend(data);
        self.matched.insert(key);
        Ok(())
    }
}

#[derive(Serialize)]
pub(crate) struct Summary {
    pub status: &'static str,
    pub logs: u64,
    pub requests: u64,
    #[serde(rename = "httpErrors")]
    pub http_errors: u64,
    malformed: u64,
    unreadable: u64,
    unsupported: u64,
    issues: usize,
    rules: usize,
    detections: usize,
    directory: BTreeMap<String, Value>,
    warning: Option<String>,
    #[serde(rename = "correlationWarning", skip_serializing_if = "Option::is_none")]
    pub(super) correlation_warning: Option<String>,
    #[serde(skip)]
    pub json: Option<Vec<u8>>,
}

// Most upstream pointers already identify a single file. Resolve the three
// directory-only citations at their original revision, never at a moving HEAD.
fn upstream(source: &str, path: &str) -> String {
    let Some((repo, tail)) = source.split_once("/tree/") else {
        return source.into();
    };
    let name = path.rsplit('/').next().unwrap_or_default();
    let file = match repo {
        "https://github.com/SigmaHQ/sigma" => format!("{tail}/{name}"),
        "https://github.com/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit" => {
            format!("{tail}/detections/siem-edr/sigma-nemesiis-exploit.yml")
        }
        "https://github.com/uniqu3-us3r/Detections" => {
            format!("{tail}/Vulnerabilities/CVE-2026-142748%20(NemesIIS)/{name}")
        }
        _ => return source.into(),
    };
    format!("{repo}/blob/{file}")
}

impl Summary {
    pub(super) fn new(t: &Totals, rules: &sigma::RuleSet, issues: usize, mut rows: Rows) -> Self {
        let mut directory = BTreeMap::new();
        let mut describe = |id: &Option<String>,
                            source: &str,
                            index: usize,
                            description: &Option<String>,
                            references: &Option<Vec<String>>,
                            correlation: bool| {
            let key = rule_key(id.as_deref(), index);
            if rows.limited || !rows.matched.contains(&key) {
                return;
            }
            let path = id.as_ref().and_then(|id| rules.bundled_paths.get(id));
            directory.insert(key, json!({
                "url":path.map(|path|format!("https://github.com/Yamato-Security/iis-sigma-rules/blob/v{}/{path}",iis_sigma_rules::VERSION)),
                "original":path.map(|path|upstream(source,path)),
                "description":description, "references":references, "correlation":correlation,
            }));
        };
        let bases = rules.detections();
        let n = bases.len();
        for (i, (r, d)) in bases.into_iter().enumerate() {
            describe(&r.id, &d.source, i, &r.description, &r.references, false);
        }
        for (i, c) in rules.correlations.iter().enumerate() {
            let r = &c.rule;
            describe(&r.id, &c.source, n + i, &r.description, &r.references, true);
        }
        if rows.json.is_empty() {
            rows.json.push(b'[');
        }
        rows.json.push(b']');
        Self {
            status: if rows.limited {
                "Unavailable"
            } else if t.read_errors > 0 || issues > 0 || t.rejected > 0 || t.unsupported > 0 {
                "Partial"
            } else if t.web_logs == 0 {
                "Not run"
            } else {
                "Success"
            },
            logs: t.web_logs,
            requests: t.requests,
            http_errors: t.http_errors,
            malformed: t.rejected,
            unreadable: t.read_errors,
            unsupported: t.unsupported,
            issues,
            rules: rules.len(),
            detections: rows.count,
            directory,
            correlation_warning: None,
            warning: rows.limited.then(|| {
                "Sigma hit table exceeded the HTML limit. Use sigma-scan CSV or JSONL for all matches.".into()
            }),
            json: (!rows.limited).then_some(rows.json),
        }
    }
}

// Only requests that match at least one rule need to survive until the
// collection manifest is finalized. This includes correlation-only inputs.
// Store the original fields, including nulls, and never treat a URI as a path.
type Request = (Map<String, Value>, String, u64, bool, Vec<usize>);
struct Captured {
    hash: String,
    stats: w3c::Stats,
    web: bool,
    matches: Vec<Vec<u8>>,
}

#[derive(Default)]
pub(crate) struct Collection {
    rules: OnceLock<Result<Arc<sigma::RuleSet>>>,
    workers: OnceLock<Option<rayon::ThreadPool>>,
    files: Mutex<HashMap<String, Result<Captured>>>,
    budget: Mutex<Budget>,
    /// Maximum matching workers shared by all simultaneous copies.
    threads: usize,
}

// A long URI can expand into several fields when converted to a Sigma event.
// Limit both rows and bytes *before* matching, even when none of them match.
const MATCH_BATCH: usize = 2048;
const BATCH_BYTES: usize = 1024 * 1024;
const ALL_BATCH_BYTES: usize = 8 * BATCH_BYTES;

struct Parsed {
    fields: Map<String, Value>,
    raw: String,
    line: u64,
    ansi_c1: bool,
}

fn match_rows(rules: &sigma::RuleSet, rows: Vec<Parsed>, parallel: bool) -> Result<Vec<Vec<u8>>> {
    let detections = rules.detections();
    let check = |p: Parsed| {
        // Generate expanded and decoded fields only on the worker.
        let r = w3c::Record {
            fields: p.fields,
            raw: &p.raw,
            line: p.line,
            ansi_c1: p.ansi_c1,
        };
        let ids = matching(&detections, &r.event());
        (!ids.is_empty()).then(|| {
            serde_json::to_vec(&(&r.fields, r.raw, r.line, r.ansi_c1, ids)).map_err(Into::into)
        })
    };
    if parallel {
        rows.into_par_iter().filter_map(check).collect()
    } else {
        rows.into_iter().filter_map(check).collect()
    }
}

#[derive(Default)]
struct Budget {
    requests: usize,
    bytes: usize,
}

impl Budget {
    fn reserve(&mut self, size: usize) -> Result<()> {
        ensure!(
            self.requests < MAX_ROWS && size <= MAX_BYTES - self.bytes,
            "Sigma candidate limit reached. Run sigma-scan on the saved logs."
        );
        self.requests += 1;
        self.bytes += size;
        Ok(())
    }
    fn release(&mut self, matches: &[Vec<u8>]) {
        self.requests -= matches.len();
        self.bytes -= matches.iter().map(Vec::len).sum::<usize>();
    }
}

fn candidate(file: &PlannedFile) -> bool {
    file.stream.is_none()
        && file.relative_path.file_name().is_some_and(has_log_suffix)
        && file.artifacts.iter().any(|id| id == IIS_FAMILY)
        && !in_non_web_folder(&file.relative_path)
}

impl Collection {
    pub(crate) fn new(threads: usize) -> Self {
        Self {
            threads,
            ..Self::default()
        }
    }

    fn batch_limit(&self) -> usize {
        BATCH_BYTES.min(ALL_BATCH_BYTES / self.threads.max(1))
    }

    fn workers(&self) -> Option<&rayon::ThreadPool> {
        self.workers
            .get_or_init(|| {
                if self.threads <= 1 {
                    return None;
                }
                // Resource pressure must never turn an optional report into a
                // failed acquisition. Fall back to the existing copy workers.
                rayon::ThreadPoolBuilder::new()
                    .num_threads(self.threads)
                    .thread_name(|i| format!("kumade-sigma-{i}"))
                    .build()
                    .ok()
            })
            .as_ref()
    }

    fn match_batch(
        &self,
        rules: &Arc<sigma::RuleSet>,
        batch: &mut Vec<Parsed>,
        matches: &mut Vec<Vec<u8>>,
    ) -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let rows = std::mem::take(batch);
        // A single request cannot benefit from parallel matching.
        let pool = if rows.len() > 1 { self.workers() } else { None };
        let parallel = pool.is_some();
        let rules = Arc::clone(rules);
        let work = move || {
            // A failure in the optional matcher must not abort the copy, even
            // on a detached worker where an uncaught panic terminates Rayon.
            catch_unwind(AssertUnwindSafe(|| match_rows(&rules, rows, parallel)))
                .map_err(|_| anyhow::anyhow!("Sigma matching failed"))?
        };
        let hits = if let Some(pool) = pool {
            // A copying worker may hold the ZIP writer lock. pool.install()
            // would let it run another copy while waiting, reentering that lock.
            // Block on a channel instead.
            let (tx, rx) = mpsc::sync_channel(1);
            pool.spawn(move || {
                let _ = tx.send(work());
            });
            rx.recv().context("Sigma worker stopped")??
        } else {
            work()?
        };
        let mut budget = self.budget.lock().unwrap_or_else(|e| e.into_inner());
        for data in hits {
            budget.reserve(data.len())?;
            matches.push(data);
        }
        Ok(())
    }

    fn rules(&self) -> Result<&Arc<sigma::RuleSet>> {
        self.rules
            .get_or_init(|| sigma::load(None).map(Arc::new))
            .as_ref()
            .map_err(|e| anyhow::anyhow!("{e:#}"))
    }

    fn capture<T>(
        &self,
        item: &PlannedFile,
        copy: impl FnOnce(&mut dyn Write) -> Result<T>,
    ) -> Result<T> {
        let Ok(rules) = self.rules() else {
            return copy(&mut io::sink());
        };
        // A delivery retry replaces the earlier attempt, including its budget.
        if let Some(Ok(previous)) = self
            .files
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&item.id)
        {
            self.budget
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .release(&previous.matches);
        }
        let mut stats = w3c::Stats::default();
        let mut matches = Vec::new();
        let mut parser = w3c::Parser::new(
            encoding_rs::WINDOWS_1252,
            site(&item.relative_path).is_some(),
        );
        let mut batch = Vec::new();
        let mut bytes = 0;
        let limit = self.batch_limit();
        let mut lines = w3c::Lines::new(|line, valid| {
            parser.line(line, valid, &mut stats, &mut |r| {
                // Include the copied header names as well as the field values.
                // A single large line is permitted, but always matched alone.
                let size = r.raw.len()
                    + r.fields
                        .iter()
                        .map(|(k, v)| {
                            k.len()
                                + v.as_str().map_or(0, str::len)
                                + std::mem::size_of::<(String, Value)>()
                        })
                        .sum::<usize>();
                if bytes + size > limit && !batch.is_empty() {
                    self.match_batch(rules, &mut batch, &mut matches)?;
                    bytes = 0;
                }
                batch.push(Parsed {
                    fields: r.fields,
                    raw: r.raw.to_owned(),
                    line: r.line,
                    ansi_c1: r.ansi_c1,
                });
                bytes += size;
                if batch.len() == MATCH_BATCH || bytes >= limit {
                    self.match_batch(rules, &mut batch, &mut matches)?;
                    bytes = 0;
                }
                Ok(())
            })
        });
        if !is_log_path(&item.relative_path) {
            lines.require_field_header(SNIFF_BYTES);
        }
        let mut observed = Observer {
            lines: &mut lines,
            hash: Sha256::new(),
            stopped: false,
        };
        let result = copy(&mut observed);
        let hash = hex(&observed.hash.finalize());
        let mut finished = lines.finish(result.is_ok());
        // Match the requests that did not fill a batch, unless the scan already failed.
        if finished
            .as_ref()
            .err()
            .is_none_or(|e| e.is::<UnsupportedFormat>())
            && let Err(e) = self.match_batch(rules, &mut batch, &mut matches)
        {
            finished = Err(e);
        }
        let web = parser.is_web_log();
        let saved = match finished {
            Err(e) if !e.is::<UnsupportedFormat>() => {
                self.budget
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .release(&matches);
                Err(e)
            }
            _ => Ok(Captured {
                hash,
                stats,
                web,
                matches,
            }),
        };
        self.files
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(item.id.clone(), saved);
        result
    }

    pub(crate) fn finish(&self, plan: &Plan, records: &[Record]) -> Result<Option<Summary>> {
        let mut logs = plan.files.iter().filter(|p| candidate(p)).peekable();
        if logs.peek().is_none() && plan.iis_discovery_issues == 0 {
            return Ok(None);
        }
        let rules = self.rules()?;
        let mut saved = std::mem::take(&mut *self.files.lock().unwrap_or_else(|e| e.into_inner()));
        let manifest: HashMap<_, _> = records.iter().map(|r| (&r.observation_id, r)).collect();
        let mut scan = Scan {
            rules,
            detections: rules.detections(),
            alerts: Table {
                columns: ALERT_COLUMNS,
                writer: Writer::Report,
                report: Some(Rows::default()),
            },
            hits: BTreeMap::new(),
            excluded: sigma::HttpErrorExclusions::default(),
            kept: Vec::new(),
            kept_rows: kept_rows::KeptRows::in_memory(),
        };
        let mut t = Totals::default();
        for item in logs {
            let Some(record) = manifest
                .get(&item.id)
                .filter(|r| matches!(r.status.as_str(), "Acquired" | "Transferred"))
            else {
                t.read_errors += 1;
                continue;
            };
            let capture = saved
                .remove(&item.id)
                .context("Missing captured IIS data")??;
            ensure!(
                record.sha256.as_deref() == Some(&capture.hash),
                IntegrityError
            );
            if !capture.web {
                if is_log_path(&item.relative_path) && capture.stats.non_web == 0 {
                    t.unsupported += 1;
                }
                continue;
            }
            t.web_logs += 1;
            t.requests += capture.stats.requests;
            t.http_errors += capture.stats.http_errors;
            t.rejected += capture.stats.rejected;
            let source = plan
                .sources
                .iter()
                .find(|s| s.id == item.source_id)
                .context("IIS observation has no source")?;
            let log = Candidate {
                display: record.source_path.clone(),
                scope: Path::new(&item.source_id).join(&item.relative_path),
                computer: (!source.computer.is_empty() && source.computer != OFFLINE_COMPUTER)
                    .then(|| source.computer.clone()),
                location: Location::Collected {
                    observation: item.id.clone(),
                    snapshot: source.snapshot.as_ref().map(|s| s.snapshot_id.clone()),
                },
            };
            for bytes in capture.matches {
                let (fields, raw, line, ansi_c1, hits): Request = serde_json::from_slice(&bytes)?;
                let row = w3c::Record {
                    fields,
                    raw: &raw,
                    line,
                    ansi_c1,
                };
                let event = row.event();
                scan.matches(row, &log, event, &hits)?;
            }
        }
        scan.correlations()?;
        Ok(Some(Summary::new(
            &t,
            rules,
            plan.iis_discovery_issues,
            scan.alerts.report.context("Missing Sigma results")?,
        )))
    }
}

struct Observer<'a> {
    lines: &'a mut dyn Write,
    hash: Sha256,
    stopped: bool,
}

impl Write for Observer<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.hash.update(bytes);
        if !self.stopped && self.lines.write_all(bytes).is_err() {
            self.stopped = true;
        }
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Feed acquisition bytes to the parser only after a successful write. Errors
/// from the optional report never fail a disk write, ZIP, SFTP or S3 transfer.
struct Tee<'a, W> {
    output: &'a mut W,
    scan: &'a mut dyn Write,
}
impl<W: Write> Write for Tee<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.output.write(buf)?;
        let _ = self.scan.write_all(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn copy<W: Write>(
    report: Option<&crate::html_summary::Report>,
    source: &Source,
    item: &PlannedFile,
    raw_cache: &mut HashMap<PathBuf, RawVolume>,
    capture_identity: bool,
    record: &mut Record,
    writer: &mut W,
    mut attributes: impl FnMut(u32, &mut W) -> Result<()>,
) -> Result<(crate::model::Fingerprint, crate::model::Fingerprint)> {
    if let Some(report) = report.filter(|_| candidate(item)) {
        report.sigma.capture(item, |scan| {
            let mut tee = Tee {
                output: writer,
                scan,
            };
            collect::copy_source(
                source,
                item,
                raw_cache,
                capture_identity,
                record,
                &mut tee,
                |a, w| attributes(a, w.output),
            )
        })
    } else {
        collect::copy_source(
            source,
            item,
            raw_cache,
            capture_identity,
            record,
            writer,
            attributes,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{catalog, model::sha256};

    const WEB: &[u8] = b"#Fields: date time c-ip cs-method cs-uri-stem sc-status\n2026-12-25 01:02:03 192.0.2.4 GET /.git/config 200\n";

    fn fixture() -> (Plan, Record) {
        let root = tempfile::tempdir().unwrap();
        let log = root.path().join("inetpub/logs/LogFiles/W3SVC1/u_ex01.log");
        std::fs::create_dir_all(log.parent().unwrap()).unwrap();
        std::fs::write(&log, WEB).unwrap();
        let rules = catalog::Rules::load(catalog::DEFAULT_CATALOG).unwrap();
        let source = discovery::directory_source(root.path(), "C", "WEB01").unwrap();
        let plan =
            discovery::build_plan(vec![source], &rules, &[IIS_FAMILY.into()], false).unwrap();
        let mut record = crate::pagefile::failure("WEB01", String::new());
        record.observation_id = plan.files[0].id.clone();
        record.source_path = log.display().to_string();
        record.sha256 = Some(sha256(WEB));
        record.status = "Transferred".into();
        (plan, record)
    }

    #[test]
    fn report_correlates_only_final_verified_bytes_without_reopening_source() {
        // The fixture directory no longer exists. A retry must not duplicate a hit.
        let (plan, mut record) = fixture();
        let c = Collection::new(4);
        for _ in 0..2 {
            c.capture(&plan.files[0], |w| {
                for bytes in WEB.chunks(5) {
                    w.write_all(bytes)?;
                }
                Ok(())
            })
            .unwrap();
        }
        assert!(c.workers.get().is_none());
        assert_eq!(c.budget.lock().unwrap().requests, 1);
        let result = c
            .finish(&plan, std::slice::from_ref(&record))
            .unwrap()
            .unwrap();
        assert_eq!((result.requests, result.logs), (1, 1));
        assert!(result.detections > 0);
        let c = Collection::default();
        c.capture(&plan.files[0], |w| Ok(w.write_all(WEB)?))
            .unwrap();
        record.sha256 = Some(sha256(b"different bytes"));
        let error = c
            .finish(&plan, std::slice::from_ref(&record))
            .err()
            .unwrap();
        assert!(error.is::<IntegrityError>());
        record.status = "Partial".into();
        let partial = Collection::default()
            .finish(&plan, &[record])
            .unwrap()
            .unwrap();
        assert_eq!(partial.status, "Partial");
        assert_eq!((partial.detections, partial.unreadable), (0, 1));
    }

    #[test]
    fn concurrent_logs_share_match_workers_and_keep_order_on_fallback() {
        let (plan, _) = fixture();
        let header = "#Fields: cs-method cs-uri-stem sc-status\n";
        let mut data = String::from(header);
        // A full row batch, followed by a partial batch without a final newline.
        for i in 0..=MATCH_BATCH {
            data.push_str(if i == 0 || (MATCH_BATCH - 2..MATCH_BATCH).contains(&i) {
                "GET /.git/config 200\n"
            } else if i == MATCH_BATCH {
                "GET /.git/config 200"
            } else {
                "GET /home 200\n"
            });
        }
        let run = |report: &Collection| {
            std::thread::scope(|scope| {
                for id in ["one", "two", "three"] {
                    let mut item = plan.files[0].clone();
                    item.id = id.into();
                    let bytes = data.as_bytes();
                    scope.spawn(move || {
                        report
                            .capture(&item, |out| Ok(out.write_all(bytes)?))
                            .unwrap()
                    });
                }
            });
            let files = report.files.lock().unwrap();
            assert_eq!(files.len(), 3);
            for file in files.values() {
                let capture = file.as_ref().unwrap();
                assert_eq!(capture.stats.requests, MATCH_BATCH as u64 + 1);
                let lines: Vec<_> = capture
                    .matches
                    .iter()
                    .map(|row| serde_json::from_slice::<Request>(row).unwrap().2)
                    .collect();
                let end = MATCH_BATCH as u64;
                assert_eq!(lines, [2, end, end + 1, end + 2]);
            }
        };
        let parallel = Collection::new(2);
        run(&parallel);
        assert_eq!(
            parallel
                .workers
                .get()
                .and_then(Option::as_ref)
                .unwrap()
                .current_num_threads(),
            2
        );
        let fallback = Collection::new(2);
        // Simulate the cached result of a rejected thread creation.
        fallback.workers.set(None).unwrap();
        run(&fallback);
        assert!(fallback.workers().is_none());
    }

    #[test]
    fn large_requests_flush_by_bytes_before_the_row_limit() {
        let (plan, _) = fixture();
        let report = Collection::new(1);
        let big = format!("GET /{} 200\n", "x".repeat(BATCH_BYTES / 3));
        report
            .capture(&plan.files[0], |out| {
                out.write_all(b"#Fields: cs-method cs-uri-stem sc-status\nGET /.git/config 200\n")?;
                out.write_all(big.as_bytes())?;
                out.write_all(big.as_bytes())?;
                // Still inside the copy, well below 2,048 lines and before EOF.
                assert_eq!(report.budget.lock().unwrap().requests, 1);
                Ok(())
            })
            .unwrap();
        assert_eq!(report.budget.lock().unwrap().requests, 1);
    }

    #[test]
    fn exhausted_report_budget_does_not_fail_the_copy_or_return_clean_results() {
        let (plan, record) = fixture();
        let c = Collection::default();
        c.budget.lock().unwrap().bytes = MAX_BYTES;
        let mut delivered = Vec::new();
        c.capture(&plan.files[0], |scan| {
            let mut tee = Tee {
                output: &mut delivered,
                scan,
            };
            tee.write_all(WEB)?;
            tee.flush()?;
            Ok(())
        })
        .unwrap();
        assert_eq!(delivered, WEB);
        assert!(
            c.finish(&plan, &[record])
                .err()
                .unwrap()
                .to_string()
                .contains("limit")
        );
        let mut rows = Rows {
            count: MAX_ROWS,
            ..Rows::default()
        };
        rows.push(Map::new(), 0).unwrap();
        let s = Summary::new(&Totals::default(), c.rules().unwrap(), 0, rows);
        assert_eq!(s.status, "Unavailable");
        assert_eq!(s.detections, MAX_ROWS + 1);
        assert!(s.json.is_none() && s.warning.is_some());
    }

    #[test]
    fn every_bundled_detection_has_a_yaml_file_and_a_specific_original_source() {
        let rules = sigma::load(None).unwrap();
        let rows = Rows {
            matched: rules.bundled_paths.keys().cloned().collect(),
            ..Rows::default()
        };
        let s = Summary::new(&Totals::default(), &rules, 0, rows);
        assert_eq!(s.directory.len(), rules.len());
        for (id, metadata) in &s.directory {
            let url = metadata["url"].as_str().unwrap();
            let original = metadata["original"].as_str().unwrap();
            assert!(url.ends_with(rules.bundled_paths[id]));
            assert!(
                original.starts_with("https://github.com/") && original.contains("/blob/"),
                "{original}"
            );
        }
    }
}
