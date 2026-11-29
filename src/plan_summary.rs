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

use console::Color;
use kumade::{catalog::Catalog, collect::human_bytes, entropy, model::Plan, ui, wizard::Estimate};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum RowGroup {
    Known(Reverse<u64>),
    Unknown,
    NoMatches,
    Excluded,
}

impl RowGroup {
    fn color(self) -> Color {
        match self {
            Self::Known(_) => ui::GREEN,
            Self::Unknown => Color::TrueColor(80, 160, 255),
            Self::NoMatches => Color::TrueColor(255, 165, 0),
            Self::Excluded => ui::RED,
        }
    }
}

fn size_summary(total: Estimate) -> (RowGroup, String) {
    let unit = if total.files == 1 {
        "file/stream"
    } else {
        "files/streams"
    };
    let count = format!("{} {unit}", ui::count(total.files));
    if total.files == 0 {
        return (RowGroup::NoMatches, "no matches".into());
    }
    if total.unknown == total.files {
        return (RowGroup::Unknown, format!("size unknown / {count}"));
    }
    let bytes = human_bytes(total.bytes);
    let summary = if total.unknown == 0 {
        format!("{bytes} / {count}")
    } else {
        format!(
            "{bytes} known / {count} / unknown sizes: {}",
            ui::count(total.unknown)
        )
    };
    (RowGroup::Known(Reverse(total.bytes)), summary)
}

fn print_rows(heading: &str, mut rows: Vec<(RowGroup, String)>) {
    // The group carries the exact byte count. The displayed name breaks ties.
    rows.sort_unstable();
    ui::field(heading, ui::count(rows.len() as u64));
    for (group, line) in rows {
        ui::colored_status(&line, group.color());
    }
}

pub fn print_lists(plan: &Plan, catalog: &Catalog, disabled: &[String]) -> anyhow::Result<()> {
    let mut sources = HashMap::<&str, Estimate>::new();
    let mut artifacts = HashMap::<&str, Estimate>::new();
    for file in &plan.files {
        let size = file.before.as_ref().map(|meta| meta.size);
        sources.entry(&file.source_id).or_default().add_file(size)?;
        for id in &file.artifacts {
            artifacts.entry(id).or_default().add_file(size)?;
        }
    }

    let mut source_rows = Vec::with_capacity(plan.sources.len());
    for source in &plan.sources {
        let mut kind = if let Some(snapshot) = &source.snapshot {
            format!("VSS {}", snapshot.created_utc)
        } else if source.live {
            "live".into()
        } else {
            "offline".into()
        };
        if source.metadata_only {
            kind.push_str(", NTFS metadata only");
        }
        let totals = sources.get(source.id.as_str()).copied().unwrap_or_default();
        let (group, sizes) = size_summary(totals);
        source_rows.push((
            group,
            format!(
                " - {} ( {sizes} ) | {} | {} | {kind}",
                source.id,
                source.computer,
                source.live_root().display()
            ),
        ));
    }
    print_rows("Sources", source_rows);

    let mut searched = HashSet::new();
    let mut incomplete = HashSet::new();
    for row in &plan.coverage {
        if !matches!(row.status.as_str(), "Excluded" | "NotSelected") {
            searched.insert(row.artifact_id.as_str());
        }
        if matches!(row.status.as_str(), "Unknown" | "Partial") {
            incomplete.insert(row.artifact_id.as_str());
        }
    }
    let extra_entropy = !catalog.artifacts.iter().any(|a| a.id == entropy::ARTIFACT);
    let mut artifact_rows =
        Vec::with_capacity(catalog.artifacts.len() + usize::from(extra_entropy));
    let families = catalog
        .artifacts
        .iter()
        .map(|a| (a.id.as_str(), a.name.as_str()))
        .chain(extra_entropy.then_some((entropy::ARTIFACT, "High-entropy binaries")));
    let metadata_only =
        !plan.sources.is_empty() && plan.sources.iter().all(|source| source.metadata_only);
    for (id, name) in families {
        let entropy_off = extra_entropy && id == entropy::ARTIFACT && plan.entropy_scan.is_none();
        let (group, mut summary) = if let Some(totals) = artifacts.get(id) {
            size_summary(*totals)
        } else if entropy_off {
            (RowGroup::Excluded, "excluded".into())
        } else if plan.sources.is_empty() {
            (RowGroup::NoMatches, "no sources".into())
        } else if !searched.contains(id) {
            (RowGroup::Excluded, "excluded".into())
        } else {
            (RowGroup::NoMatches, "no matches".into())
        };
        if incomplete.contains(id) {
            summary.push_str(", discovery incomplete");
        }
        let mut line = format!(" - {name} [{id}] ( {summary} )");
        if group == RowGroup::Excluded {
            let action = if entropy_off && metadata_only {
                "select a full volume source with -d or --source and enable -e or --high-entropy"
                    .to_owned()
            } else if entropy_off {
                "enable with -e or --high-entropy".to_owned()
            } else if metadata_only && !id.starts_with("windows.ntfs.") {
                "select a full volume source with -d or --source".to_owned()
            } else {
                let flag = match id {
                    "windows.hibernation" => Some("hibernation"),
                    "windows.swapfile" => Some("swapfile"),
                    "windows.crashdump" => Some("crash-dump"),
                    "windows.minidumps" => Some("minidumps"),
                    _ => None,
                };
                match flag {
                    Some(flag) if disabled.iter().any(|key| key == id) => {
                        format!("remove --no-{flag}; use --{flag} in a restricted selection")
                    }
                    Some(flag) => format!("enable with --{flag}"),
                    None => format!("enable with --artifact {id}"),
                }
            };
            line.push_str(&format!(" — {action}"));
        }
        artifact_rows.push((group, line));
    }
    print_rows("Artifacts", artifact_rows);
    if let Some(live) = &plan.live_acquisition {
        let mut actions = Vec::new();
        let swap_disabled = disabled.iter().any(|id| id == "windows.swapfile");
        let ram_on = "enable with -m or --memory";
        for (name, selected, enable) in [
            ("Physical RAM dump", plan.memory_requested, ram_on),
            (
                "Active pagefiles (pagefile.sys) alongside RAM",
                live.paired_pagefiles,
                if plan.memory_requested {
                    "remove --no-memory-pagefile or --no-pagefile"
                } else {
                    ram_on
                },
            ),
            (
                "Swapfile alongside RAM",
                live.paired_swapfile,
                if swap_disabled {
                    "use -m without --no-swapfile or --no-memory-swapfile"
                } else if plan.memory_requested {
                    "remove --no-memory-swapfile"
                } else {
                    ram_on
                },
            ),
            (
                "Live response inventory",
                live.live_info,
                if live.live_source {
                    "remove --no-live-info"
                } else {
                    "enabled by default"
                },
            ),
            (
                "YARA process scan",
                live.process_yara,
                "enable with -p or --scan-processes",
            ),
        ] {
            let (group, text) = if !selected {
                let source_hint = if !live.live_source {
                    " on a live Windows host without -d or --source"
                } else {
                    ""
                };
                (
                    RowGroup::Excluded,
                    format!("( excluded ) — {enable}{source_hint}"),
                )
            } else if !live.live_source {
                (RowGroup::Excluded, "( requested; unavailable on offline sources ) — use live Windows input without -d or --source".into())
            } else {
                (
                    RowGroup::Unknown,
                    "( selected; runs during collection )".into(),
                )
            };
            actions.push((group, format!(" - {name} {text}")));
        }
        print_rows("Live acquisitions", actions);
    }
    Ok(())
}

pub fn issue_counts(plan: &Plan) -> String {
    let mut total = ui::count(plan.issues.len() as u64).to_string();
    if !plan.issues.is_empty() {
        let mut by_status = BTreeMap::new();
        for issue in &plan.issues {
            *by_status.entry(&issue.status).or_insert(0_u64) += 1;
        }
        let groups: Vec<_> = by_status
            .into_iter()
            .map(|(status, n)| format!("{} {}", ui::count(n), status.to_lowercase()))
            .collect();
        total.push_str(&format!(" ({})", groups.join(", ")));
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_subtotals_sort_by_exact_bytes_before_unknown_and_empty_rows() {
        let estimate = |bytes, files, unknown| {
            size_summary(Estimate {
                bytes,
                files,
                unknown,
            })
        };
        let (large, mixed) = estimate(1_025, 3, 1);
        let (small, _) = estimate(1_024, 1, 0);
        let (zero, zero_label) = estimate(0, 1, 0);
        let (unknown, unknown_label) = estimate(0, 2, 2);
        let (empty, _) = estimate(0, 0, 0);
        assert!(
            large < small
                && small < zero
                && zero < unknown
                && unknown < empty
                && empty < RowGroup::Excluded
        );
        assert_eq!(mixed, "1.0 KiB known / 3 files/streams / unknown sizes: 1");
        assert_eq!(zero_label, "0 B / 1 file/stream");
        assert_eq!(unknown_label, "size unknown / 2 files/streams");
        assert_eq!(unknown.color(), Color::TrueColor(80, 160, 255));
    }
}
