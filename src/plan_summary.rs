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

use kumade::{catalog::Catalog, collect::human_bytes, entropy, model::Plan, ui, wizard::Estimate};
use std::collections::{BTreeMap, HashMap, HashSet};

fn label(total: Estimate) -> String {
    let unit = if total.files == 1 {
        "file/stream"
    } else {
        "files/streams"
    };
    let count = format!("{} {unit}", ui::count(total.files));
    match (total.files, total.unknown) {
        (0, _) => count,
        (_, 0) => format!("{count}, {}", human_bytes(total.bytes)),
        (n, u) if n == u => format!("{count}, size unknown"),
        (_, u) => format!(
            "{count}, {} known, unknown sizes: {}",
            human_bytes(total.bytes),
            ui::count(u)
        ),
    }
}

pub fn print_lists(plan: &Plan, catalog: &Catalog) -> anyhow::Result<()> {
    let mut sources = HashMap::<&str, Estimate>::new();
    let mut artifacts = HashMap::<&str, Estimate>::new();
    for file in &plan.files {
        let size = file.before.as_ref().map(|meta| meta.size);
        sources.entry(&file.source_id).or_default().add_file(size)?;
        for id in &file.artifacts {
            artifacts.entry(id).or_default().add_file(size)?;
        }
    }

    ui::field("Sources", ui::count(plan.sources.len() as u64));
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
        ui::status(&format!(
            " - {} ({} | {} | {kind} | {})",
            source.id,
            source.computer,
            source.live_root().display(),
            label(totals)
        ));
    }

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
    let extra_entropy =
        plan.entropy_scan.is_some() && !catalog.artifacts.iter().any(|a| a.id == entropy::ARTIFACT);
    ui::field(
        "Artifacts",
        ui::count(catalog.artifacts.len() as u64 + u64::from(extra_entropy)),
    );
    let families = catalog
        .artifacts
        .iter()
        .map(|a| (a.id.as_str(), a.name.as_str()))
        .chain(extra_entropy.then_some((entropy::ARTIFACT, "High-entropy binaries")));
    for (id, name) in families {
        let mut summary = if let Some(totals) = artifacts.get(id) {
            label(*totals)
        } else if plan.sources.is_empty() {
            "no sources".into()
        } else if !searched.contains(id) {
            "excluded".into()
        } else {
            "no matches".into()
        };
        if incomplete.contains(id) {
            summary.push_str(", discovery incomplete");
        }
        ui::status(&format!(" - {name} [{id}] ({summary})"));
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
