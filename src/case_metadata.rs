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

//! Examiner-supplied details for a collection. Only the case ID can enter a
//! generated name, and only when the examiner explicitly requests it.

use crate::{paths, ui};
use anyhow::{Context, Result, ensure};
use clap::Args;
use serde::{Deserialize, Serialize};

pub(crate) const FIELD_BYTES: usize = 256;
pub(crate) const NOTE_BYTES: usize = 4096;
pub(crate) const MAX_NOTES: usize = 32;

#[derive(Args, Clone, Debug, Default)]
pub struct CaseOptions {
    #[command(flatten)]
    pub metadata: CaseMetadata,

    /// Append the case ID to generated local folder and archive names
    #[arg(help_heading = "Case Information", long, requires = "case_id", conflicts_with_all = ["sftp", "s3"])]
    pub case_in_name: bool,
}

#[derive(Args, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct CaseMetadata {
    /// Record the case identifier in the sealed collection
    #[arg(help_heading = "Case Information", long = "case", value_name = "ID")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub case_id: Option<String>,

    /// Record the examiner's name
    #[arg(help_heading = "Case Information", long, value_name = "NAME")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub examiner: Option<String>,

    /// Add a single-line case note (repeatable, in order)
    #[arg(help_heading = "Case Information", long = "note", value_name = "TEXT")]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl CaseOptions {
    pub fn run_name(&self, computer: &str, started_utc: &str) -> Result<String> {
        let mut name = paths::run_name(computer, started_utc)?;
        if self.case_in_name {
            let id = self
                .metadata
                .case_id
                .as_deref()
                .context("--case-in-name requires --case")?;
            name.push('_');
            name.push_str(&paths::encode_component(id));
            // Leave room for archive, encryption and split-volume suffixes.
            ensure!(
                name.len() <= 220,
                "Generated collection name exceeds 220 UTF-8 bytes. Shorten the case ID or omit --case-in-name"
            );
        }
        Ok(name)
    }
}

impl CaseMetadata {
    pub fn is_empty(&self) -> bool {
        self.case_id.is_none() && self.examiner.is_none() && self.notes.is_empty()
    }

    // Apply the same constraints to wizard answers, flags and untrusted records
    // before showing any of the supplied text on a verification console.
    pub fn validate(&self) -> Result<()> {
        if let Some(id) = &self.case_id {
            validate_text(id, "Case ID", FIELD_BYTES)?;
        }
        if let Some(examiner) = &self.examiner {
            validate_text(examiner, "Examiner", FIELD_BYTES)?;
        }
        ensure!(
            self.notes.len() <= MAX_NOTES,
            "Specify at most {MAX_NOTES} notes"
        );
        for note in &self.notes {
            validate_text(note, "Note", NOTE_BYTES)?;
        }
        Ok(())
    }

    pub(crate) fn check_run(&self, run: &Self) -> Result<()> {
        ensure!(
            self == run,
            "Case information differs between Run.json and Summary.json"
        );
        self.validate()
    }

    pub fn display(&self) {
        if let Some(id) = &self.case_id {
            ui::field("Case ID", id);
        }
        if let Some(examiner) = &self.examiner {
            ui::field("Examiner", examiner);
        }
        for note in &self.notes {
            ui::field("Note", note);
        }
    }
}

pub(crate) fn validate_text(value: &str, field: &str, limit: usize) -> Result<()> {
    ensure!(!value.trim().is_empty(), "{field} cannot be blank");
    ensure!(value.len() <= limit, "{field} exceeds {limit} UTF-8 bytes");
    ensure!(
        !value
            .chars()
            .any(|c| c.is_control()
                || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')),
        "{field} must be a single line without control characters"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_apply_to_utf8_bytes_and_ordered_notes() {
        let mut case = CaseMetadata {
            case_id: Some("A".repeat(FIELD_BYTES)),
            examiner: Some("名".repeat(FIELD_BYTES / 3)),
            notes: vec!["n".repeat(NOTE_BYTES); MAX_NOTES],
        };
        case.validate().unwrap();
        case.examiner.as_mut().unwrap().push('名');
        assert!(case.validate().is_err());
        case.examiner = None;
        case.notes.push("one too many".into());
        assert!(case.validate().is_err());
        case.notes.pop();
        case.notes[0].push('n');
        assert!(case.validate().is_err());
    }

    #[test]
    fn even_matching_records_cannot_inject_terminal_controls() {
        for note in [
            "\rAcquisition completeness: Complete",
            "\x1b[2J",
            "a\u{202e}b",
        ] {
            let case = CaseMetadata {
                notes: vec![note.into()],
                ..Default::default()
            };
            assert!(case.check_run(&case).is_err());
        }
    }
}
