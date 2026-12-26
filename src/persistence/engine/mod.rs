// Copyright (C) 2026 Shirofune Security Co., Ltd.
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

//! Offline persistence hunting over staged evidence, ported from Juntei's
//! `persistence-hunter`, which is adapted from Hexastrike's MIT-licensed
//! PyrsistenceSniper. See THIRD_PARTY_NOTICES/PyrsistenceSniper-LICENSE.txt.
//! Keep these files aligned with Juntei's `src/persistence_hunter/`.

pub mod checks;
mod com;
pub mod context;
pub mod custom;
pub mod file_checks;
pub(crate) mod hive;
pub mod profile;
pub mod resolver;
pub(crate) mod support;
pub mod timeline;

use serde::{Deserialize, Serialize};

/// Triage is distinct from the underlying profile match. Unrecognized entries
/// remain visible even when they do not carry an independent warning sign.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum Disposition {
    Alert,
    #[default]
    Review,
    Inventory,
}

/// A candidate persistence entry. This is evidence of configuration, not a
/// verdict that the configured program is malicious or has executed.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Finding {
    #[serde(rename = "Comp", alias = "Computer")]
    pub computer: String,
    #[serde(rename(serialize = "CheckID"), alias = "CheckID")]
    pub check_id: String,
    pub technique: String,
    #[serde(rename(serialize = "MitreID"), alias = "MitreID")]
    pub mitre_id: String,
    pub path: String,
    pub value: String,
    pub description: String,
    pub access_gained: String,
    pub severity: String,
    pub policy_reason: String,
    pub source_file: String,
    pub record_status: String,
    pub key_last_write: String,
    pub last_change: String,
    pub change_source: String,
    pub change_evidence: String,
    pub resolved_path: String,
    pub resolution_status: String,
    pub exists: Option<bool>,
    #[serde(rename(serialize = "SHA256"), alias = "SHA256")]
    pub sha256: String,
    pub signer: String,
    pub signer_status: String,
    #[serde(rename(serialize = "IsLOLBIN"), alias = "IsLOLBIN")]
    pub is_lolbin: Option<bool>,
    pub is_builtin: Option<bool>,
    #[serde(rename(serialize = "IsInOS-Directory"), alias = "IsInOS-Directory")]
    pub is_in_os_directory: Option<bool>,
    pub launcher: String,
    pub references: String,
    #[serde(default, rename = "TargetSourceId")]
    pub target_source_id: String,
    #[serde(default)]
    pub profile_severity: String,
    #[serde(default)]
    pub disposition: Disposition,
    #[serde(default)]
    pub triage_reason: String,
    #[serde(skip)]
    pub(crate) legacy_task_tree: bool,
    #[serde(skip)]
    pub(crate) aspnet_compiled: bool,
    #[serde(skip)]
    pub(crate) original_filename: Option<String>,
    #[serde(skip)]
    pub resolve_target: String,
    /// Kumade: the expanded Windows path the resolver looked up, with its drive when it
    /// names one, so the collector can find a referenced file on the right volume.
    #[serde(skip)]
    pub resolved_target: String,
    #[serde(skip)]
    pub time_evidence: Vec<TimeEvidence>,
}

#[derive(Clone, Debug)]
pub enum TimeEvidence {
    FileWrite {
        path: String,
        weak: bool,
    },
    EventLog {
        channel: String,
        event_ids: Vec<u64>,
        match_field: String,
        match_value: String,
    },
}

impl Finding {
    pub fn new(
        check_id: impl Into<String>,
        technique: impl Into<String>,
        mitre_id: impl Into<String>,
        path: impl Into<String>,
        value: impl Into<String>,
        access: impl Into<String>,
    ) -> Self {
        Self {
            check_id: check_id.into(),
            technique: technique.into(),
            mitre_id: mitre_id.into(),
            path: path.into(),
            value: value.into(),
            access_gained: access.into(),
            severity: "MEDIUM".into(),
            change_evidence: "NOT_RUN".into(),
            ..Default::default()
        }
    }
}

/// Each check reports its coverage, even when it produces no findings.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Coverage {
    #[serde(rename = "Comp", alias = "Computer")]
    pub computer: String,
    #[serde(rename(serialize = "CheckID"), alias = "CheckID")]
    pub check_id: String,
    pub status: String,
    pub detail: String,
    /// A partial check can mean an expected evidence gap or an actual read/parse
    /// error. Only the latter should make an otherwise good collection partial.
    #[serde(skip)]
    pub(crate) input_error: bool,
}

impl Coverage {
    pub fn new(
        check_id: impl Into<String>,
        status: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            computer: String::new(),
            check_id: check_id.into(),
            status: status.into(),
            detail: detail.into(),
            input_error: false,
        }
    }

    pub(crate) fn incomplete(&self) -> bool {
        self.status == "failed" || self.input_error
    }
}

#[derive(Default)]
pub struct Scan {
    pub findings: Vec<Finding>,
    pub coverage: Vec<Coverage>,
}
