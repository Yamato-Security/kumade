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

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const SCHEMA_VERSION: u32 = 1;
// Schema 1 readers compare this exact value in summaries and readback receipts.
pub(crate) const COMPLETE_STATE: &str = "CompleteWithinSelectedPrototypeScope";

pub fn utc_now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Source {
    pub id: String,
    pub root: PathBuf,
    pub computer: String,
    pub live: bool,
    pub raw_device: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<crate::disk_image::ImageVolume>,
    pub profile_roots: Vec<PathBuf>,
    #[serde(default)]
    pub excluded_profiles: Vec<String>,
    /// Explicit NTFS metadata-only scope (`windows.ntfs.*` only, no payload
    /// walk, no profile enumeration). Live discovery never sets it: every local
    /// volume keeps the catalog scope, because a relocated profile, `$Recycle.Bin`,
    /// IIS or SQL Server log on a data volume is evidence too.
    #[serde(default)]
    pub metadata_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<crate::vss::Snapshot>,
}

impl Source {
    /// Output may sit beside a read-only image, including in its parent directory.
    pub fn permits_output(&self, output: &std::path::Path) -> bool {
        self.live
            || (!output.starts_with(&self.root)
                && (self.image.is_some() || !self.root.starts_with(output)))
    }

    pub(crate) fn is_live_read(&self) -> bool {
        self.live && self.snapshot.is_none()
    }

    /// The live origin stays separate from the frozen read root.
    pub fn live_root(&self) -> &std::path::Path {
        self.snapshot
            .as_ref()
            .map_or(self.root.as_path(), |s| s.original_root.as_path())
    }
}

#[derive(Default, Debug)]
pub struct SourceDiscovery {
    pub sources: Vec<Source>,
    pub issues: Vec<Issue>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Fingerprint {
    pub size: u64,
    pub modified_ns: Option<String>,
    pub created_ns: Option<String>,
    pub accessed_ns: Option<String>,
    pub identity: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PlannedFile {
    pub id: String,
    pub source_id: String,
    pub source_path: PathBuf,
    pub relative_path: PathBuf,
    pub stream: Option<String>,
    pub artifacts: Vec<String>,
    pub before: Option<Fingerprint>,
    /// The unnamed object is a Windows app execution alias, saved as inert reparse data.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub app_exec_link: bool,
    /// Maximum payload this stream reserved in the applicable collection budgets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    /// Hash of content analyzed by an opt-in discovery filter; acquisition must agree.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "ExpectedSHA256"
    )]
    pub expected_sha256: Option<String>,
}

impl PlannedFile {
    pub(crate) fn analysis_name(&self) -> &'static str {
        if self
            .artifacts
            .iter()
            .any(|a| a == crate::yara_scan::files::ARTIFACT)
        {
            "file YARA"
        } else if self
            .artifacts
            .iter()
            .any(|a| a == crate::unsigned_pe::ARTIFACT)
        {
            "unsigned EXE"
        } else {
            "entropy"
        }
    }

    pub(crate) fn alias_output(&self) -> Option<PathBuf> {
        (self.app_exec_link && self.stream.is_none()).then(|| {
            PathBuf::from("ReparsePoints").join(format!(
                "{}.appexeclink.bin",
                crate::paths::encode_component(&self.id)
            ))
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Issue {
    pub source_id: String,
    pub path: String,
    pub status: String,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Coverage {
    pub source_id: String,
    pub artifact_id: String,
    pub discovered: u64,
    pub status: String,
    pub reason: String,
}

/// Requested live actions are separate from files discovered during a disk walk.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct LiveAcquisition {
    pub live_source: bool,
    /// Requested DumpIt output filename. Older plans do not record this choice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_output_file: Option<String>,
    pub paired_pagefiles: bool,
    pub paired_swapfile: bool,
    pub live_info: bool,
    pub process_yara: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct FamilyCoverage {
    pub source_id: String,
    pub artifact_id: String,
    pub planned: u64,
    pub acquired: u64,
    pub partial: u64,
    pub failed: u64,
    pub not_present: u64,
    pub status: String,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Plan {
    pub schema_version: u32,
    pub created_utc: String,
    pub catalog_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_volume_used_bytes: Option<u64>,
    pub sources: Vec<Source>,
    pub files: Vec<PlannedFile>,
    pub coverage: Vec<Coverage>,
    pub issues: Vec<Issue>,
    // Counted while the source-specific IIS patterns are available. The
    // original issues, not this report-only subtotal, belong in the plan.
    #[serde(skip)]
    pub(crate) iis_discovery_issues: usize,
    pub known_bytes: u64,
    pub unknown_sizes: u64,
    pub memory_requested: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<crate::selection::Policy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_acquisition: Option<LiveAcquisition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entropy_scan: Option<crate::entropy::Report>,
    #[serde(
        default,
        rename = "UnsignedPE",
        skip_serializing_if = "Option::is_none"
    )]
    pub unsigned_pe: Option<crate::unsigned_pe::Report>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_scan: Option<crate::yara_scan::files::Report>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistence: Option<crate::persistence::Report>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Record {
    pub schema_version: u32,
    pub observation_id: String,
    pub computer: String,
    pub source_id: String,
    pub source_path: String,
    pub stream_name: Option<String>,
    pub artifact_ids: String,
    pub relative_output_path: Option<String>,
    pub method: String,
    pub status: String,
    pub reason: String,
    pub started_utc: String,
    pub finished_utc: String,
    pub logical_size: Option<u64>,
    pub bytes_read: u64,
    #[serde(rename = "SHA-256")]
    pub sha256: Option<String>,
    pub verified: bool,
    pub changed_during_read: bool,
    pub created_utc: Option<String>,
    pub modified_utc: Option<String>,
    pub accessed_utc: Option<String>,
    pub source_file_id: Option<String>,
    #[serde(default)]
    pub source_read_retries: u8,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Summary {
    pub schema_version: u32,
    pub run_id: String,
    #[serde(flatten)]
    pub case_metadata: crate::case_metadata::CaseMetadata,
    pub version: String,
    pub started_utc: String,
    pub finished_utc: String,
    pub completeness: String,
    pub collected: u64,
    pub partial: u64,
    pub failed: u64,
    pub discovery_errors: u64,
    pub bytes_acquired: u64,
    pub catalog_sha256: String,
    #[serde(default)]
    pub retried_files: u64,
    #[serde(default)]
    pub collected_after_retry: u64,
    #[serde(default)]
    pub file_error_groups: Vec<FileErrorGroup>,
    #[serde(default)]
    pub metadata_errors: u64,
    #[serde(default)]
    pub live_info_failed_providers: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_scan_status: Option<String>,
}

impl Summary {
    /// Avoid copying investigator notes into the unsealed HTML or E01 sidecar.
    pub(crate) fn without_case(&self) -> Self {
        Self {
            case_metadata: Default::default(),
            ..self.clone()
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct FileErrorGroup {
    pub reason: String,
    pub count: u64,
    pub example: String,
}

pub fn sha256(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(data))
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 15) as usize] as char);
    }
    out
}
