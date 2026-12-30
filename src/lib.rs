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

//! Acquisition planning, bounded copying and evidence verification.
#[cfg(any(windows, test))]
mod app_exec_link;
#[cfg(any(windows, test))]
mod boot_store;
pub mod case_metadata;
pub mod catalog;
pub mod collect;
pub mod collection_groups;
pub mod compatibility;
mod configured_paths;
pub mod discovery;
pub mod disk_image;
pub mod e01;
pub mod entropy;
pub mod forensic_copy;
pub mod html_summary;
pub mod iis;
pub mod live_info;
pub mod metadata;
pub mod model;
mod ntds;
pub mod paths;
mod pe_signature;
pub mod persistence;
mod plan_csv;
pub mod platform;
pub mod priority;
pub mod raw;
#[cfg(target_pointer_width = "64")]
mod receiver_image;
pub mod reduction;
pub mod selection;
pub mod shortcut;
mod source_retry;
pub mod support;
pub mod ui;
pub mod unsigned_pe;
pub mod verify;
pub mod vhdx;

pub mod vss;
pub mod vss_history;

pub mod yara_rules;
pub mod yara_scan;

pub mod wizard;

pub mod early;
pub mod ordering;

pub mod s3;
pub mod sftp;

pub mod sftp_receive;
pub mod sftp_verify;
pub mod sigma_scan;

pub mod memory;

pub mod pagefile;

pub mod s3_phases;

mod zip_encryption;
pub mod zip_output;
