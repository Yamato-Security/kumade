// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5
//! Small helpers that Juntei's persistence engine takes from other Juntei modules.
//! Kumade stages complete files before the engine runs, so disk-image placeholders
//! never occur and `materialize` has nothing to do.

use chrono::{DateTime, SecondsFormat, Utc};
use std::path::Path;

/// Juntei reads disk-image placeholders here. Kumade's staged files are complete.
pub(crate) fn materialize(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

/// A staged file's size is its size on disk.
pub(crate) fn len(_path: &Path, on_disk: u64) -> u64 {
    on_disk
}

/// What a link starts: its local or network path, else the path of its target items.
pub(crate) fn link_target(link: &shell::lnk::Link) -> String {
    if !link.local_path.is_empty() {
        format!("{}{}", link.local_path, link.common_path)
    } else if !link.network_path.is_empty() {
        format!("{}\\{}", link.network_path, link.common_path)
    } else {
        link.target_path()
    }
}

/// The largest FILETIME that is a time: 9999-12-31 23:59:59.9999999 UTC.
const MAX_FILETIME: u64 = 2_650_467_743_999_999_999;

/// A FILETIME as an RFC 3339 UTC time; empty when 0 or past 9999.
pub(crate) fn filetime(ft: u64) -> String {
    if ft == 0 || ft > MAX_FILETIME {
        return String::new();
    }
    // In range, so it fits an i64.
    let ticks = ft as i64 - 116_444_736_000_000_000;
    DateTime::<Utc>::from_timestamp(
        ticks.div_euclid(10_000_000),
        (ticks.rem_euclid(10_000_000) * 100) as u32,
    )
    .map(|t| t.to_rfc3339_opts(SecondsFormat::AutoSi, true))
    .unwrap_or_default()
}

pub(crate) fn is_mft_name(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with("$mft")
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// The evtx crate's SIMD JSON dependency (sonic-rs) does not compile for 32-bit x86
/// (cloudwego/sonic-rs#228). The 32-bit build reads no event logs; the timeline then
/// reports that this evidence was unavailable instead of failing to build.
#[cfg(not(target_arch = "x86"))]
pub(crate) mod evtx {
    pub(crate) use ::evtx::{EvtxParser, ParserSettings};
}

#[cfg(target_arch = "x86")]
pub(crate) mod evtx {
    use std::path::Path;

    pub(crate) const UNAVAILABLE: &str = "Event log parsing is unavailable in the 32-bit build";

    pub(crate) struct EvtxParser;
    pub(crate) struct ParserSettings;
    pub(crate) struct Timestamp;
    pub(crate) struct Record {
        pub data: serde_json::Value,
        pub timestamp: Timestamp,
        pub event_record_id: u64,
    }

    impl Timestamp {
        pub(crate) fn as_second(&self) -> i64 {
            0
        }
        pub(crate) fn subsec_nanosecond(&self) -> i32 {
            0
        }
    }

    impl ParserSettings {
        pub(crate) fn new() -> Self {
            Self
        }
        pub(crate) fn num_threads(self, _threads: usize) -> Self {
            self
        }
    }

    impl EvtxParser {
        pub(crate) fn from_path(_path: &Path) -> Result<Self, &'static str> {
            Err(UNAVAILABLE)
        }
        pub(crate) fn with_configuration(self, _settings: ParserSettings) -> Self {
            self
        }
        pub(crate) fn records_json_value(
            &mut self,
        ) -> std::iter::Empty<Result<Record, &'static str>> {
            std::iter::empty()
        }
    }
}
