// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5
//! The parts of Juntei's `registry` module that the persistence engine uses:
//! recognizing primary hive files, naming their type and opening each with its
//! transaction logs replayed when it is dirty. Hives are read by ys-registry-parser.

use registry::{Hive, LogFile, Recovery, find_logs};
use std::fs::File;
use std::io;
use std::path::Path;

/// The hives Windows keeps, as their base blocks name them (in upper case).
const HIVE_TYPES: [&str; 14] = [
    "SYSTEM",
    "SOFTWARE",
    "SAM",
    "SECURITY",
    "DEFAULT",
    "COMPONENTS",
    "DRIVERS",
    "ELAM",
    "BBI",
    "BCD",
    "NTUSER.DAT",
    "USRCLASS.DAT",
    "AMCACHE.HVE",
    "SYSCACHE.HVE",
];

/// The type of the hive file at `path` from its base block alone: the name it records (else the
/// file's), when Windows keeps a hive of that name.
pub(crate) fn hive_type_of_file(path: &Path) -> Option<String> {
    let mut base = [0u8; 0x70];
    File::open(path)
        .and_then(|mut f| io::Read::read_exact(&mut f, &mut base))
        .ok()?;
    let units: Vec<u16> = base[0x30..0x70]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|u| u16::from_le_bytes(*u))
        .take_while(|&u| u != 0)
        .collect();
    let recorded = String::from_utf16_lossy(&units);
    let last = recorded.rsplit(['\\', '/']).next().unwrap_or_default();
    hive_type(last).or_else(|| hive_type(&path.file_name()?.to_string_lossy()))
}

/// `name` in upper case, when Windows keeps a hive of that name.
fn hive_type(name: &str) -> Option<String> {
    let upper = name.to_uppercase();
    HIVE_TYPES.contains(&upper.as_str()).then_some(upper)
}

/// The transaction logs to replay over a dirty hive.
#[derive(Clone, Copy)]
pub enum Logs<'a> {
    /// `<hive>.LOG`, `.LOG1` and `.LOG2` next to it.
    #[allow(dead_code)]
    NextToIt,
    /// These files.
    Given(&'a [std::path::PathBuf]),
    /// None: the hive as it is.
    #[allow(dead_code)]
    Without,
}

/// A hive read for output.
pub struct Opened {
    pub source: String,
    /// `SYSTEM`, `NTUSER.DAT`, …: the name its base block records, when Windows keeps a hive of
    /// that name (else the file's, else empty).
    pub hive_type: String,
    /// The computer name of the system the hive comes from, when known.
    pub host: Option<String>,
    pub recovery: Recovery,
    pub hive: Hive,
}

impl Opened {
    /// How the transaction logs bear on a record whose cells the replay wrote (`replayed`) or
    /// not: `clean` (the hive wasn't dirty), `replayed`, `unchanged`, or `not_applied` (a dirty
    /// hive without logs that apply: the record may be out of date).
    pub fn log_status(&self, replayed: bool) -> &'static str {
        if self.recovery.recovered {
            if replayed { "replayed" } else { "unchanged" }
        } else if self.recovery.dirty {
            "not_applied"
        } else {
            "clean"
        }
    }
}

/// Open the hive at `path`, with `logs` replayed when it is dirty.
pub fn open(path: &Path, logs: Logs) -> Result<Opened, String> {
    let logs = match logs {
        Logs::NextToIt => find_logs(path),
        Logs::Without => Vec::new(),
        Logs::Given(files) => files
            .iter()
            .map(|l| {
                Ok(LogFile {
                    name: l.file_name().map_or_else(
                        || l.to_string_lossy().to_string(),
                        |n| n.to_string_lossy().to_string(),
                    ),
                    data: std::fs::read(l).map_err(|e| format!("{}: {e}", l.display()))?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?,
    };
    let (hive, recovery) = registry::open_with(path, &logs).map_err(|e| e.0)?;
    let hive_type = hive_type(hive.header().name())
        .or_else(|| hive_type(&path.file_name()?.to_string_lossy()))
        .unwrap_or_default();
    Ok(Opened {
        source: path.to_string_lossy().to_string(),
        hive_type,
        host: None,
        recovery,
        hive,
    })
}

/// A FILETIME in UTC (RFC 3339, to the 100 ns), or `None` for 0 and times out of range.
pub fn filetime(ft: u64) -> Option<String> {
    Some(super::support::filetime(ft)).filter(|t| !t.is_empty())
}
