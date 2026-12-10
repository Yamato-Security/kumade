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

//! IIS log folders named in `applicationHost.config`. Servers often keep W3C, FTP,
//! central and Failed Request Tracing logs outside `inetpub`, so planning follows the
//! configured folders as well as the catalog's fixed `windows.iis` paths.
use crate::{
    catalog::{Pattern, Rules},
    discovery,
    model::{Issue, Source},
};
use anyhow::{Context, Result, ensure};
use std::{fs, path::Path};

/// `applicationHost.config`, relative to a Windows volume root.
pub const CONFIG: &str = "Windows/System32/inetsrv/config/applicationHost.config";
const FAMILY: &str = "windows.iis";
/// Elements whose `directory` attribute names a log folder.
const LOG_ELEMENTS: [&str; 4] = [
    "logFile",
    "centralW3CLogFile",
    "centralBinaryLogFile",
    "traceFailedRequestsLogging",
];
const MAX_CONFIG: u64 = 16 * 1024 * 1024;

/// Each configured log folder as a volume-relative catalog pattern, or the reason
/// it is not followed.
pub fn log_patterns(config: &str) -> Result<Vec<Result<String, String>>> {
    let mut found = Vec::new();
    let mut log_element = false;
    for token in xmlparser::Tokenizer::from(config.trim_start_matches('\u{feff}')) {
        match token.context("Invalid IIS configuration XML")? {
            xmlparser::Token::ElementStart { local, .. } => {
                log_element = LOG_ELEMENTS.contains(&local.as_str());
            }
            xmlparser::Token::Attribute { local, value, .. }
                if log_element && local.as_str() == "directory" =>
            {
                let value = decode(value.as_str());
                let pattern = volume_pattern(&value);
                if !found.contains(&pattern) {
                    found.push(pattern);
                }
            }
            xmlparser::Token::ElementEnd { .. } => log_element = false,
            _ => {}
        }
    }
    Ok(found)
}

/// XML attribute values may contain the predefined and numeric entities.
fn decode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        let Some(end) = rest.find(';') else { break };
        let entity = &rest[1..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .map(|hex| u32::from_str_radix(hex, 16))
                .or_else(|| entity.strip_prefix('#').map(str::parse))
                .and_then(|n| n.ok())
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// `D:\Logs\IIS` becomes `Logs/IIS/**`. The pattern applies to every selected volume,
/// because a drive letter in the configuration does not identify a source volume.
fn volume_pattern(value: &str) -> Result<String, String> {
    let original = value.trim();
    let lower = original.to_ascii_lowercase();
    let (prefix, rest) = if lower.starts_with("%systemdrive%") {
        ("", &original["%systemdrive%".len()..])
    } else if lower.starts_with("%systemroot%") {
        ("Windows", &original["%systemroot%".len()..])
    } else if lower.starts_with("%windir%") {
        ("Windows", &original["%windir%".len()..])
    } else {
        let path = original.strip_prefix(r"\\?\").unwrap_or(original);
        if path.starts_with(r"\\") || path.starts_with("//") {
            return Err(format!("{original} is a network path"));
        }
        match path.as_bytes() {
            [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic() => ("", &path[3..]),
            [b'%', ..] => ("", path),
            _ => return Err(format!("{original} is not an absolute local path")),
        }
    };
    if rest.contains('%') {
        return Err(format!(
            "{original} uses an environment variable Kumade does not resolve"
        ));
    }
    let mut parts: Vec<&str> = Vec::new();
    if !prefix.is_empty() {
        parts.push(prefix);
    }
    for part in rest
        .split(['\\', '/'])
        .filter(|p| !p.is_empty() && *p != ".")
    {
        if part == ".." {
            return Err(format!("{original} contains a parent directory"));
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return Err(format!(
            "{original} is a volume root; collect it with an explicit catalog"
        ));
    }
    let escaped: Vec<_> = parts.iter().map(|p| globset::escape(p)).collect();
    let pattern = format!("{}/**", escaped.join("/"));
    Pattern::new(&pattern).map_err(|e| format!("{original}: {e}"))?;
    Ok(pattern)
}

fn issue(source: &Source, status: &str, reason: String) -> Issue {
    Issue {
        source_id: source.id.clone(),
        path: CONFIG.into(),
        status: status.into(),
        reason,
    }
}

/// Rules extended with the IIS log folders configured on the selected sources, or
/// None when there is nothing to add. Problems become discovery issues.
pub fn configured_rules(
    rules: &Rules,
    sources: &[Source],
    only: &[String],
    issues: &mut Vec<Issue>,
) -> Option<Rules> {
    if !rules.has_family(FAMILY) || !(only.is_empty() || only.iter().any(|id| id == FAMILY)) {
        return None;
    }
    let mut patterns = Vec::new();
    for source in sources.iter().filter(|s| !s.metadata_only) {
        let found = match read_config(source).and_then(|text| match text {
            Some(text) => log_patterns(&text),
            None => Ok(Vec::new()),
        }) {
            Ok(found) => found,
            Err(e) => {
                issues.push(issue(
                    source,
                    "Failed",
                    format!(
                        "Cannot read IIS log folders; logs outside the catalog paths may be missing: {e:#}"
                    ),
                ));
                continue;
            }
        };
        for item in found {
            match item {
                Ok(pattern) if !patterns.contains(&pattern) => patterns.push(pattern),
                Ok(_) => {}
                Err(reason) => issues.push(issue(
                    source,
                    "Excluded",
                    format!("IIS log folder not collected automatically: {reason}"),
                )),
            }
        }
    }
    if patterns.is_empty() {
        return None;
    }
    let mut extended = rules.clone();
    extended
        .add_patterns(FAMILY, &patterns)
        .expect("patterns were validated");
    Some(extended)
}

fn read_config(source: &Source) -> Result<Option<String>> {
    let bytes = if let Some(image) = &source.image {
        image.read_small(CONFIG, MAX_CONFIG)?
    } else {
        let Some(path) = discovery::find_case_path(&source.root, Path::new(CONFIG))? else {
            return Ok(None);
        };
        read_regular(&path)?
    };
    Ok(bytes.map(|b| String::from_utf8_lossy(&b).into_owned()))
}

fn read_regular(path: &Path) -> Result<Option<Vec<u8>>> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Ok(None);
    }
    ensure!(
        meta.len() <= MAX_CONFIG,
        "IIS configuration is larger than 16 MiB"
    );
    Ok(Some(fs::read(path)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_folders_become_volume_relative_patterns() {
        let config = r#"<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <log>
      <centralBinaryLogFile enabled="true" directory="%SystemDrive%\inetpub\logs\LogFiles" />
      <centralW3CLogFile enabled="true" directory='E:\Central Logs' />
    </log>
    <sites>
      <site name="Default Web Site" id="1">
        <logFile directory="D:\Logs\IIS" />
        <traceFailedRequestsLogging enabled="true" directory="%SystemRoot%\FREB" />
      </site>
      <site name="Shop &amp; Co" id="2">
        <logFile logFormat="W3C" directory="D:\Logs\Shop &amp; Co [old]\" />
        <ftpServer><logFile directory="d:/logs/ftp" /></ftpServer>
      </site>
      <siteDefaults>
        <logFile directory="\\logserver\iis" />
        <traceFailedRequestsLogging directory="%LOGROOT%\freb" />
      </siteDefaults>
      <applicationDefaults path="C:\Not\A\Log" />
    </sites>
    <webLimits directory="C:\Ignored" />
    <logFile directory="F:\" />
    <logFile directory="Logs\relative" />
    <logFile directory="C:\a\..\b" />
    <logFile directory="\\?\G:\Long\Logs" />
  </system.applicationHost>
</configuration>"#;
        let found = log_patterns(config).unwrap();
        let ok: Vec<_> = found.iter().filter_map(|r| r.as_ref().ok()).collect();
        assert_eq!(
            ok,
            [
                "inetpub/logs/LogFiles/**",
                "Central Logs/**",
                "Logs/IIS/**",
                "Windows/FREB/**",
                "Logs/Shop & Co [[]old[]]/**",
                "logs/ftp/**",
                "Long/Logs/**",
            ]
        );
        let errors: Vec<_> = found.iter().filter_map(|r| r.as_ref().err()).collect();
        assert_eq!(errors.len(), 5, "{errors:?}");
        for (needle, error) in [
            "network path",
            "environment variable",
            "volume root",
            "not an absolute local path",
            "parent directory",
        ]
        .iter()
        .zip(&errors)
        {
            assert!(error.contains(needle), "{error}");
        }
        // The escaped pattern matches the literal folder name only.
        let pattern = Pattern::new(ok[4]).unwrap();
        assert!(pattern.matches("logs/shop & co [old]/W3SVC2/u_ex261209.log"));
        assert!(!pattern.matches("Logs/Shop & Co o/W3SVC2/u_ex261209.log"));
        assert!(log_patterns("<configuration><logFile directory=").is_err());
        assert_eq!(decode("a&#x41;&#66;&unknown;&"), "aAB&unknown;&");
    }
}
