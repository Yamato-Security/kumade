// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5

use super::Check;
use crate::persistence::engine::{hive, timeline};
use std::collections::BTreeMap;

fn mixed_letters(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes().all(|c| c.is_ascii_alphabetic())
        && s.bytes().any(|c| c.is_ascii_lowercase())
        && s.bytes().any(|c| c.is_ascii_uppercase())
}

/// Narrow historical indicator for remote service execution. Do not turn
/// ordinary deleted user services or every software installation into alerts.
pub(in crate::persistence::engine) fn suspicious(name: &str, image: &str) -> bool {
    let value = image.trim();
    let value = value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(value);
    let Some((dir, file)) = value.rsplit_once('\\') else {
        return false;
    };
    let Some((stem, ext)) = file.rsplit_once('.') else {
        return false;
    };
    let windows = dir.eq_ignore_ascii_case("%SystemRoot%")
        || dir.eq_ignore_ascii_case("%windir%")
        || (dir.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            && dir[1..].eq_ignore_ascii_case(r":\Windows"));
    windows && mixed_letters(name, 4) && mixed_letters(stem, 8) && ext.eq_ignore_ascii_case("exe")
}

fn deleted_name(path: &str) -> Option<&str> {
    let mut parts = path.split('\\');
    let cs = parts.next()?.to_ascii_lowercase();
    let digits = cs.strip_prefix("controlset")?;
    if digits.len() != 3
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || !parts.next()?.eq_ignore_ascii_case("Services")
    {
        return None;
    }
    let name = parts.next()?;
    parts.next().is_none().then_some(name)
}

pub(super) fn run(check: &mut Check<'_>) {
    let history = timeline::system_history(check.ctx, chrono::Utc::now());
    check.sources += history.logs;
    for issue in &history.issues {
        check.issue("history", issue.clone());
    }
    let mut found = BTreeMap::new();
    let key = |name: &str, image: &str| (name.to_ascii_lowercase(), image.to_ascii_lowercase());
    for event in &history.services {
        let mut f = check.finding(
            &format!("System 7045 — {}", event.service),
            &event.image,
            "Service account",
        );
        f.source_file.clone_from(&event.file);
        f.record_status = "historical".into();
        f.last_change = event
            .when
            .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        f.change_source = format!("System 7045, record {}", event.record);
        f.change_evidence = "RESOLVED".into();
        f.description.push_str(&format!(
            " Installation recorded in System 7045, record {} on {}. Verify whether it ran or remains installed.",
            event.record, f.last_change
        ));
        found.insert(key(&event.service, &event.image), check.scan.findings.len());
        check.scan.findings.push(f);
    }
    let Some(input) = check.ctx.machine_hive("SYSTEM") else {
        return;
    };
    check.sources += 1;
    for k in &input.opened.hive.deleted().keys {
        if !k.path_complete {
            continue;
        }
        let Some(name) = deleted_name(&k.path) else {
            continue;
        };
        for v in &k.values {
            if !v.name.eq_ignore_ascii_case("ImagePath") || v.problem.is_some() {
                continue;
            }
            let registry::Data::Text {
                value,
                lossy: false,
            } = registry::decode(v.data_type, &v.data)
            else {
                continue;
            };
            if !suspicious(name, &value) {
                continue;
            }
            let kpath = format!(r"HKLM\SYSTEM\{}", k.path);
            let last = hive::filetime(k.last_written).unwrap_or_default();
            // A deleted cell and a matching install event are two observations
            // of the same registration. Keep its event time and both sources.
            if let Some(&idx) = found.get(&key(name, &value)) {
                let f = &mut check.scan.findings[idx];
                f.record_status = "historical + deleted key".into();
                f.description.push_str(&format!(
                    " A deleted SYSTEM key also references the same path at {kpath}."
                ));
                f.key_last_write = last;
                continue;
            }
            let mut f = check.finding(&kpath, &value, "Service account");
            f.source_file = input.path.display().to_string();
            f.key_last_write = last;
            f.record_status = "deleted".into();
            f.description.push_str(" Recovered from a deleted SYSTEM key. Last write describes the key and cannot date removal or execution.");
            check.scan.findings.push(f);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scope_is_a_direct_service_and_windows_root_executable() {
        assert_eq!(deleted_name(r"ControlSet002\Services\AbCd"), Some("AbCd"));
        assert_eq!(
            deleted_name(r"ControlSet002\Services\AbCd\Parameters"),
            None
        );
        assert_eq!(deleted_name(r"Alt\Services\AbCd"), None);
        assert!(suspicious("AbCd", r"%systemroot%\AbcDefGh.exe"));
        assert!(suspicious("AbCd", r#""D:\Windows\AbcDefGh.EXE""#));
        for path in [
            r"%SystemRoot%\System32\AbcDefGh.exe",
            r"C:\Windows\explorer.exe",
            r"C:\Windows\AbcDefGh.exe -service",
            r"\\share\Windows\AbcDefGh.exe",
        ] {
            assert!(!suspicious("AbCd", path));
        }
        assert!(!suspicious("Long Service Name", r"C:\Windows\AbcDefGh.exe"));
    }
}
