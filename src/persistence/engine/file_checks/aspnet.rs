// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5

//! Inspect local ASP.NET page text and correlate with root-application
//! compilation markers. Never run a page or resolve a virtual path on disk.
use super::{Check, decode_text};
use std::collections::BTreeMap;

fn page(path: &str) -> Option<&str> {
    let name = path.strip_prefix("inetpub/wwwroot/")?;
    let (_, ext) = name.rsplit_once('.')?;
    matches!(ext, "aspx" | "ashx" | "asmx").then_some(name)
}

fn marker(path: &str) -> bool {
    let mut parts = path.split('/');
    parts.next() == Some("windows")
        && parts.next() == Some("microsoft.net")
        && matches!(parts.next(), Some("framework" | "framework64"))
        && parts.next().is_some_and(|v| v.starts_with('v'))
        && parts.next() == Some("temporary asp.net files")
        && parts.next() == Some("root")
        && path.ends_with(".compiled")
}

// Require a processing chain rather than a web extension or individual APIs.
// This is a static indicator. Comments, application code or an old marker
// can still explain a match, so the evidence is always available for review.
fn command_page(text: &str) -> bool {
    let s: String = text
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let any = |words: &[&str]| words.iter().any(|w| s.contains(w));
    any(&["request.", "request[", "request("])
        && any(&[
            "system.diagnostics.process",
            "processstartinfo",
            "newprocess(",
        ])
        && any(&["cmd.exe", "powershell.exe", "pwsh.exe", "comspec"])
        && s.contains(".start(")
        && s.contains("redirectstandardoutput=true")
        && s.contains("standardoutput.read")
        && any(&[
            "response.write",
            "response.output.write",
            "response.binarywrite",
        ])
}

fn virtual_path(text: &str) -> Option<String> {
    let doc = roxmltree::Document::parse_with_options(
        text,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 10000,
            ..Default::default()
        },
    )
    .ok()?;
    let root = doc.root_element();
    if !root.has_tag_name("preserve") || root.attribute("assembly")?.trim().is_empty() {
        return None;
    }
    let path = root.attribute("virtualPath")?.strip_prefix('/')?;
    if path.len() > 4096
        || path.contains(['\\', ':', '?', '#'])
        || path.split('/').any(|p| matches!(p, "" | "." | ".."))
    {
        return None;
    }
    Some(path.to_lowercase())
}

pub(super) fn run(check: &mut Check<'_>) {
    const LIMIT: u64 = 2 * 1024 * 1024;
    let mut markers = BTreeMap::new();
    let mut candidates = Vec::new();
    for file in check.files(|path| page(path).is_some()) {
        if file.volume != check.ctx.system_drive() {
            continue;
        }
        check.sources += 1;
        let Some(bytes) = check.read(&file, LIMIT) else {
            continue;
        };
        let Ok(text) = decode_text(&bytes, true) else {
            check.issue(
                "malformed",
                format!("Cannot decode ASP.NET page {}", file.logical),
            );
            continue;
        };
        if command_page(&text) {
            candidates.push(file);
        }
    }
    if candidates.is_empty() {
        return;
    }
    for file in check.files(marker) {
        if file.volume != check.ctx.system_drive() {
            continue;
        }
        check.sources += 1;
        let Some(bytes) = check.read(&file, LIMIT) else {
            continue;
        };
        if let Ok(text) = decode_text(&bytes, true)
            && let Some(path) = virtual_path(&text)
        {
            markers.entry(path).or_insert(file.logical);
        }
    }
    for file in candidates {
        let lower = file.logical.to_lowercase();
        let mut f = check.file_finding(
            &file,
            "Request input, shell launch and redirected output",
            "IIS application pool identity",
        );
        f.resolve_target = format!(
            "{}:\\{}",
            check.ctx.original_system_drive(),
            file.logical.replace('/', "\\")
        );
        if let Some(marker) = page(&lower).and_then(|name| markers.get(name)) {
            f.aspnet_compiled = true;
            f.description.push_str(&format!(" Matching virtual path in {marker}. The cached version may differ from the current page."));
        }
        check.scan.findings.push(f);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn require_multiple_indicators_and_an_exact_safe_virtual_path() {
        // Tokens only, no functioning server code.
        let text = "Request.Form ProcessStartInfo CMD.EXE .Start( RedirectStandardOutput = True StandardOutput.Read Response.Write";
        assert!(command_page(text));
        for key in [
            "Request.Form",
            "CMD.EXE",
            ".Start(",
            "StandardOutput.Read",
            "Response.Write",
        ] {
            assert!(!command_page(&text.replace(key, "")));
        }
        assert!(!marker(
            "windows/microsoft.net/framework/v4.0/temporary asp.net files/other/a.compiled"
        ));
        let xml = r#"<preserve virtualPath="/Assets/X.aspx" assembly="App_Web_x"/>"#;
        assert_eq!(virtual_path(xml).as_deref(), Some("assets/x.aspx"));
        for bad in [
            "/../x.aspx",
            "//server/x.aspx",
            "x.aspx",
            "/./x.aspx",
            "/x.aspx?other",
        ] {
            assert!(virtual_path(&xml.replace("/Assets/X.aspx", bad)).is_none());
        }
        assert!(virtual_path(&format!("<!DOCTYPE preserve [<!ENTITY a 'test'>]>{xml}")).is_none());
    }
}
