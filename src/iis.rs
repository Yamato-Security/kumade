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
    catalog::Rules,
    configured_paths::{self, escape_path, local_path, relative_path},
    model::{Issue, Source},
};
use anyhow::{Context, Result, ensure};
use roxmltree::{Document, Node, ParsingOptions};
use std::collections::{BTreeMap, BTreeSet};

pub const CONFIG: &str = "Windows/System32/inetsrv/config/applicationHost.config";
const REDIRECTION: &str = "Windows/System32/inetsrv/config/redirection.config";
pub(crate) const FAMILY: &str = "windows.iis";
const MAX_CONFIG: u64 = 16 * 1024 * 1024;

fn parse_xml(text: &str) -> Result<Document<'_>> {
    Ok(Document::parse_with_options(
        text,
        ParsingOptions {
            nodes_limit: 250_000,
            ..Default::default()
        },
    )?)
}

fn read_config(source: &Source, path: &str) -> Result<Option<String>> {
    let Some(bytes) = configured_paths::read_file(source, path, MAX_CONFIG)? else {
        return Ok(None);
    };
    if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
        let (words, trailing) = bytes[2..].as_chunks::<2>();
        ensure!(trailing.is_empty(), "truncated UTF-16 text");
        let decode = if bytes[0] == 0xff {
            u16::from_le_bytes
        } else {
            u16::from_be_bytes
        };
        let text =
            char::decode_utf16(words.iter().copied().map(decode)).collect::<Result<String, _>>()?;
        return Ok(Some(text));
    }
    Ok(Some(String::from_utf8(bytes)?))
}

fn log_layout(node: Node<'_, '_>, ftp_section: bool) -> &'static [&'static str] {
    match node.tag_name().name() {
        "logFile"
            if node
                .parent_element()
                .is_some_and(|p| p.has_tag_name("ftpServer")) =>
        {
            &["FTPSVC[0-9]*/*.log"]
        }
        "logFile" => &["W3SVC[0-9]*/*.log"],
        "traceFailedRequestsLogging" => &["W3SVC[0-9]*/fr*.xml", "W3SVC[0-9]*/freb.xsl"],
        "centralW3CLogFile" => &["W3SVC/*.log", "u_ex*.log", "ex*.log", "extend*.log"],
        "centralBinaryLogFile" => &["*.ibl", "W3SVC/*.ibl", "RawLogs/*.ibl"],
        "centralLogFile" if ftp_section => &["FTPSVC/*.log", "u_ex*.log", "ex*.log"],
        _ => &[],
    }
}

struct Discovery<'a> {
    sources: &'a [Source],
    patterns: BTreeMap<String, BTreeSet<String>>,
    issues: &'a mut Vec<Issue>,
}

impl Discovery<'_> {
    fn issue(&mut self, source: &Source, path: &str, status: &str, reason: String) {
        self.issues.push(Issue {
            source_id: source.id.clone(),
            path: path.to_owned(),
            status: status.into(),
            reason,
        });
    }

    fn scan_section(
        &mut self,
        section: Node<'_, '_>,
        ftp: bool,
        system: &Source,
        config_source: &Source,
        config_path: &str,
    ) {
        for node in section.descendants().filter(Node::is_element) {
            let Some(dir) = node.attribute("directory") else {
                continue;
            };
            let layout = log_layout(node, ftp);
            if layout.is_empty() {
                continue;
            }
            match local_path(dir, system, self.sources) {
                Ok((target, path)) => {
                    let base = escape_path(&path);
                    self.patterns
                        .entry(target.id.clone())
                        .or_default()
                        .extend(layout.iter().map(|suffix| format!("{base}/{suffix}")));
                }
                Err(error) => self.issue(
                    config_source,
                    config_path,
                    "Excluded",
                    format!("IIS log folder not collected automatically: {error}"),
                ),
            }
        }
    }

    fn external_section(
        &mut self,
        reference: &str,
        section: Node<'_, '_>,
        ftp: bool,
        system: &Source,
        source: &Source,
        config: &str,
    ) -> Result<()> {
        let relative = relative_path(reference)?;
        let path = match config.rsplit_once('/') {
            Some((parent, _)) => format!("{parent}/{relative}"),
            None => relative,
        };
        let text =
            read_config(source, &path)?.with_context(|| format!("missing section file {path}"))?;
        let xml = parse_xml(&text)?;
        let root = xml.root_element();
        ensure!(
            root.has_tag_name(section.tag_name().name()) && !root.has_attribute("configSource"),
            "unexpected or nested section in {path}"
        );
        self.patterns
            .entry(source.id.clone())
            .or_default()
            .insert(escape_path(&path));
        self.scan_section(root, ftp, system, source, &path);
        Ok(())
    }

    fn scan_host(&mut self, system: &Source) -> Result<()> {
        let mut source = system;
        let mut path = CONFIG.to_owned();
        let mut redirected = false;
        let redirection_config = read_config(system, REDIRECTION).context(REDIRECTION)?;
        let expect_config = redirection_config.is_some();
        if let Some(text) = redirection_config {
            let xml = parse_xml(&text).context(REDIRECTION)?;
            if let Some(node) = xml
                .root_element()
                .children()
                .find(|n| n.has_tag_name("configurationRedirection"))
                && node
                    .attribute("enabled")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
            {
                let value = node
                    .attribute("path")
                    .context("IIS configuration redirection has no path")?;
                ensure!(
                    !value.trim().is_empty() && !value.trim().ends_with(':'),
                    "expected an absolute IIS configuration redirection path"
                );
                let config = format!(
                    "{}/applicationHost.config",
                    value.trim().trim_end_matches(['/', '\\'])
                );
                let (target, active_path) =
                    local_path(&config, system, self.sources).context(REDIRECTION)?;
                source = target;
                path = active_path;
                redirected = true;
            }
        }
        let Some(text) =
            read_config(source, &path).with_context(|| format!("{}/{path}", source.id))?
        else {
            ensure!(
                !expect_config,
                "missing active IIS configuration {}/{path}",
                source.id
            );
            return Ok(());
        };
        let xml = parse_xml(&text).with_context(|| format!("{}/{path}", source.id))?;
        ensure!(
            xml.root_element().has_tag_name("configuration"),
            "expected configuration in {path}"
        );
        if redirected {
            self.patterns
                .entry(source.id.clone())
                .or_default()
                .insert(escape_path(&path));
        }
        for section in xml.descendants().filter(Node::is_element) {
            let Some(parent) = section.parent_element() else {
                continue;
            };
            let ftp = parent.has_tag_name("system.ftpServer");
            if !(parent.has_tag_name("system.applicationHost")
                && matches!(section.tag_name().name(), "log" | "sites")
                || ftp && section.has_tag_name("log"))
            {
                continue;
            }
            if let Some(reference) = section.attribute("configSource") {
                if let Err(error) =
                    self.external_section(reference, section, ftp, system, source, &path)
                {
                    self.issue(
                        source,
                        &path,
                        "Failed",
                        format!("Cannot read IIS configSource {reference}: {error:#}"),
                    );
                }
            } else {
                self.scan_section(section, ftp, system, source, &path);
            }
        }
        Ok(())
    }
}

/// Add the log folders that each source's IIS configuration names to `windows.iis` in
/// `configured`, the rules kept per source.
pub fn configured_rules(
    rules: &Rules,
    sources: &[Source],
    only: &[String],
    configured: &mut BTreeMap<String, Rules>,
    issues: &mut Vec<Issue>,
) -> Result<()> {
    if !configured_paths::selected(rules, only, FAMILY) {
        return Ok(());
    }
    let mut discovery = Discovery {
        sources,
        patterns: BTreeMap::new(),
        issues,
    };
    for system in sources.iter().filter(|s| !s.metadata_only) {
        if let Err(error) = discovery.scan_host(system) {
            discovery.issue(system, CONFIG, "Failed", format!("Cannot resolve active IIS configuration; configured logs may be missing: {error:#}"));
        }
    }
    configured_paths::extend(configured, rules, FAMILY, discovery.patterns)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{catalog::DEFAULT_CATALOG, discovery};
    use std::{fs, path::Path};
    use tempfile::TempDir;

    fn put(root: &Path, path: &str, content: impl AsRef<[u8]>) {
        let file = root.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, content).unwrap();
    }

    fn sources(root: &Path, ids: &[&str]) -> Vec<Source> {
        ids.iter()
            .map(|id| {
                let dir = root.join(id);
                fs::create_dir_all(&dir).unwrap();
                discovery::directory_source(&dir, id, "WEB").unwrap()
            })
            .collect()
    }

    fn plan(sources: &[Source]) -> crate::model::Plan {
        discovery::build_plan(
            sources.to_vec(),
            &Rules::load(DEFAULT_CATALOG).unwrap(),
            &[FAMILY.to_string()],
            false,
        )
        .unwrap()
    }

    fn collected(plan: &crate::model::Plan, source: &str, path: &str) -> bool {
        plan.files
            .iter()
            .any(|f| f.source_id == source && f.relative_path == Path::new(path))
    }

    #[test]
    fn redirected_external_sections_keep_the_system_drive_and_select_log_families() {
        let temp = TempDir::new().unwrap();
        let sources = sources(temp.path(), &["C", "D"]);
        let c = &sources[0].root;
        let d = &sources[1].root;
        put(
            c,
            REDIRECTION,
            r#"<configuration><configurationRedirection enabled="true" path="D:\SharedConf"/></configuration>"#,
        );
        put(
            c,
            CONFIG,
            r#"<configuration><system.applicationHost><sites><siteDefaults><logFile directory="C:\Retired"/></siteDefaults></sites></system.applicationHost></configuration>"#,
        );
        put(
            d,
            "SharedConf/applicationHost.config",
            r#"<configuration>
            <system.applicationHost>
              <sites configSource="sections\sites.config"/>
              <log><centralW3CLogFile directory="D:\Central"/><centralBinaryLogFile directory="D:\Binary"/></log>
            </system.applicationHost>
            <system.ftpServer><log><centralLogFile directory="D:\FtpCentral"/></log></system.ftpServer>
            </configuration>"#,
        );
        let sites = r#"<sites><siteDefaults>
            <logFile directory="%SystemDrive%\Web &amp; API [1]"/>
            <traceFailedRequestsLogging directory="%WinDir%\Traces"/>
            <ftpServer><logFile directory="D:\FTP"/></ftpServer>
            </siteDefaults></sites>"#;
        let utf16: Vec<_> = [0xff, 0xfe]
            .into_iter()
            .chain(sites.encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        put(d, "SharedConf/sections/sites.config", utf16);
        let present = [
            ("C", "Web & API [1]/W3SVC2/access.log"),
            ("C", "Windows/Traces/W3SVC2/fr000001.xml"),
            ("C", "Windows/Traces/W3SVC2/freb.xsl"),
            ("D", "FTP/FTPSVC2/ftp.log"),
            ("D", "Central/W3SVC/u_ex261209.log"),
            ("D", "Central/u_ex261208.log"),
            ("D", "Binary/W3SVC/ra000001.ibl"),
            ("D", "FtpCentral/FTPSVC/ftp.log"),
        ];
        let absent = [
            ("C", "Retired/W3SVC2/retired.log"),
            ("D", "Web & API [1]/W3SVC2/wrong-drive.log"),
            ("C", "Web & API 1/W3SVC2/wrong-folder.log"),
            ("D", "FTP/W3SVC2/wrong-family.log"),
            ("D", "Central/accounting/quarterly.csv"),
            ("D", "Central/accounting.log"),
            ("D", "Binary/exports/data.ibl"),
        ];
        for (id, path) in present.iter().chain(&absent) {
            put(&temp.path().join(id), path, "sample");
        }
        let plan = plan(&sources);
        assert!(plan.issues.is_empty(), "{:?}", plan.issues);
        for (id, path) in present.into_iter().chain([
            ("D", "SharedConf/applicationHost.config"),
            ("D", "SharedConf/sections/sites.config"),
        ]) {
            assert!(collected(&plan, id, path), "{id}/{path}");
        }
        for (id, path) in absent {
            assert!(!collected(&plan, id, path), "{id}/{path}");
        }
    }

    #[test]
    fn unresolved_redirection_never_selects_logs_from_stale_config() {
        let temp = TempDir::new().unwrap();
        let sources = sources(temp.path(), &["C"]);
        let c = &sources[0].root;
        put(
            c,
            CONFIG,
            r#"<configuration><system.applicationHost><sites><siteDefaults><logFile directory="C:\Retired"/></siteDefaults></sites></system.applicationHost></configuration>"#,
        );
        put(c, "Retired/W3SVC1/retired.log", "retired");
        for reference in [r"C:\Missing", r"D:\AbsentDrive", r"\\remote\configuration"] {
            put(
                c,
                REDIRECTION,
                format!(
                    r#"<configuration><configurationRedirection enabled="true" path="{reference}"/></configuration>"#
                ),
            );
            let plan = plan(&sources);
            assert!(!collected(&plan, "C", "Retired/W3SVC1/retired.log"));
            assert!(
                plan.issues
                    .iter()
                    .any(|i| i.source_id == "C" && i.status == "Failed"),
                "{reference}"
            );
        }
        put(
            c,
            REDIRECTION,
            r#"<configuration><configurationRedirection enabled="false" path="D:\Unused"/></configuration>"#,
        );
        let plan = plan(&sources);
        assert!(plan.issues.is_empty());
        assert!(collected(&plan, "C", "Retired/W3SVC1/retired.log"));
    }

    #[test]
    fn missing_external_section_preserves_other_sections() {
        let temp = TempDir::new().unwrap();
        let sources = sources(temp.path(), &["C"]);
        let c = &sources[0].root;
        put(
            c,
            CONFIG,
            r#"<configuration><system.applicationHost><sites configSource="missing.config"/><log><centralBinaryLogFile directory="C:\Central"/></log></system.applicationHost></configuration>"#,
        );
        put(c, "Central/W3SVC/active.ibl", "sample");
        let plan = plan(&sources);
        assert!(collected(&plan, "C", "Central/W3SVC/active.ibl"));
        assert!(
            plan.issues
                .iter()
                .any(|i| i.path == CONFIG && i.reason.contains("missing.config"))
        );
    }
}
