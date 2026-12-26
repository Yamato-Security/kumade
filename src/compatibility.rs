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

//! Conservative gates based on the Windows installation that owns the evidence.
//! An analyst's workstation and a mounted guest are never interchangeable.
use crate::model::Source;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::LazyLock;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum Product {
    Client,
    Server,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Requirement {
    label: String,
    #[serde(rename = "Japanese")]
    _japanese: String,
    product: Option<Product>,
    min_build: Option<u32>,
    max_build: Option<u32>,
    ids: Vec<String>,
}

static POLICY: LazyLock<Vec<Requirement>> = LazyLock::new(|| {
    serde_yaml_ng::from_str(include_str!("../artifacts/compatibility.yaml"))
        .expect("valid OS policy")
});
static REQUIREMENTS: LazyLock<BTreeMap<&str, &Requirement>> = LazyLock::new(|| {
    let mut entries = BTreeMap::new();
    for row in POLICY.iter() {
        for id in &row.ids {
            assert!(
                entries.insert(id.as_str(), row).is_none(),
                "duplicate OS requirement for {id}"
            );
        }
    }
    entries
});

pub fn requirement(id: &str) -> Option<&'static str> {
    REQUIREMENTS.get(id).map(|req| req.label.as_str())
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct Target {
    pub product: Option<Product>,
    pub build: Option<u32>,
    /// An override for a whole release (e.g. Win11) includes every update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub through_build: Option<u32>,
    pub origin: String,
}

impl Target {
    pub fn excluded(&self, id: &str) -> Option<&'static str> {
        let r = REQUIREMENTS.get(id)?;
        let wrong_product = self
            .product
            .zip(r.product)
            .is_some_and(|(p, required)| p != required);
        let too_old = self
            .through_build
            .or(self.build)
            .zip(r.min_build)
            .is_some_and(|(b, min)| b < min);
        let too_new = self.build.zip(r.max_build).is_some_and(|(b, max)| b > max);
        (wrong_product || too_old || too_new).then_some(&r.label)
    }

    pub fn description(&self) -> String {
        let product = match self.product {
            Some(Product::Client) => "Windows client",
            Some(Product::Server) => "Windows Server",
            None => "Unknown edition",
        };
        if let Some(b) = self.build {
            if self.through_build.is_some() {
                return self.origin.clone();
            }
            format!("{product} build {b} ({})", self.origin)
        } else if self.product.is_some() {
            format!("{product} ({})", self.origin)
        } else {
            format!("{} (no OS restrictions)", self.origin)
        }
    }
}

/// Automatic detection only uses the product *type* and build. Windows 11 can
/// still identify itself as Windows 10 in ProductName.
fn from_values(
    [installation, name, build, alternate]: [Option<String>; 4],
    origin: &str,
) -> Target {
    let product = match installation
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("client") => Some(Product::Client),
        Some("server" | "server core" | "nano server") => Some(Product::Server),
        _ => None,
    };
    let from_name = name.as_deref().and_then(|v| {
        let name = v.trim().to_ascii_lowercase();
        let name = name.strip_prefix("microsoft ").unwrap_or(&name);
        if name.starts_with("windows server ") || name.starts_with("windows storage server ") {
            Some(Product::Server)
        } else if [
            "windows 7",
            "windows 8",
            "windows 10",
            "windows 11",
            "windows vista",
        ]
        .iter()
        .any(|v| name.starts_with(v))
        {
            Some(Product::Client)
        } else {
            None
        }
    });
    let product = match (product, from_name) {
        (Some(a), Some(b)) if a != b => None,
        _ => product.or(from_name),
    };
    let parse = |v: Option<String>| {
        v?.trim()
            .parse::<u32>()
            .ok()
            .filter(|b| (6000..1_000_000).contains(b))
    };
    let build = match (parse(build), parse(alternate)) {
        (Some(a), Some(b)) if a != b => None,
        (a, b) => a.or(b),
    };
    Target {
        product,
        build,
        origin: origin.to_owned(),
        ..Default::default()
    }
}

const FIELDS: [&str; 4] = [
    "InstallationType",
    "ProductName",
    "CurrentBuildNumber",
    "CurrentBuild",
];

#[cfg(windows)]
fn live() -> Result<Target> {
    let values = crate::platform::local_machine_values(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        FIELDS,
    )?
    .ok_or_else(|| anyhow::anyhow!("Windows version key unavailable"))?;
    Ok(from_values(
        values.map(|v| {
            v.ok()
                .flatten()
                .and_then(|(kind, data)| crate::ntds::text(kind, &data).ok())
        }),
        "live registry",
    ))
}

fn detect(source: &Source) -> Result<Option<Target>> {
    if source.is_live_read() {
        #[cfg(windows)]
        return live().map(Some);
        #[cfg(not(windows))]
        return Ok(None);
    }
    let Some((hive, recovery)) = crate::ntds::read_hive(source, "SOFTWARE")? else {
        return Ok(None);
    };
    ensure!(
        !recovery.dirty || recovery.recovered,
        "unrecovered SOFTWARE hive"
    );
    let key = hive
        .key(r"Microsoft\Windows NT\CurrentVersion")
        .ok_or_else(|| anyhow::anyhow!("missing Windows version key"))?;
    let values = FIELDS.map(|name| {
        let v = key.value(name)?;
        crate::ntds::text(v.data_type(), &v.data().ok()?).ok()
    });
    Ok(Some(from_values(values, "source SOFTWARE hive")))
}

pub fn parse_target(input: &str) -> Result<Option<Target>> {
    let lower = input.to_ascii_lowercase();
    let (product, build, end) = match lower.as_str() {
        "auto" => return Ok(None),
        "any" => {
            return Ok(Some(Target {
                origin: "Any".into(),
                ..Default::default()
            }));
        }
        "win7" => (Product::Client, 7600, 7601),
        "win8" => (Product::Client, 9200, 9200),
        "win81" | "win8.1" => (Product::Client, 9600, 9600),
        "win10" => (Product::Client, 10240, 21999),
        "win11" => (Product::Client, 22000, u32::MAX),
        "server2008r2" => (Product::Server, 7600, 7601),
        "server2012" => (Product::Server, 9200, 9200),
        "server2012r2" => (Product::Server, 9600, 9600),
        "server2016" => (Product::Server, 14393, 14393),
        "server2019" => (Product::Server, 17763, 17763),
        "server2022" => (Product::Server, 20348, 20348),
        "server2025" => (Product::Server, 26100, 26100),
        _ => {
            let error = || {
                anyhow::anyhow!(
                    "Unknown --target-os {input}. Use Auto, Any, Win7, Win8, Win81, Win10, Win11, Server2008R2 through Server2025, Client:BUILD or Server:BUILD"
                )
            };
            let (name, n) = lower.split_once(':').ok_or_else(error)?;
            let product = match name {
                "client" => Product::Client,
                "server" => Product::Server,
                _ => return Err(error()),
            };
            let build = n
                .parse::<u32>()
                .ok()
                .filter(|b| (6000..1_000_000).contains(b))
                .ok_or_else(error)?;
            (product, build, build)
        }
    };
    Ok(Some(Target {
        product: Some(product),
        build: Some(build),
        through_build: (build != end).then_some(end),
        origin: format!("--target-os {input}"),
    }))
}

pub(crate) type Systems = BTreeMap<String, Target>;

pub(crate) fn systems(sources: &[Source], requested: &str) -> Result<Systems> {
    let manual = parse_target(requested)?;
    let mut result = Systems::new();
    let mut missing = Vec::new();
    for source in sources {
        if source.metadata_only {
            continue;
        }
        if let Some(target) = &manual {
            result.insert(source.id.clone(), target.clone());
            continue;
        }
        match detect(source) {
            Ok(Some(target)) => {
                result.insert(source.id.clone(), target);
            }
            Ok(None) => missing.push(source),
            Err(_) => {
                result.insert(
                    source.id.clone(),
                    Target {
                        origin: "Unverified SOFTWARE hive".into(),
                        ..Default::default()
                    },
                );
            }
        }
    }
    // Only inherit across partitions in the same image or the same snapshot set.
    // Independent -d inputs can belong to unrelated computers.
    let mut inherited = Systems::new();
    for source in missing {
        let related = |other: &&Source| {
            source.computer == other.computer
                && match (&source.snapshot, &other.snapshot) {
                    (Some(a), Some(b)) => {
                        !a.snapshot_set_id.is_empty()
                            && a.snapshot_set_id.eq_ignore_ascii_case(&b.snapshot_set_id)
                    }
                    (None, None) => {
                        source.image.is_some() && other.image.is_some() && source.root == other.root
                    }
                    _ => false,
                }
        };
        let mut siblings = sources
            .iter()
            .filter(related)
            .filter_map(|other| result.get(&other.id));
        let target = match (siblings.next(), siblings.next()) {
            (Some(t), None) if t.build.is_some() || t.product.is_some() => Target {
                origin: "Same image or snapshot set".into(),
                ..t.clone()
            },
            _ => Target {
                origin: "Unknown target".into(),
                ..Default::default()
            },
        };
        inherited.insert(source.id.clone(), target);
    }
    result.extend(inherited);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        catalog::{DEFAULT_CATALOG, Rules},
        discovery,
        persistence::engine::checks::registry_tests::{Node, hive_bytes},
        selection::{Options, Policy},
    };
    use std::fs;

    #[test]
    fn requirements_match_builtin_ids_and_release_boundaries() {
        let rules = Rules::load(DEFAULT_CATALOG).unwrap();
        for (id, r) in REQUIREMENTS.iter() {
            assert!(rules.has_family(id), "missing {id}");
            assert!(!r.label.is_empty() && !r._japanese.is_empty());
            assert!(r.product.is_some() || r.min_build.is_some() || r.max_build.is_some());
            assert!(Target::default().excluded(id).is_none());
        }
        let allowed =
            |os: &str, id: &str| parse_target(os).unwrap().unwrap().excluded(id).is_none();
        for (family, yes, no) in [
            ("windows.sum", "Server2012", "Server2008R2"),
            ("windows.sum", "Server2025", "Win11"),
            ("windows.dc", "Server2022", "Client:22631"),
            ("windows.registry.syscache", "Win7", "Win8"),
            ("windows.registry.syscache", "Server2008R2", "Server2012"),
            ("windows.srum", "Win8", "Win7"),
            ("windows.pca", "Client:22621", "Client:22620"),
            ("windows.ai.recall", "Client:26100", "Client:26099"),
            ("windows.ai.recall", "Win11", "Server2025"),
            ("windows.notepad", "Win11", "Win10"),
            ("windows.apps.notepad", "Win11", "Win10"),
            ("windows.comms.phone-link", "Win10", "Win7"),
            ("windows.ai.chatgpt", "Client:17763", "Client:17762"),
            ("windows.server-logs.google-sync", "Server2019", "Win11"),
            ("windows.browser-activity.edge-legacy", "Win10", "Win11"),
            ("windows.server-logs.exchange", "Server2019", "Win10"),
        ] {
            assert!(allowed(yes, family), "{yes} {family}");
            assert!(!allowed(no, family), "{no} {family}");
            assert!(allowed("Any", family));
        }
        for os in ["Win7", "Win10", "Win11", "Server2022"] {
            for id in ["windows.iis", "windows.sql"] {
                assert!(allowed(os, id));
            }
        }
        for value in ["XP", "Client", "Server:0", "Win12", "Win7:1", "Windows 11"] {
            assert!(parse_target(value).is_err());
        }
    }

    #[test]
    fn source_software_hives_are_independent_and_ineligible_ntds_is_never_probed() {
        let temp = tempfile::tempdir().unwrap();
        let mut sources = vec![];
        for (id, edition, build) in [
            ("client", "Client", "22631"),
            ("server", "Server Core", "17763"),
            ("legacy", "Client", "7601"),
            ("missing", "", ""),
            ("bad", "", ""),
        ] {
            let root = temp.path().join(id);
            let config = root.join("Windows/System32/config");
            fs::create_dir_all(&config).unwrap();
            if !edition.is_empty() {
                let mut tree = Node::default();
                let path = r"Microsoft\Windows NT\CurrentVersion";
                tree.text(path, "InstallationType", edition);
                tree.text(path, "CurrentBuildNumber", build);
                if id == "client" {
                    tree.text(path, "ProductName", "Windows 10 Enterprise");
                    // Touching the SYSTEM hive on this known client would fail.
                    fs::write(config.join("SYSTEM"), b"unreadable").unwrap();
                }
                fs::write(config.join("SOFTWARE"), hive_bytes(&tree, "SOFTWARE")).unwrap();
            } else if id == "bad" {
                fs::write(config.join("SOFTWARE"), b"broken").unwrap();
            }
            for file in [
                "Windows/NTDS/ntds.dit",
                "Windows/AppCompat/PCA/run.txt",
                "System Volume Information/Syscache.hve",
                "inetpub/test",
                "Windows/System32/sru/SRUDB.dat",
            ] {
                let path = root.join(file);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, id).unwrap();
            }
            sources.push(discovery::directory_source(&root, id, "TEST").unwrap());
        }
        let rules = Rules::load(DEFAULT_CATALOG).unwrap();
        let p = Policy::new(&rules, &Options::default()).unwrap();
        let ids = [
            "windows.registry.syscache",
            "windows.pca",
            "windows.srum",
            "windows.dc",
            "windows.iis",
        ]
        .map(str::to_owned);
        let plan = discovery::build_plan_scoped(sources, &rules, &ids, false, Some(p)).unwrap();
        assert!(plan.issues.is_empty(), "{:?}", plan.issues);
        let has = |src: &str, id: &str| {
            plan.files
                .iter()
                .any(|f| f.source_id == src && f.artifacts.iter().any(|a| a == id))
        };
        for src in ["client", "legacy", "server", "bad", "missing"] {
            assert!(has(src, "windows.iis"));
        }
        assert!(has("client", "windows.pca") && !has("client", "windows.dc"));
        assert!(has("legacy", "windows.registry.syscache") && !has("legacy", "windows.srum"));
        assert!(!has("server", "windows.pca") && has("server", "windows.dc"));
        for src in ["bad", "missing"] {
            assert!(
                has(src, "windows.dc")
                    && has(src, "windows.pca")
                    && has(src, "windows.registry.syscache")
            );
        }
        assert!(plan.coverage.iter().any(|r| r.source_id == "client"
            && r.artifact_id == "windows.dc"
            && r.status == "Excluded"
            && r.reason.contains("Requires Server")));
    }
}
