// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5

//! The Forge ZIPs are cumulative. A Full scan can include both Core and
//! Extended matches. Derive the smallest package for a public rule without
//! fetching the other ZIPs or relying on filenames or rule IDs.
use super::{Provenance, RuleSet};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ForgePackage {
    pub set: RuleSet,
    pub created: NaiveDate,
    pub policy_supported: bool,
}

impl ForgePackage {
    pub(super) fn read(source: &str, expected: Option<RuleSet>) -> Option<Self> {
        // Read only the first comment. Each upstream ruleset has its own
        // similar-looking comment later in the file.
        let prefix = &source.as_bytes()[..source.len().min(4096)];
        let end = prefix.windows(2).position(|s| s == b"*/")?;
        let header = source[..end].trim_start_matches('\u{feff}').trim_start();
        let mut lines = header.lines().map(str::trim);
        if lines.next()? != "/*" || lines.next()? != "* YARA-Forge YARA Rule Package" {
            return None;
        }
        let field = |key| {
            lines.clone().find_map(|line| {
                let (k, v) = line.strip_prefix("* ")?.split_once(':')?;
                (k == key).then(|| v.trim())
            })
        };
        let set = match field("Name")? {
            "core" => RuleSet::Core,
            "extended" => RuleSet::Extended,
            "full" => RuleSet::Full,
            _ => return None,
        };
        if expected.is_some_and(|s| s != set) {
            return None;
        }
        let policy = criteria(set);
        let number = |key| field(key)?.parse::<i64>().ok();
        Some(Self {
            set,
            created: field("Creation Date")?.parse().ok()?,
            policy_supported: field("YARA-Forge Version") == Some("0.9.1")
                && number("Minimum Quality") == Some(policy.min_quality)
                && number("Minimum Score") == Some(policy.min_score)
                && number("Force Include Importance Level") == Some(policy.include)
                && number("Force Exclude Importance Level") == Some(policy.exclude)
                && number("Minimum Age (in days)") == Some(policy.min_age),
        })
    }
}

// YARA Forge 0.9.1, main/rule_output.py and yara_rule_packages in
// https://github.com/YARAHQ/yara-forge. The header omits the maximum age.
struct Criteria {
    min_quality: i64,
    min_score: i64,
    include: i64,
    exclude: i64,
    min_age: i64,
    max_age: i64,
}

fn criteria(set: RuleSet) -> Criteria {
    match set {
        RuleSet::Core => Criteria {
            min_quality: 70,
            min_score: 65,
            include: 80,
            exclude: 50,
            min_age: 1,
            max_age: 2500,
        },
        RuleSet::Extended => Criteria {
            min_quality: 50,
            min_score: 60,
            include: 70,
            exclude: 20,
            min_age: 1,
            max_age: 5000,
        },
        RuleSet::Full => Criteria {
            min_quality: 20,
            min_score: 40,
            include: 50,
            exclude: 0,
            min_age: 0,
            max_age: 10000,
        },
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) enum Source {
    Forge(ForgePackage),
    // The archive member identifies the scanned bundle even if the
    // header is missing. It cannot tell us which subset contains a hit.
    Archive(RuleSet),
    Custom,
    #[default]
    Unknown,
}

#[derive(Deserialize)]
struct Metadata {
    date: NaiveDate,
    modified: NaiveDate,
    score: i64,
    quality: i64,
    importance: Option<i64>,
}

impl Metadata {
    fn eligible(&self, set: RuleSet, created: NaiveDate) -> bool {
        let policy = criteria(set);
        // Importance overrides all the other criteria. Omission is different
        // from an explicit zero. Use the raw score and quality, before rating.
        match self.importance {
            Some(i) if i >= policy.include => true,
            Some(i) if i < policy.exclude => false,
            _ => {
                self.quality >= policy.min_quality
                    && self.score >= policy.min_score
                    && (created - self.modified).num_days() >= policy.min_age
                    && (created - self.date).num_days() <= policy.max_age
            }
        }
    }
}

impl Source {
    pub fn from_rules(source: Option<&Provenance>) -> Self {
        let Some(p) = source else {
            return Self::Unknown;
        };
        if let Some(pack) = p.forge_package {
            Self::Forge(pack)
        } else if matches!(p.kind.as_str(), "LocalSource" | "LocalDirectory") {
            Self::Custom
        } else {
            [RuleSet::Core, RuleSet::Extended, RuleSet::Full]
                .into_iter()
                .find(|s| s.name() == p.ruleset)
                .map_or(Self::Unknown, Self::Archive)
        }
    }

    pub fn package(self) -> &'static str {
        match self {
            Self::Forge(ForgePackage { set, .. }) | Self::Archive(set) => match set {
                RuleSet::Core => "Core",
                RuleSet::Extended => "Extended",
                RuleSet::Full => "Full",
            },
            Self::Custom => "Custom",
            Self::Unknown => "Unknown",
        }
    }

    pub fn tier(self, data: &str) -> &'static str {
        let p = match self {
            Self::Forge(pack) => pack,
            Self::Custom => return "Custom",
            Self::Archive(_) | Self::Unknown => return "Unknown",
        };
        if p.set == RuleSet::Core {
            return "Core";
        }
        if !p.policy_supported {
            return "Unknown";
        }
        let Ok(m) = serde_json::from_str::<Metadata>(data) else {
            return "Unknown";
        };
        if m.eligible(RuleSet::Core, p.created) {
            "Core"
        } else if p.set == RuleSet::Extended || m.eligible(RuleSet::Extended, p.created) {
            "Extended"
        } else {
            "Full"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Days;
    use serde_json::json;

    const HEADER: &str = "/*
 * YARA-Forge YARA Rule Package
 * Name: full
 * YARA-Forge Version: 0.9.1
 * Minimum Quality: 20
 * Force Include Importance Level: 50
 * Force Exclude Importance Level: 0
 * Minimum Age (in days): 0
 * Minimum Score: 40
 * Creation Date: 2026-12-20
 */
";

    #[test]
    fn read_only_the_package_header_and_require_a_known_policy() {
        let source = format!(
            "\u{feff}{}\n/*\n * Name: core\n */",
            HEADER.replace('\n', "\r\n")
        );
        let pack = ForgePackage::read(&source, Some(RuleSet::Full)).unwrap();
        assert!(pack.policy_supported);
        assert_eq!(pack.set, RuleSet::Full);
        assert_eq!(pack.created.to_string(), "2026-12-20");
        assert!(ForgePackage::read(&source, Some(RuleSet::Core)).is_none());
        assert!(ForgePackage::read(&format!("/* unrelated */\n{source}"), None).is_none());
        assert!(ForgePackage::read(&HEADER.replace("12-20", "02-31"), None).is_none());

        let meta = r#"{"score":90,"quality":90,"date":"2026-11-01","modified":"2026-12-10"}"#;
        for changed in [
            HEADER.replace("0.9.1", "1.0.0"),
            HEADER.replace("Score: 40", "Score: 44"),
        ] {
            let rules = Source::Forge(ForgePackage::read(&changed, None).unwrap());
            assert_eq!(rules.package(), "Full");
            assert_eq!(rules.tier(meta), "Unknown");
        }
        assert_eq!(Source::Custom.tier(meta), "Custom");
        assert_eq!(Source::Unknown.tier(meta), "Unknown");
    }

    #[test]
    fn smallest_tier_uses_package_date_and_importance_overrides() {
        let mut p = ForgePackage::read(HEADER, None).unwrap();
        let rules = Source::Forge(p);
        let tier = |score: i64, quality: i64, age, modified, importance: Option<i64>| {
            let mut meta = json!({
                "score":score, "quality":quality,
                "date":p.created-Days::new(age), "modified":p.created-Days::new(modified),
            });
            if let Some(value) = importance {
                meta["importance"] = value.into();
            }
            rules.tier(&meta.to_string())
        };
        assert_eq!(tier(65, 70, 2500, 1, None), "Core");
        assert_eq!(tier(64, 70, 42, 1, None), "Extended");
        assert_eq!(tier(65, 69, 42, 1, None), "Extended");
        assert_eq!(tier(65, 70, 2501, 1, None), "Extended");
        assert_eq!(tier(60, 50, 5000, 1, None), "Extended");
        assert_eq!(tier(59, 90, 42, 1, None), "Full");
        assert_eq!(tier(65, 49, 42, 1, None), "Full");
        assert_eq!(tier(65, 70, 5001, 1, None), "Full");
        assert_eq!(tier(95, 99, 10, 0, None), "Full");
        assert_eq!(tier(90, 95, 42, 1, Some(49)), "Extended");
        assert_eq!(tier(90, 95, 42, 1, Some(19)), "Full");
        assert_eq!(tier(40, -5, 7000, 0, Some(80)), "Core");
        assert_eq!(tier(40, -5, 7000, 0, Some(70)), "Extended");
        assert_eq!(rules.tier("{}"), "Unknown");
        assert_eq!(rules.tier("bad json"), "Unknown");
        p.set = RuleSet::Extended;
        assert_eq!(
            Source::Forge(p)
                .tier(r#"{"score":40,"quality":20,"date":"2026-02-01","modified":"2026-02-02"}"#),
            "Extended"
        );
        p.set = RuleSet::Core;
        assert_eq!(Source::Forge(p).tier(""), "Core");
    }
}
