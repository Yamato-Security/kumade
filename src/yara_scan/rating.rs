// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5

//! YARA metadata is optional. These are Kumade's triage bands, not a verdict.
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Rating {
    pub level: &'static str,
    pub score: Option<u8>,
    pub quality: Option<i64>,
}

fn integer(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_str()?.trim().parse().ok())
}

fn explicit(value: &Value) -> Option<&'static str> {
    match value.as_str()?.trim().to_ascii_lowercase().as_str() {
        "critical" => Some("Critical"),
        "high" => Some("High"),
        "medium" => Some("Medium"),
        "low" => Some("Low"),
        "info" | "informational" => Some("Informational"),
        _ => None,
    }
}

impl Rating {
    pub(super) fn from_metadata(values: &BTreeMap<&str, Value>) -> Self {
        let field = |key: &str| {
            values.get(key).or_else(|| {
                values
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case(key))
                    .map(|(_, v)| v)
            })
        };
        let score = field("score")
            .and_then(integer)
            .filter(|n| (0..=100).contains(n))
            .map(|n| n as u8);
        // Forge quality can be negative after deductions. It describes the rule,
        // not the impact of the match, and must never influence the level.
        let quality = field("quality").and_then(integer);
        let level = field("severity")
            .and_then(explicit)
            .or_else(|| field("level").and_then(explicit))
            .unwrap_or(match score {
                Some(90..) => "Critical",
                Some(80..) => "High",
                Some(60..) => "Medium",
                Some(40..) => "Low",
                Some(_) => "Informational",
                None => "Unrated",
            });
        Self {
            level,
            score,
            quality,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn score_bands_include_their_endpoints() {
        for (score, level) in [
            (0, "Informational"),
            (39, "Informational"),
            (40, "Low"),
            (59, "Low"),
            (60, "Medium"),
            (79, "Medium"),
            (80, "High"),
            (89, "High"),
            (90, "Critical"),
            (100, "Critical"),
        ] {
            let rating = Rating::from_metadata(&BTreeMap::from([("score", json!(score))]));
            assert_eq!(
                rating,
                Rating {
                    level,
                    score: Some(score),
                    quality: None
                }
            );
        }
    }

    #[test]
    fn preserve_quality_and_prefer_known_severity_over_heuristics() {
        let mut fields = BTreeMap::from([
            ("Score", json!(" 75 ")),
            ("Quality", json!(-409)),
            ("severity", json!("Critical")),
            ("level", json!("info")),
        ]);
        assert_eq!(
            Rating::from_metadata(&fields),
            Rating {
                level: "Critical",
                score: Some(75),
                quality: Some(-409)
            }
        );
        fields.remove("severity");
        assert_eq!(Rating::from_metadata(&fields).level, "Informational");
        fields.insert("level", json!("Experimental"));
        assert_eq!(Rating::from_metadata(&fields).level, "Medium");
        fields.insert("Quality", json!("82"));
        fields.remove("Score");
        assert_eq!(
            Rating::from_metadata(&fields),
            Rating {
                level: "Unrated",
                score: None,
                quality: Some(82)
            }
        );
        for v in [
            json!(101),
            json!(-1),
            json!("low"),
            json!("1.5"),
            json!(true),
            json!(""),
            Value::Null,
        ] {
            fields.insert("Score", v);
            let r = Rating::from_metadata(&fields);
            assert_eq!(r.score, None);
            assert_eq!(r.level, "Unrated");
        }
    }
}
