// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5
//! WMI permanent event subscriptions read from the running WMI service. The
//! repository carving of the persistence engine also works offline; the live query
//! adds the complete filter, consumer, binding and timer objects of every namespace.

use super::engine::{Finding, checks::CheckDefinition, resolver::command_target};
use anyhow::Result;
#[cfg(any(windows, test))]
use anyhow::{Context, ensure};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt::Write as _;

#[cfg(windows)]
pub const WORKER_ARG: &str = "--internal-wmi-subscriptions";
/// The stock subscription Windows creates so that the Service Control Manager can log
/// service events. It is classified by the default profile like its carved copy.
const STOCK_CONSUMER: &str = r#"NTEventLogEventConsumer.Name="SCM Event Log Consumer""#;
const STOCK_FILTER: &str = r#"__EventFilter.Name="SCM Event Log Filter""#;
const MAX_TEXT_VALUE: usize = 64 * 1024;

#[derive(Clone, Debug, Deserialize, serde::Serialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct Object {
    pub namespace: String,
    pub class: String,
    pub rel_path: String,
    // A subclass of __EventConsumer can have any name. Keep the query
    // origin separately from the object's actual class and properties.
    #[serde(default)]
    pub from_consumer_query: bool,
    #[serde(default)]
    pub properties: BTreeMap<String, Value>,
}

impl Object {
    fn text(&self, name: &str) -> String {
        match self.properties.get(name) {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" "),
            Some(Value::Null) | None => String::new(),
            Some(other) => other.to_string(),
        }
    }
    fn is_consumer(&self) -> bool {
        self.from_consumer_query || self.class.ends_with("EventConsumer")
    }
    fn is_stock(&self) -> bool {
        if !self.namespace.eq_ignore_ascii_case(r"root\subscription") {
            return false;
        }
        let stock_ref = |key, expected| {
            let path = self.text(key);
            reference_namespace(&path, &self.namespace).eq_ignore_ascii_case(&self.namespace)
                && reference(&path).eq_ignore_ascii_case(expected)
        };
        [STOCK_CONSUMER, STOCK_FILTER]
            .iter()
            .any(|stock| self.rel_path.eq_ignore_ascii_case(stock))
            || self.class == "__FilterToConsumerBinding"
                && stock_ref("Consumer", STOCK_CONSUMER)
                && stock_ref("Filter", STOCK_FILTER)
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Inventory {
    pub collected_utc: String,
    pub namespaces: u64,
    pub objects: Vec<Object>,
    /// Namespace, class and message of each query that failed.
    pub errors: Vec<(String, String, String)>,
    pub complete: bool,
}

#[cfg(any(windows, test))]
#[derive(Deserialize, serde::Serialize)]
#[serde(tag = "Kind")]
pub(super) enum Line {
    Object(Object),
    Error {
        #[serde(rename = "Namespace", default)]
        namespace: String,
        #[serde(rename = "Class", default)]
        class: String,
        #[serde(rename = "Message", default)]
        message: String,
    },
    Complete {
        #[serde(rename = "Namespaces", default)]
        namespaces: u64,
        #[serde(rename = "Objects")]
        objects: usize,
    },
}

/// Isolate native COM enumeration in a copy of this executable. A faulty provider
/// can block inside a COM call indefinitely. The parent owns the job and deadline.
#[cfg(windows)]
pub(crate) fn query(timeout: std::time::Duration) -> Result<Inventory> {
    let mut command = std::process::Command::new(std::env::current_exe()?);
    command.arg(WORKER_ARG);
    let collected_utc = crate::model::utc_now();
    let capture = crate::live_info::execute(command, timeout)?;
    let stop = capture
        .stop
        .map(|why| format!("WMI query stopped: {why}"))
        .or_else(|| {
            (!capture.success).then(|| {
                format!(
                    "WMI worker failed: {}",
                    String::from_utf8_lossy(&capture.stderr).trim()
                )
            })
        });
    let mut inventory = decode_capture(&capture.stdout, stop)?;
    inventory.collected_utc = collected_utc;
    Ok(inventory)
}

#[cfg(not(windows))]
pub(crate) fn query(_: std::time::Duration) -> Result<Inventory> {
    anyhow::bail!("Live WMI requires Windows")
}

#[cfg(any(windows, test))]
fn decode_capture(stdout: &[u8], stop: Option<String>) -> Result<Inventory> {
    // A timeout or output limit may cut a UTF-8 character or a JSON line in two.
    let complete_lines = if stop.is_some() {
        &stdout[..stdout
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |i| i + 1)]
    } else {
        stdout
    };
    let mut inventory = parse(complete_lines)?;
    if let Some(reason) = stop {
        inventory.complete = false;
        inventory
            .errors
            .push((String::new(), String::new(), reason));
    }
    Ok(inventory)
}

#[cfg(any(windows, test))]
pub(crate) fn parse(stdout: &[u8]) -> Result<Inventory> {
    let text = std::str::from_utf8(stdout).context("WMI query output is not UTF-8")?;
    let mut inventory = Inventory::default();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        ensure!(
            !inventory.complete,
            "WMI query wrote output after completing"
        );
        match serde_json::from_str::<Line>(line)
            .with_context(|| format!("Unexpected WMI query output: {line}"))?
        {
            Line::Object(object) => inventory.objects.push(object),
            Line::Error {
                namespace,
                class,
                message,
            } => inventory.errors.push((namespace, class, message)),
            Line::Complete {
                namespaces,
                objects,
            } => {
                ensure!(
                    objects == inventory.objects.len(),
                    "WMI object count mismatch"
                );
                inventory.namespaces = namespaces;
                inventory.complete = true;
            }
        }
    }
    Ok(inventory)
}

// A namespace can be local, server-qualified, or omitted. A colon inside
// a key belongs to the value, even if it follows a path separator.
fn qualified_reference(path: &str) -> Option<(&str, &str)> {
    let (prefix, relative) = path.split_once(':')?;
    if prefix.is_empty() || prefix.contains(['=', '"', '\'']) {
        return None;
    }
    let namespace = match prefix
        .strip_prefix(r"\\")
        .or_else(|| prefix.strip_prefix("//"))
    {
        Some(server_and_namespace) => server_and_namespace.split_once(['\\', '/'])?.1,
        None => prefix,
    };
    Some((namespace, relative))
}

fn reference(path: &str) -> &str {
    qualified_reference(path).map_or(path, |(_, relative)| relative)
}

/// The namespace a binding reference names, or the binding's own.
fn reference_namespace(path: &str, own: &str) -> String {
    qualified_reference(path)
        .map_or(own, |(ns, _)| ns)
        .replace('/', "\\")
}

/// `Name="SCM Event Log Consumer"` from a relative path.
fn key_name(object: Option<&Object>, rel_path: &str) -> String {
    // Prefer the decoded property. A quoted name may contain commas or
    // escaped characters that would otherwise be treated as key separators.
    if let Some(name) = object.and_then(|o| o.properties.get("Name")?.as_str()) {
        return name.to_string();
    }
    let Some((_, keys)) = rel_path.split_once('.') else {
        return String::new();
    };
    let Some(rest) = keys
        .split(',')
        .find_map(|key| key.trim().strip_prefix("Name="))
    else {
        return String::new();
    };
    rest.trim_matches('"')
        .replace(r#"\""#, "\"")
        .replace(r"\\", r"\")
}

fn clip(value: &str) -> String {
    if value.len() <= MAX_TEXT_VALUE {
        return value.to_string();
    }
    let mut end = MAX_TEXT_VALUE;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}… ({} bytes)", &value[..end], value.len())
}

/// What a consumer does, and the program or script file it starts, if any.
fn payload(consumer: &Object) -> (String, String) {
    match consumer.class.as_str() {
        "CommandLineEventConsumer" => {
            let template = consumer.text("CommandLineTemplate");
            let executable = consumer.text("ExecutablePath");
            // The finding splits a `cmd /c` style launcher from the program it starts.
            let target = if executable.is_empty() {
                template.clone()
            } else {
                executable.clone()
            };
            let shown = match (executable.is_empty(), template.is_empty()) {
                (false, false) => format!("{executable} | {template}"),
                (false, true) => executable,
                _ => template,
            };
            (shown, target)
        }
        "ActiveScriptEventConsumer" => {
            let file = consumer.text("ScriptFileName");
            let engine = consumer.text("ScriptingEngine");
            if file.is_empty() {
                (
                    format!("[{engine}] {}", clip(&consumer.text("ScriptText"))),
                    String::new(),
                )
            } else {
                (format!("[{engine}] {file}"), file)
            }
        }
        "LogFileEventConsumer" => (
            format!(
                "{} <- {}",
                consumer.text("Filename"),
                clip(&consumer.text("Text"))
            ),
            String::new(),
        ),
        "NTEventLogEventConsumer" => (
            format!(
                "{} event {}: {}",
                consumer.text("SourceName"),
                consumer.text("EventID"),
                clip(&consumer.text("InsertionStringTemplates"))
            ),
            String::new(),
        ),
        "SMTPEventConsumer" => (
            format!(
                "to {} via {}: {}",
                consumer.text("ToLine"),
                consumer.text("SMTPServer"),
                consumer.text("Subject")
            ),
            String::new(),
        ),
        _ => (
            consumer
                .properties
                .iter()
                .filter(|(k, _)| !matches!(k.as_str(), "Name" | "CreatorSID"))
                .map(|(k, _)| format!("{k}={}", clip(&consumer.text(k))))
                .collect::<Vec<_>>()
                .join(" | "),
            String::new(),
        ),
    }
}

impl Inventory {
    fn find(&self, namespace: &str, rel_path: &str) -> Option<&Object> {
        self.objects.iter().find(|o| {
            o.namespace.eq_ignore_ascii_case(namespace) && o.rel_path.eq_ignore_ascii_case(rel_path)
        })
    }

    /// Whether the service holds a subscription other than Windows' stock SCM one.
    pub(crate) fn has_persistence(&self) -> bool {
        self.objects
            .iter()
            .any(|o| o.class != "__IntervalTimerInstruction" && !o.is_stock())
    }

    /// One finding per binding, and one per consumer that no binding names, in the value
    /// format of the engine's repository carving so the same profile rules apply.
    pub(crate) fn findings(&self, check: &CheckDefinition, computer: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        let mut bound = Vec::new();
        let finding = |path: String, value: String, target: String, description: String| {
            let mut f = Finding::new(
                &check.id,
                &check.technique,
                &check.mitre_id,
                path,
                value,
                "SYSTEM",
            );
            f.computer = computer.to_string();
            f.description = description;
            f.references = check.references.join(" | ");
            f.source_file = "WMI service (live query)".into();
            f.record_status = "live".into();
            if !target.is_empty() {
                let (payload, launcher) = command_target(&target);
                f.resolve_target = payload;
                f.launcher = launcher;
            }
            f
        };
        for binding in self
            .objects
            .iter()
            .filter(|o| o.class == "__FilterToConsumerBinding")
        {
            let consumer_path = binding.text("Consumer");
            let filter_path = binding.text("Filter");
            let consumer_ns = reference_namespace(&consumer_path, &binding.namespace);
            let filter_ns = reference_namespace(&filter_path, &binding.namespace);
            let consumer_ref = reference(&consumer_path);
            let consumer = self.find(&consumer_ns, consumer_ref);
            let filter = self.find(&filter_ns, reference(&filter_path));
            let class = consumer_ref.split('.').next().unwrap_or_default();
            let mut value = format!(
                "{class} \"{}\" bound to filter \"{}\"",
                key_name(consumer, consumer_ref),
                key_name(filter, reference(&filter_path))
            );
            let mut target = String::new();
            if let Some(consumer) = consumer {
                bound.push((consumer.namespace.clone(), consumer.rel_path.clone()));
                let (shown, file) = payload(consumer);
                if !shown.is_empty() {
                    value.push_str(": ");
                    value.push_str(&shown);
                }
                target = file;
            }
            let mut description = format!(
                "Permanent WMI event subscription in {}, read from the running WMI service.",
                binding.namespace
            );
            match filter {
                Some(filter) => {
                    let _ = write!(
                        description,
                        " Filter query ({}, events from {}): {}.",
                        filter.text("QueryLanguage"),
                        filter.text("EventNamespace"),
                        clip(&filter.text("Query"))
                    );
                }
                None => description.push_str(" The bound filter was not found."),
            }
            if consumer.is_none() {
                description.push_str(" The bound consumer was not found.");
            }
            description.push_str(
                " WMI runs the consumer as SYSTEM whenever the filter's event occurs; a subscription does not prove that it ran.",
            );
            findings.push(finding(
                format!("{consumer_ns}:{consumer_ref}"),
                value,
                target,
                description,
            ));
        }
        for consumer in self.objects.iter().filter(|o| {
            o.is_consumer()
                && !bound.iter().any(|(ns, path)| {
                    ns.eq_ignore_ascii_case(&o.namespace) && path.eq_ignore_ascii_case(&o.rel_path)
                })
        }) {
            let (shown, target) = payload(consumer);
            findings.push(finding(
                format!("{}:{}", consumer.namespace, consumer.rel_path),
                format!(
                    "{} instance: {} | {shown}",
                    consumer.class,
                    key_name(Some(consumer), &consumer.rel_path)
                ),
                target,
                format!(
                    "WMI event consumer in {} that no filter binding names, read from the running WMI service. Without a binding it does not run.",
                    consumer.namespace
                ),
            ));
        }
        findings
    }

    /// The query as text: every object with all of its properties, by namespace.
    pub(crate) fn text(&self, computer: &str) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "WMI event subscriptions (live query)");
        let _ = writeln!(out, "Computer: {computer}");
        let _ = writeln!(out, "Collected (UTC): {}", self.collected_utc);
        let _ = writeln!(out, "Namespaces searched: {}", self.namespaces);
        let _ = writeln!(out, "Objects: {}", self.objects.len());
        let _ = writeln!(
            out,
            "Complete: {}",
            if self.complete && self.errors.is_empty() {
                "yes"
            } else {
                "no"
            }
        );
        let _ = writeln!(
            out,
            "Objects marked [stock] are the SCM Event Log subscription that Windows creates."
        );
        let mut namespaces: Vec<&str> = self.objects.iter().map(|o| o.namespace.as_str()).collect();
        namespaces.sort_unstable_by_key(|n| n.to_ascii_lowercase());
        namespaces.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
        let order = |class: &str| match class {
            "__EventFilter" => 0,
            "__FilterToConsumerBinding" => 2,
            c if c.ends_with("TimerInstruction") => 3,
            _ => 1,
        };
        for namespace in namespaces {
            let _ = writeln!(out, "\n== {namespace} ==");
            let mut objects: Vec<_> = self
                .objects
                .iter()
                .filter(|o| o.namespace.eq_ignore_ascii_case(namespace))
                .collect();
            objects.sort_by(|a, b| {
                (order(&a.class), a.rel_path.to_ascii_lowercase())
                    .cmp(&(order(&b.class), b.rel_path.to_ascii_lowercase()))
            });
            for object in objects {
                let _ = writeln!(
                    out,
                    "\n-- {} ({}){}",
                    object.rel_path,
                    object.class,
                    if object.is_stock() { " [stock]" } else { "" }
                );
                for name in object.properties.keys() {
                    let value = object.text(name);
                    let mut lines = value.lines();
                    let _ = writeln!(out, "   {name}: {}", lines.next().unwrap_or_default());
                    for line in lines {
                        let _ = writeln!(out, "      {line}");
                    }
                }
            }
        }
        if !self.errors.is_empty() {
            let _ = writeln!(out, "\n== Query errors ==");
            for (namespace, class, message) in &self.errors {
                let _ = writeln!(out, "   {namespace} {class}: {message}");
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Inventory {
        let lines = [
            r#"{"Kind":"Object","Namespace":"root\\subscription","Class":"__EventFilter","RelPath":"__EventFilter.Name=\"SCM Event Log Filter\"","Properties":{"Name":"SCM Event Log Filter","Query":"select * from MSFT_SCMEventLogEvent","QueryLanguage":"WQL","EventNamespace":"root\\cimv2"}}"#,
            r#"{"Kind":"Object","Namespace":"root\\subscription","Class":"NTEventLogEventConsumer","RelPath":"NTEventLogEventConsumer.Name=\"SCM Event Log Consumer\"","Properties":{"Name":"SCM Event Log Consumer","SourceName":"Service Control Manager","EventID":"0"}}"#,
            r#"{"Kind":"Object","Namespace":"root\\subscription","Class":"__FilterToConsumerBinding","RelPath":"__FilterToConsumerBinding.Consumer=\"NTEventLogEventConsumer.Name=\\\"SCM Event Log Consumer\\\"\",Filter=\"__EventFilter.Name=\\\"SCM Event Log Filter\\\"\"","Properties":{"Consumer":"NTEventLogEventConsumer.Name=\"SCM Event Log Consumer\"","Filter":"__EventFilter.Name=\"SCM Event Log Filter\""}}"#,
            r#"{"Kind":"Object","Namespace":"root\\subscription","Class":"__EventFilter","RelPath":"__EventFilter.Name=\"Updater\"","Properties":{"Name":"Updater","Query":"SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System'","QueryLanguage":"WQL","EventNamespace":"root\\cimv2","CreatorSID":"S-1-5-32-544"}}"#,
            r#"{"Kind":"Object","Namespace":"root\\subscription","Class":"CommandLineEventConsumer","RelPath":"CommandLineEventConsumer.Name=\"Updater\"","Properties":{"Name":"Updater","CommandLineTemplate":"C:\\Windows\\System32\\cmd.exe /c C:\\Users\\Public\\run.bat"}}"#,
            r#"{"Kind":"Object","Namespace":"root\\subscription","Class":"__FilterToConsumerBinding","RelPath":"__FilterToConsumerBinding.Consumer=\"CommandLineEventConsumer.Name=\\\"Updater\\\"\",Filter=\"__EventFilter.Name=\\\"Updater\\\"\"","Properties":{"Consumer":"\\\\.\\root\\subscription:CommandLineEventConsumer.Name=\"Updater\"","Filter":"__EventFilter.Name=\"Updater\""}}"#,
            r#"{"Kind":"Object","Namespace":"root\\default","Class":"ActiveScriptEventConsumer","RelPath":"ActiveScriptEventConsumer.Name=\"Orphan\"","Properties":{"Name":"Orphan","ScriptingEngine":"VBScript","ScriptFileName":"C:\\ProgramData\\x.vbs"}}"#,
            r#"{"Kind":"Error","Namespace":"root\\Interop","Class":"__EventFilter","Message":"Access denied"}"#,
            r#"{"Kind":"Complete","Namespaces":12,"Objects":7}"#,
        ];
        parse(lines.join("\n").as_bytes()).unwrap()
    }

    fn check() -> CheckDefinition {
        super::super::engine::checks::catalogue()
            .iter()
            .find(|c| c.id == "wmi_event_subscription")
            .unwrap()
            .clone()
    }

    #[test]
    fn bindings_use_the_carving_value_format_and_resolve_the_started_program() {
        let inventory = sample();
        assert!(inventory.complete);
        assert_eq!(inventory.namespaces, 12);
        assert_eq!(inventory.errors.len(), 1);
        let findings = inventory.findings(&check(), "HOST");
        assert_eq!(findings.len(), 3);
        assert!(findings[0].value.starts_with(
            r#"NTEventLogEventConsumer "SCM Event Log Consumer" bound to filter "SCM Event Log Filter""#
        ));
        let updater = &findings[1];
        assert_eq!(
            updater.path,
            r#"root\subscription:CommandLineEventConsumer.Name="Updater""#
        );
        assert!(updater.value.contains(r"C:\Users\Public\run.bat"));
        // `cmd /c` is the launcher; the script is the payload.
        assert_eq!(updater.resolve_target, r"C:\Users\Public\run.bat");
        assert!(updater.launcher.to_ascii_lowercase().contains("cmd"));
        assert!(updater.description.contains("Win32_PerfFormattedData"));
        let orphan = &findings[2];
        assert!(
            orphan
                .value
                .starts_with("ActiveScriptEventConsumer instance: Orphan")
        );
        assert_eq!(orphan.resolve_target, r"C:\ProgramData\x.vbs");
    }

    #[test]
    fn only_non_stock_objects_count_as_persistence() {
        let mut inventory = sample();
        assert!(inventory.has_persistence());
        inventory.objects.truncate(3);
        assert!(!inventory.has_persistence());
        let text = inventory.text("HOST");
        assert!(text.contains("[stock]"));
        assert!(text.contains(r"== root\subscription =="));
        assert!(text.contains("Access denied"));
        assert!(text.contains("Complete: no"));
        inventory.errors.clear();
        assert!(inventory.text("HOST").contains("Complete: yes"));
        inventory.objects[2].namespace = r"root\other".into();
        assert!(inventory.has_persistence());
    }

    #[test]
    fn namespace_qualified_bindings_and_quoted_key_values_stay_together() {
        let mut inventory = sample();
        let path = r#"CommandLineEventConsumer.Name="Reports, East: 1""#;
        inventory.objects[4].rel_path = path.into();
        inventory.objects[4]
            .properties
            .insert("Name".into(), "Reports, East: 1".into());
        let binding = &mut inventory.objects[5];
        binding.properties.insert(
            "Consumer".into(),
            format!(r"root\subscription:{path}").into(),
        );
        binding.properties.insert(
            "Filter".into(),
            r#"//./root/subscription:__EventFilter.Name="Updater""#.into(),
        );
        let rows = inventory.findings(&check(), "HOST");
        assert_eq!(
            rows.len(),
            3,
            "a bound consumer must not also appear as unbound"
        );
        let row = &rows[1];
        assert_eq!(row.path, format!(r"root\subscription:{path}"));
        assert!(
            row.value
                .contains(r#""Reports, East: 1" bound to filter "Updater""#)
        );
        assert_eq!(row.resolve_target, r"C:\Users\Public\run.bat");
        assert!(row.description.contains("Win32_PerfFormattedData"));
        let relative = r#"Example.Name="East\\Branch:1""#;
        assert_eq!(reference(relative), relative);
        assert_eq!(
            reference_namespace(relative, r"root\default"),
            r"root\default"
        );
    }

    #[test]
    fn custom_consumer_classes_do_not_need_an_eventconsumer_suffix() {
        let data = br#"{"Kind":"Object","Class":"ReportSink","Namespace":"root\\default","FromConsumerQuery":true,"RelPath":"ReportSink.Name=\"Reports\"","Properties":{"Name":"Reports"}}
{"Kind":"Complete","Namespaces":1,"Objects":1}"#;
        let inventory = parse(data).unwrap();
        let rows = inventory.findings(&check(), "HOST");
        assert_eq!(rows.len(), 1);
        assert!(rows[0].value.contains("ReportSink instance: Reports"));
        assert!(rows[0].description.contains("no filter binding"));
    }

    #[test]
    fn timeout_retains_complete_rows_before_a_truncated_utf8_character() {
        let mut data =
            br#"{"Kind":"Object","Namespace":"root","Class":"__EventFilter","RelPath":"a"}
{"Kind":"Object","Namespace":""#
                .to_vec();
        data.push(0xe3);
        let inv = decode_capture(&data, Some("Timeout".into())).unwrap();
        assert_eq!(inv.objects.len(), 1);
        assert!(!inv.complete);
        assert_eq!(inv.errors[0].2, "Timeout");
        assert!(decode_capture(&data, None).is_err());
        assert!(parse(br#"{"Kind":"Complete","Namespaces":1,"Objects":1}"#).is_err());
    }

    #[test]
    fn rejects_output_after_completion_and_malformed_lines() {
        assert!(
            parse(b"{\"Kind\":\"Complete\",\"Namespaces\":1}\n{\"Kind\":\"Complete\"}").is_err()
        );
        assert!(parse(b"not json").is_err());
        assert!(!parse(b"").unwrap().complete);
    }
}
