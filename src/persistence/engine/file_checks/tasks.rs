// Copyright (C) 2026 Shirofune Security Co., Ltd.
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

use super::{Check, decode_text};
use crate::persistence::engine::com::{self, Identity};
use crate::persistence::engine::context::Resolution;
use crate::persistence::engine::{Finding, TimeEvidence};
use quick_xml::NsReader;
use quick_xml::events::Event;
use quick_xml::name::ResolveResult;

const TASK_ROOT: &str = "windows/system32/tasks/";
const CACHE: &str = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache";

#[derive(Default, Debug)]
struct Action {
    kind: String,
    command: String,
    arguments: String,
    clsid: String,
    working_directory: String,
    context: String,
    principal: Principal,
}

#[derive(Default, Debug, Clone)]
struct Principal {
    id: String,
    user: String,
    group: String,
    run_level: String,
}

fn parse_task(bytes: &[u8]) -> Result<Vec<Action>, String> {
    let text = decode_text(bytes, false)?;
    let mut reader = NsReader::from_str(&text);
    reader.config_mut().check_end_names = true;
    let mut stack = Vec::<String>::new();
    let mut actions = Vec::new();
    let mut current: Option<Action> = None;
    let mut principals = Vec::<Principal>::new();
    let mut principal: Option<Principal> = None;
    let mut actions_context = String::new();
    let mut root_seen = false;
    loop {
        let (namespace, event) = reader.read_resolved_event().map_err(|e| e.to_string())?;
        let scheduler_namespace = match namespace {
            ResolveResult::Unbound => true,
            ResolveResult::Bound(ns) => {
                ns.as_ref() == "http://schemas.microsoft.com/windows/2004/02/mit/task"
            }
            ResolveResult::Unknown(prefix) => {
                return Err(format!("unbound XML namespace prefix: {prefix}"));
            }
        };
        match event {
            Event::Start(e) => {
                let tag = if scheduler_namespace {
                    e.local_name().as_ref().to_owned()
                } else {
                    "__foreign_namespace".into()
                };
                if stack.is_empty() {
                    if root_seen || tag != "Task" {
                        return Err("expected a single Task XML root".into());
                    }
                    root_seen = true;
                }
                if stack.len() >= 128 {
                    return Err("task XML nesting exceeds 128 levels".into());
                }
                if tag == "Principal" && stack == ["Task", "Principals"] {
                    let id = e
                        .try_get_attribute("id")
                        .map_err(|e| e.to_string())?
                        .map(|a| {
                            // Preserve raw attribute whitespace when resolving the context.
                            quick_xml::escape::unescape(&a.value).map(|v| v.into_owned())
                        })
                        .transpose()
                        .map_err(|e| e.to_string())?
                        .unwrap_or_default();
                    principal = Some(Principal {
                        id,
                        ..Default::default()
                    });
                }
                if tag == "Actions" && stack.last().is_some_and(|s| s == "Task") {
                    actions_context = e
                        .try_get_attribute("Context")
                        .map_err(|e| e.to_string())?
                        .map(|a| quick_xml::escape::unescape(&a.value).map(|v| v.into_owned()))
                        .transpose()
                        .map_err(|e| e.to_string())?
                        .unwrap_or_default();
                }
                if matches!(tag.as_str(), "Exec" | "ComHandler")
                    && stack.last().is_some_and(|s| s == "Actions")
                {
                    current = Some(Action {
                        kind: tag.clone(),
                        context: actions_context.clone(),
                        ..Default::default()
                    });
                }
                stack.push(tag);
            }
            Event::End(e) => {
                let tag = if scheduler_namespace {
                    e.local_name().as_ref().to_owned()
                } else {
                    "__foreign_namespace".into()
                };
                if matches!(tag.as_str(), "Exec" | "ComHandler")
                    && let Some(action) = current.take()
                {
                    actions.push(action);
                }
                if tag == "Principal"
                    && let Some(item) = principal.take()
                {
                    principals.push(item);
                }
                stack.pop();
            }
            Event::Empty(e) if stack.is_empty() => {
                if root_seen || !scheduler_namespace || e.local_name().as_ref() != "Task" {
                    return Err("expected a single Task XML root".into());
                }
                root_seen = true;
            }
            Event::Text(e) => {
                // Keep evidence line endings unchanged; XML content helpers normalize them.
                let decoded = e.into_inner();
                let decoded = quick_xml::escape::unescape(&decoded).map_err(|e| e.to_string())?;
                add_text(&stack, &mut current, &mut principal, &decoded);
            }
            Event::CData(e) => {
                let decoded = e.into_inner();
                add_text(&stack, &mut current, &mut principal, &decoded);
            }
            Event::DocType(_) => {
                return Err("DTD declarations are not accepted in task evidence".into());
            }
            Event::GeneralRef(e) => {
                let name = e.as_ref();
                let resolved = match name {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ => e.resolve_char_ref().map_err(|e| e.to_string())?,
                };
                let Some(character) = resolved else {
                    return Err(format!("unresolved entity reference in task XML: {name}"));
                };
                add_text(&stack, &mut current, &mut principal, &character.to_string());
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if !root_seen || !stack.is_empty() {
        return Err("truncated or empty task XML".into());
    }
    for action in &mut actions {
        let eligible: Vec<_> = principals
            .iter()
            .filter(|p| {
                if action.context.is_empty() {
                    principals.len() == 1
                } else {
                    p.id == action.context
                }
            })
            .collect();
        if eligible.len() == 1 {
            action.principal = eligible[0].clone();
        }
    }
    Ok(actions)
}

fn add_text(
    stack: &[String],
    action: &mut Option<Action>,
    principal: &mut Option<Principal>,
    text: &str,
) {
    if stack.len() == 4
        && stack[0] == "Task"
        && stack[1] == "Principals"
        && stack[2] == "Principal"
        && let Some(principal) = principal
    {
        let target = match stack[3].as_str() {
            "UserId" => Some(&mut principal.user),
            "GroupId" => Some(&mut principal.group),
            "RunLevel" => Some(&mut principal.run_level),
            _ => None,
        };
        if let Some(target) = target {
            target.push_str(text);
        }
    }
    if stack.len() == 4
        && stack[0] == "Task"
        && stack[1] == "Actions"
        && let Some(action) = action
    {
        let target = match stack[3].as_str() {
            "Command" if stack[2] == "Exec" => &mut action.command,
            "Arguments" if stack[2] == "Exec" => &mut action.arguments,
            "ClassId" if stack[2] == "ComHandler" => &mut action.clsid,
            "WorkingDirectory" if stack[2] == "Exec" => &mut action.working_directory,
            _ => return,
        };
        target.push_str(text);
    }
}

fn event_times(finding: &mut Finding, task_name: &str) {
    finding.time_evidence.push(TimeEvidence::EventLog {
        channel: "Security".into(),
        event_ids: vec![4698, 4699],
        match_field: "TaskName".into(),
        match_value: task_name.into(),
    });
    finding.time_evidence.push(TimeEvidence::EventLog {
        channel: "Microsoft-Windows-TaskScheduler/Operational".into(),
        event_ids: vec![106, 140, 141],
        match_field: "TaskName".into(),
        match_value: task_name.into(),
    });
}

pub(super) fn scheduled(check: &mut Check<'_>) {
    for file in check.files(|p| p.starts_with(TASK_ROOT)) {
        check.sources += 1;
        let Some(bytes) = check.read(&file, 8 * 1024 * 1024) else {
            continue;
        };
        let actions = match parse_task(&bytes) {
            Ok(actions) => actions,
            Err(e) => {
                check.issue("malformed", format!("{}: {e}", file.physical.display()));
                continue;
            }
        };
        let task_name = format!("\\{}", file.logical[TASK_ROOT.len()..].replace('/', "\\"));
        for action in actions {
            let user = action.principal.user.trim();
            let group = action.principal.group.trim();
            let access = if matches!(
                user.to_uppercase().as_str(),
                "S-1-5-18" | "NT AUTHORITY\\SYSTEM" | "SYSTEM"
            ) {
                "SYSTEM"
            } else if user.is_empty() && group.is_empty() {
                "UNKNOWN"
            } else {
                "USER"
            };
            let principal = if !user.is_empty() {
                format!("user {user}")
            } else if !group.is_empty() {
                format!("group {group} (individual user unknown)")
            } else {
                "not recorded or ambiguous".into()
            };
            let mut finding = if action.kind == "Exec" {
                let command = action.command.trim();
                if command.is_empty() {
                    continue;
                }
                let value = format!("{command} {}", action.arguments.trim())
                    .trim()
                    .to_string();
                let mut f = check.file_finding(&file, &value, access);
                f.resolve_target.clear();
                f.description = format!(
                    "Task {task_name} Exec action; principal: {}; working directory: {}. Configuration is not proof of execution.",
                    principal,
                    action.working_directory.trim()
                );
                f
            } else {
                let clsid = action.clsid.trim();
                if clsid.is_empty() {
                    continue;
                }
                let identity = if access == "SYSTEM" {
                    Identity::Machine
                } else if !user.is_empty() {
                    Identity::Principal(user)
                } else if !group.is_empty() {
                    Identity::Group(group)
                } else {
                    Identity::Unknown
                };
                let resolution = com::resolve(check.ctx, clsid, identity);
                for issue in &resolution.issues {
                    check.issue(
                        "unresolved",
                        format!("{} ComHandler {clsid}: {issue}", file.physical.display()),
                    );
                }
                let notes = resolution.notes.join("; ");
                let description = format!(
                    "Task {task_name} ComHandler class {clsid}; principal: {principal}; run level: {}. Configuration is not proof of execution. Architecture, elevation and policy affect activation. {notes}",
                    action.principal.run_level.trim()
                );
                if !resolution.servers.is_empty() {
                    for server in resolution.servers {
                        let mut f = check.file_finding(&file, &server.command, access);
                        f.resolve_target = server.target;
                        f.launcher = server.launcher;
                        if server.association_only {
                            f.resolution_status = "unresolved_com_class".into();
                        }
                        f.description = format!("{description} Registration: {}", server.source);
                        event_times(&mut f, &task_name);
                        check.scan.findings.push(f);
                    }
                    continue;
                }
                let mut f = check.file_finding(&file, clsid, access);
                f.resolve_target.clear();
                f.resolution_status = "unresolved_com_class".into();
                f.description = format!(
                    "{description} COM server unresolved; see coverage for missing or damaged evidence."
                );
                f
            };
            event_times(&mut finding, &task_name);
            check.scan.findings.push(finding);
        }
    }
}

// Some NT 6.1 task caches have no per-task SD values at all. Verify the
// evidence OS and the whole tree. A single missing value in a mixed tree,
// an empty descriptor, or missing version data must retain the warning.
fn legacy_version(v: &registry::system_info::WindowsVersion) -> bool {
    v.current_version.as_deref() == Some("6.1")
        && matches!(v.current_build.as_deref(), Some("7600" | "7601"))
        && v.major_version.is_none_or(|n| n == 6)
        && v.minor_version.is_none_or(|n| n == 1)
        && v.problems.is_empty()
}

pub(super) fn cache(check: &mut Check<'_>) {
    let Some(hive) = check.ctx.machine_hive("SOFTWARE") else {
        return;
    };
    check.sources += 1;
    let Some((tasks, problems)) = registry::software::task_cache(&hive.opened.hive) else {
        return;
    };
    let legacy_tree = check.definition.id == "hidden_scheduled_task"
        && hive.opened.log_status(false) != "not_applied"
        && problems.is_empty()
        && registry::system_info::software(&hive.opened.hive)
            .version
            .as_ref()
            .is_some_and(legacy_version)
        // Require multiple paired registrations, but a stale Tree key
        // is a separate signal covered by ghost_task, not an SD outlier.
        && tasks.iter().filter(|t| t.in_tree && t.in_tasks).take(2).count() == 2
        && tasks.iter().filter(|t| t.in_tree).all(|t| {
            t.problems.is_empty() && t.has_security_descriptor == Some(false)
        });
    for problem in problems {
        check.issue("malformed", format!("{}: {problem}", hive.path.display()));
    }
    let tasks_present = hive.opened.hive.key(&format!("{CACHE}\\Tasks")).is_some();
    let tree_present = hive.opened.hive.key(&format!("{CACHE}\\Tree")).is_some();
    let any_xml = check
        .ctx
        .files
        .iter()
        .any(|f| f.logical.to_lowercase().starts_with(TASK_ROOT));
    if check.definition.id == "ghost_task" && !any_xml {
        check.issue("not_collected","No task XML files were collected; filesystem ghost-task comparison is unavailable, so only registry counterpart inconsistencies are examined");
    }
    for task in tasks {
        for problem in &task.problems {
            check.issue(
                "malformed",
                format!("{} {}: {problem}", hive.path.display(), task.name),
            );
        }
        let task_name = task.name.trim_start_matches('\\');
        let key = if task.in_tree {
            format!("{CACHE}\\Tree\\{task_name}")
        } else {
            format!(
                "{CACHE}\\Tasks\\{}",
                task.guid.as_deref().unwrap_or("unknown")
            )
        };
        let mut anomalies = Vec::new();
        if check.definition.id == "hidden_scheduled_task" {
            if !task.in_tree {
                continue;
            }
            let Some(rawkey) = hive.opened.hive.key(&key) else {
                continue;
            };
            match rawkey.value("SD") {
                None => anomalies.push("TaskCache Tree registration has no SD value".to_string()),
                Some(v) if v.data_type() == 3 => match v.data() {
                    Ok(data) if data.is_empty() => anomalies
                        .push("TaskCache Tree registration has an empty SD value".to_string()),
                    Err(e) => {
                        check.issue("malformed", format!("{key} SD could not be decoded: {e}"))
                    }
                    _ => {}
                },
                _ => {}
            }
        } else {
            if task.in_tree && !task.in_tasks && tasks_present {
                anomalies.push("no matching TaskCache Tasks registration".to_string());
            }
            if !task.in_tree && task.in_tasks && tree_present {
                anomalies.push("no matching TaskCache Tree registration".to_string());
            }
            if any_xml {
                let path = task
                    .path
                    .as_deref()
                    .unwrap_or(&task.name)
                    .trim_start_matches('\\');
                match check.ctx.resolve(&format!("Windows/System32/Tasks/{path}")) {
                    Resolution::NotCollected=>anomalies.push("no matching XML in collected task files (may be an incomplete collection or stale built-in registration)".to_string()),
                    Resolution::Invalid(e)=>check.issue("unresolved",format!("{key}: unsafe/unreadable task path: {e}")),
                    Resolution::Ambiguous(_)=>check.issue("unresolved",format!("{key}: multiple collected XML paths match")),
                    _=>{},
                }
            }
        }
        if anomalies.is_empty() {
            continue;
        }
        let mut finding = check.finding(
            &format!("HKLM\\SOFTWARE\\{key}"),
            task.guid.as_deref().unwrap_or(&task.name),
            "SYSTEM",
        );
        finding.source_file = hive.path.display().to_string();
        finding.record_status = hive.opened.log_status(task.replayed).into();
        if legacy_tree {
            finding.legacy_task_tree = true;
            finding.technique = "Scheduled Task (Legacy TaskCache)".into();
        }
        finding.description = format!(
            "Scheduled task \\{task_name}: {}. Configuration discrepancy does not prove maliciousness or execution.",
            anomalies.join("; ")
        );
        if let Some(time) = task.tree_last_written.or(task.task_last_written) {
            finding.key_last_write =
                crate::persistence::engine::hive::filetime(time).unwrap_or_default();
        }
        event_times(&mut finding, &format!("\\{task_name}"));
        check.scan.findings.push(finding);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_task_handling_requires_matching_windows_version_and_build() {
        let mut v = registry::system_info::WindowsVersion {
            current_version: Some("6.1".into()),
            ..Default::default()
        };
        assert!(!legacy_version(&v));
        for build in ["7600", "7601"] {
            v.current_build = Some(build.into());
            assert!(legacy_version(&v));
        }
        v.major_version = Some(10);
        assert!(!legacy_version(&v));
        v.major_version = None;
        v.current_build = Some("19045".into());
        assert!(!legacy_version(&v));
        v.current_build = Some("7601".into());
        v.current_version = None;
        assert!(!legacy_version(&v));
    }

    #[test]
    fn xml_upgrade_preserves_text_cdata_entities_and_attribute_whitespace() {
        // Literal attribute whitespace must still match character references to that whitespace.
        // XML attribute normalization would change the selected principal and the finding's access.
        let xml = concat!(
            "<t:Task xmlns:t=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">",
            "<t:Principals><t:Principal id=\"Author\t\r\n&amp; &quot;准胝&quot;\">",
            "<t:UserId>S-1-5-18</t:UserId><t:RunLevel>HighestAvailable</t:RunLevel>",
            "</t:Principal><t:Principal id=\"Other\"><t:UserId>LAB\\alice</t:UserId>",
            "</t:Principal></t:Principals>",
            "<t:Actions Context=\"Author&#x9;&#13;&#10;&amp; &quot;准胝&quot;\"><t:Exec>",
            "<t:Command>C:\\Temp\\A &amp; B\\調査.exe</t:Command>",
            "<t:Arguments>--text &lt;x&gt; &quot;quoted&quot; &apos;single&apos; &#65; ",
            "&#x1F600; &amp;lt;\r\n<![CDATA[<raw>&literal;\r\n]]>end</t:Arguments>",
            "<t:WorkingDirectory>C:\\Temp&#13;&#10;Work</t:WorkingDirectory>",
            "</t:Exec></t:Actions></t:Task>"
        );
        let mut utf16 = vec![0xff, 0xfe];
        utf16.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
        for input in [xml.as_bytes(), utf16.as_slice()] {
            let actions = parse_task(input).unwrap();
            assert_eq!(actions.len(), 1);
            let action = &actions[0];
            assert_eq!(action.principal.id, "Author\t\r\n& \"准胝\"");
            assert_eq!(action.context, action.principal.id);
            assert_eq!(action.principal.user, "S-1-5-18");
            assert_eq!(action.principal.run_level, "HighestAvailable");
            assert_eq!(action.command, r"C:\Temp\A & B\調査.exe");
            assert_eq!(
                action.arguments,
                "--text <x> \"quoted\" 'single' A 😀 &lt;\r\n<raw>&literal;\r\nend"
            );
            assert_eq!(action.working_directory, "C:\\Temp\r\nWork");
        }
        for input in [
            b"<t:Task/>".as_slice(),
            b"<Task><Actions><Exec><Command>&unknown;</Command></Exec></Actions></Task>",
            b"<Task><Principals><Principal id='&unknown;'></Principal></Principals></Task>",
        ] {
            assert!(parse_task(input).is_err());
        }
    }

    #[test]
    fn utf16_and_multiple_action_types_are_preserved() {
        let xml = r#"<?xml version="1.0" encoding="UTF-16"?><Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Principals><Principal><UserId>S-1-5-18</UserId></Principal></Principals><Actions><Exec><Command>C:\A B\tool.exe</Command><Arguments>-x &amp; y</Arguments></Exec><ComHandler><ClassId>{ABC}</ClassId></ComHandler></Actions></Task>"#;
        let mut bytes = vec![0xff, 0xfe];
        bytes.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
        let actions = parse_task(&bytes).unwrap();
        assert_eq!(actions.len(), 2);
        assert_eq!(actions[0].principal.user, "S-1-5-18");
        assert_eq!(actions[0].command, r"C:\A B\tool.exe");
        assert_eq!(actions[0].arguments, "-x & y");
        assert_eq!(actions[1].clsid, "{ABC}");
    }
    #[test]
    fn malformed_and_external_entity_tasks_do_not_silently_pass() {
        assert!(parse_task(b"<Task><Actions><Exec>").is_err());
        assert!(
            parse_task(
                b"<!DOCTYPE Task [<!ENTITY x SYSTEM 'file:///etc/passwd'>]><Task>&x;</Task>"
            )
            .is_err()
        );
        assert!(parse_task(b"<Other/>").is_err());
    }
    #[test]
    fn foreign_namespace_actions_are_not_misreported_as_executable_tasks() {
        let xml=br#"<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task" xmlns:other="https://example.invalid"><Actions><other:Exec><other:Command>fake.exe</other:Command></other:Exec><Exec><Command>real.exe</Command></Exec></Actions></Task>"#;
        let actions = parse_task(xml).unwrap();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].command, "real.exe");
    }
    #[test]
    fn task_actions_select_their_principal_by_context_without_concatenating_accounts() {
        let xml = br#"<Task><Principals><Principal id="System"><UserId>S-1-5-18</UserId></Principal><Principal id="User"><UserId>LAB\alice</UserId></Principal></Principals><Actions Context="User"><ComHandler><ClassId>{ABC}</ClassId></ComHandler></Actions></Task>"#;
        let actions = parse_task(xml).unwrap();
        assert_eq!(actions[0].principal.user, r"LAB\alice");
        let xml = String::from_utf8(xml.to_vec())
            .unwrap()
            .replace("Context=\"User\"", "Context=\"Missing\"");
        assert!(
            parse_task(xml.as_bytes()).unwrap()[0]
                .principal
                .user
                .is_empty()
        );
    }
    #[test]
    fn group_principals_are_kept_separate_from_individual_users() {
        let xml = br#"<Task><Principals><Principal><GroupId>S-1-5-32-544</GroupId><RunLevel>HighestAvailable</RunLevel></Principal></Principals><Actions><ComHandler><ClassId>{ABC}</ClassId></ComHandler></Actions></Task>"#;
        let actions = parse_task(xml).unwrap();
        assert!(actions[0].principal.user.is_empty());
        assert_eq!(actions[0].principal.group, "S-1-5-32-544");
        assert_eq!(actions[0].principal.run_level, "HighestAvailable");
    }
}
