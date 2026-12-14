// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5
//! Read-only local WMI enumeration. The worker accepts no namespace or WQL from
//! the caller. Each complete object is flushed before requesting the next one.

use super::wmi::{Line, Object};
use anyhow::{Result, bail};
use serde_json::Value;
use std::collections::{BTreeMap, VecDeque};
use std::io::Write;
use wmi::{AuthLevel, IWbemClassWrapper, Variant, WMIConnection, WMIError, WMIResult};

const MAX_NAMESPACES: usize = 2000;
const MAX_OBJECTS: usize = 10_000;
const CLASSES: [&str; 4] = [
    "__EventFilter",
    "__EventConsumer",
    "__FilterToConsumerBinding",
    "__TimerInstruction",
];

fn property(value: Variant) -> Result<Value> {
    match value {
        Variant::Empty | Variant::Null => Ok(Value::Null),
        Variant::String(s) => Ok(Value::String(s)),
        Variant::Bool(b) => Ok(Value::String(if b { "True" } else { "False" }.into())),
        Variant::Array(items) if items.iter().all(|v| matches!(v, Variant::UI1(_))) => {
            let bytes: Vec<_> = items
                .iter()
                .filter_map(|v| match v {
                    Variant::UI1(byte) => Some(*byte),
                    _ => None,
                })
                .collect();
            if let Some((sid, length)) = super::engine::custom::sid(&bytes, 0)
                && length == bytes.len()
            {
                return Ok(Value::String(sid));
            }
            Ok(Value::String(
                bytes
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<Vec<_>>()
                    .join("-"),
            ))
        }
        Variant::Array(items) => Ok(Value::Array(
            items.into_iter().map(property).collect::<Result<_>>()?,
        )),
        Variant::Unknown(_) => bail!("Unsupported WMI object reference"),
        Variant::Object(object) => Ok(serde_json::to_value(object)?),
        scalar => Ok(Value::String(serde_json::to_string(&scalar)?)),
    }
}

fn read_object(namespace: &str, query_class: &str, row: &IWbemClassWrapper) -> Result<Object> {
    let mut properties = BTreeMap::new();
    for name in row.list_properties()? {
        let value = property(row.get_property(&name)?)?;
        if !value.is_null() {
            properties.insert(name, value);
        }
    }
    Ok(Object {
        namespace: namespace.into(),
        class: row.class()?,
        rel_path: row.get_property("__RELPATH")?.try_into()?,
        from_consumer_query: query_class == "__EventConsumer",
        properties,
    })
}

fn error(namespace: &str, class: &str, detail: impl std::fmt::Display) -> Line {
    Line::Error {
        namespace: namespace.into(),
        class: class.into(),
        message: detail.to_string(),
    }
}

fn connect(namespace: &str) -> WMIResult<WMIConnection> {
    let connection = WMIConnection::with_namespace_path(namespace)?;
    connection.set_proxy_blanket(AuthLevel::PktPrivacy)?;
    Ok(connection)
}

fn rows(
    connection: &WMIConnection,
    class: &str,
) -> impl Iterator<Item = WMIResult<IWbemClassWrapper>> {
    // WMI may defer a query error until the enumerator is first advanced.
    let results = connection.exec_query(format!("SELECT * FROM {class}"));
    let (rows, error) = match results {
        Ok(rows) => (Some(rows), None),
        Err(e) => (None, Some(e)),
    };
    error.into_iter().map(Err).chain(rows.into_iter().flatten())
}

fn valid_child(name: &str) -> bool {
    !name.is_empty() && !matches!(name, "." | "..") && !name.contains(['/', '\\', ':', '\0'])
}

fn enumerate(mut emit: impl FnMut(Line) -> Result<()>) -> Result<()> {
    let mut queue = VecDeque::from(["root".to_owned()]);
    let mut namespaces = 0;
    let mut objects = 0;
    while let Some(namespace) = queue.pop_front() {
        namespaces += 1;
        let connection = match connect(&namespace) {
            Ok(c) => c,
            Err(e) => {
                emit(error(&namespace, "", e))?;
                continue;
            }
        };
        for child in rows(&connection, "__NAMESPACE") {
            let name: WMIResult<String> =
                child.and_then(|row| row.get_property("Name")?.try_into());
            match name {
                Ok(name) if valid_child(&name) => {
                    if namespaces + queue.len() >= MAX_NAMESPACES {
                        emit(error(&namespace, "__NAMESPACE", "Namespace limit reached"))?;
                        break;
                    }
                    queue.push_back(format!(r"{namespace}\{name}"));
                }
                Ok(_) => emit(error(&namespace, "__NAMESPACE", "Invalid child name"))?,
                Err(e) => {
                    emit(error(&namespace, "__NAMESPACE", e))?;
                    break;
                }
            }
        }
        for class in CLASSES {
            for row in rows(&connection, class) {
                let row = match row {
                    Ok(row) => row,
                    // WBEM_E_INVALID_CLASS is normal outside subscription namespaces.
                    Err(WMIError::HResultError { hres }) if hres as u32 == 0x80041010 => break,
                    Err(e) => {
                        emit(error(&namespace, class, e))?;
                        break;
                    }
                };
                if objects >= MAX_OBJECTS {
                    return emit(error(&namespace, class, "Object limit reached"));
                }
                match read_object(&namespace, class, &row) {
                    Ok(obj) => {
                        emit(Line::Object(obj))?;
                        objects += 1;
                    }
                    Err(e) => emit(error(&namespace, class, e))?,
                }
            }
        }
    }
    emit(Line::Complete {
        namespaces: namespaces as u64,
        objects,
    })
}

/// Join the multithreaded apartment and set the default COM security before the first
/// WMI connection. The `wmi` crate does this itself through `CoIncrementMTAUsage`, except
/// in builds for Rust's Windows 7 target (the Windows 8.1 and Server 2012 R2 package),
/// where it leaves COM to the caller and every connection fails with CO_E_NOTINITIALIZED.
fn initialize_com() -> Result<()> {
    use windows_sys::Win32::Foundation::RPC_E_TOO_LATE;
    use windows_sys::Win32::System::Com::{
        COINIT_MULTITHREADED, CoInitializeEx, CoInitializeSecurity, EOAC_NONE,
        RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE,
    };
    // SAFETY: reserved pointer is null; this worker process keeps its thread in the MTA.
    let result = unsafe { CoInitializeEx(std::ptr::null(), COINIT_MULTITHREADED as u32) };
    anyhow::ensure!(result >= 0, "CoInitializeEx failed: {result:#010X}");
    // SAFETY: the default process security the wmi crate sets; every optional pointer is null.
    let result = unsafe {
        CoInitializeSecurity(
            std::ptr::null_mut(),
            -1,
            std::ptr::null(),
            std::ptr::null(),
            RPC_C_AUTHN_LEVEL_DEFAULT,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            std::ptr::null(),
            EOAC_NONE as u32,
            std::ptr::null(),
        )
    };
    anyhow::ensure!(
        result >= 0 || result == RPC_E_TOO_LATE,
        "CoInitializeSecurity failed: {result:#010X}"
    );
    Ok(())
}

pub fn run_worker() -> Result<()> {
    initialize_com()?;
    let mut out = std::io::stdout().lock();
    enumerate(|line| {
        serde_json::to_writer(&mut out, &line)?;
        out.write_all(b"\n")?;
        out.flush()?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_stay_local_and_sids_and_arrays_retain_their_values() {
        assert!(valid_child("subscription"));
        for name in ["", "..", r"..\remote", "remote/child", "node:other", "\0"] {
            assert!(!valid_child(name));
        }
        let sid = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        let bytes = Variant::Array(sid.into_iter().map(Variant::UI1).collect());
        assert_eq!(property(bytes).unwrap(), "S-1-5-18");
        let values = Variant::Array(vec![Variant::String("確認".into())]);
        assert_eq!(property(values).unwrap(), serde_json::json!(["確認"]));
        let raw = Variant::Array(vec![Variant::UI1(1), Variant::UI1(255)]);
        assert_eq!(property(raw).unwrap(), "01-FF");
    }
}
