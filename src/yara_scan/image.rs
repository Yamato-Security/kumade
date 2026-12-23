// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5

//! Metadata for a matched disk image. This does not modify rule evaluation,
//! the set of matches, or the decision to acquire a file.
use crate::pe_signature::{self, Catalogs, Signature};
use boreal::memory::{Memory, Region};
use boreal::module::{
    EvalContext, Module, ModuleDataMap, ModuleUserData, Pe, ScanContext, StaticValue, Value,
};
use std::{collections::HashMap, io::Cursor};

#[derive(Default, Debug, Clone)]
pub(super) struct Details {
    pub signature: Signature,
    pub original_file_name: String,
    pub imp_hash: String,
}

pub(super) fn inspect<'a>(data: &[u8], catalogs: impl FnOnce() -> &'a Catalogs) -> Details {
    if !data.starts_with(b"MZ") {
        return Details {
            signature: Signature {
                signed: "N/A",
                evidence: "No recognized PE image",
                ..Default::default()
            },
            ..Default::default()
        };
    }
    let signature = pe_signature::inspect(&mut Cursor::new(data), data.len() as u64, catalogs);
    // Read UTF-16 resources with the bounded walker used by Persistence
    // Hunter. Never substitute a filename derived from the on-disk path.
    let mut options = goblin::pe::options::ParseOptions::default()
        .with_parse_mode(goblin::pe::options::ParseMode::Permissive)
        .with_parse_imports(false)
        .with_parse_resources(false)
        .with_parse_tls_data(false);
    options.parse_attribute_certificates = false;
    let original_file_name = goblin::pe::PE::parse_with_opts(data, &options)
        .ok()
        .and_then(|pe| crate::persistence::engine::resolver::version_original_filename(&pe, data))
        .unwrap_or_default();
    Details {
        signature,
        original_file_name,
        imp_hash: imphash(data).unwrap_or_default(),
    }
}

// Use the very same PE module as YARA, including its ordinal handling.
// This works with rule sets that never import "pe". Omit empty-import
// hashes, which would incorrectly group unrelated binaries together.
fn imphash(data: &[u8]) -> Option<String> {
    let user = ModuleUserData::default();
    let mut modules = ModuleDataMap::new(&user);
    Pe.setup_new_scan(&mut modules);
    let mut fields = HashMap::new();
    Pe.get_dynamic_values(
        &mut ScanContext {
            region: &Region {
                start: 0,
                mem: data,
            },
            module_data: &mut modules,
            process_memory: false,
        },
        &mut fields,
    );
    if !matches!(fields.get("number_of_imports"), Some(Value::Integer(n)) if *n > 0) {
        return None;
    }
    let StaticValue::Function { fun, .. } = Pe.get_static_values().remove("imphash")? else {
        return None;
    };
    let Value::Bytes(hash) = fun(
        &mut EvalContext {
            mem: &mut Memory::Direct(data),
            module_data: &modules,
            process_memory: false,
        },
        vec![],
    )?
    else {
        return None;
    };
    let text = String::from_utf8(hash).ok()?;
    (text.len() == 32 && !text.eq_ignore_ascii_case("d41d8cd98f00b204e9800998ecf8427e"))
        .then_some(text)
}
