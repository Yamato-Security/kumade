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

//! Independent registry files with controlled persistence configuration, parsed by the real
//! native hive reader. These test registry traversal and semantics, not mocks of the reader.
use super::*;
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Default)]
pub(crate) struct Node {
    children: BTreeMap<String, Node>,
    values: BTreeMap<String, (u32, Vec<u8>)>,
}
impl Node {
    pub(crate) fn put(&mut self, path: &str, name: &str, kind: u32, data: Vec<u8>) {
        let mut node = self;
        for part in path.split('\\').filter(|s| !s.is_empty()) {
            node = node.children.entry(part.to_string()).or_default();
        }
        node.values.insert(name.to_string(), (kind, data));
    }
    pub(crate) fn text(&mut self, path: &str, name: &str, data: &str) {
        self.put(path, name, 1, utf16(data));
    }
    pub(crate) fn number(&mut self, path: &str, name: &str, n: u32) {
        self.put(path, name, 4, n.to_le_bytes().to_vec());
    }
    pub(crate) fn multi(&mut self, path: &str, name: &str, values: &[&str]) {
        self.put(path, name, 7, utf16(&values.join("\0")));
    }
}
fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}
struct Builder {
    bin: Vec<u8>,
}
impl Builder {
    fn new() -> Self {
        Self { bin: vec![0; 32] }
    }
    fn cell(&mut self, data: &[u8]) -> u32 {
        let p = self.bin.len();
        let size = (data.len() + 4).next_multiple_of(8);
        self.bin.extend((-(size as i32)).to_le_bytes());
        self.bin.extend(data);
        self.bin.resize(p + size, 0);
        p as u32
    }
    fn key(&mut self, name: &str, node: &Node, root: bool) -> u32 {
        let children: Vec<_> = node
            .children
            .iter()
            .map(|(n, c)| self.key(n, c, false))
            .collect();
        let mut values = vec![];
        for (n, (kind, raw)) in &node.values {
            let (len, ptr) = if raw.len() <= 4 {
                let mut a = [0; 4];
                a[..raw.len()].copy_from_slice(raw);
                (0x80000000 | raw.len() as u32, u32::from_le_bytes(a))
            } else {
                (raw.len() as u32, self.cell(raw))
            };
            let mut v = vec![0; 0x14];
            v[..2].copy_from_slice(b"vk");
            let name_bytes: Vec<_> = if n.is_ascii() {
                n.as_bytes().to_vec()
            } else {
                n.encode_utf16().flat_map(u16::to_le_bytes).collect()
            };
            v[2..4].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            v[4..8].copy_from_slice(&len.to_le_bytes());
            v[8..12].copy_from_slice(&ptr.to_le_bytes());
            v[12..16].copy_from_slice(&kind.to_le_bytes());
            v[16..18].copy_from_slice(&u16::from(n.is_ascii()).to_le_bytes());
            v.extend(name_bytes);
            values.push(self.cell(&v));
        }
        let sub = if children.is_empty() {
            u32::MAX
        } else {
            let mut list = b"li".to_vec();
            list.extend((children.len() as u16).to_le_bytes());
            for p in &children {
                list.extend(p.to_le_bytes());
            }
            self.cell(&list)
        };
        let val = if values.is_empty() {
            u32::MAX
        } else {
            self.cell(
                &values
                    .iter()
                    .flat_map(|v| v.to_le_bytes())
                    .collect::<Vec<_>>(),
            )
        };
        let mut k = vec![0; 0x4c];
        k[..2].copy_from_slice(b"nk");
        k[2..4].copy_from_slice(&(if root { 0x2c_u16 } else { 0x20 }).to_le_bytes());
        k[4..12].copy_from_slice(&132888278320000000u64.to_le_bytes());
        for (p, v) in [
            (0x10, u32::MAX),
            (0x14, children.len() as u32),
            (0x1c, sub),
            (0x20, u32::MAX),
            (0x24, values.len() as u32),
            (0x28, val),
            (0x2c, u32::MAX),
            (0x30, u32::MAX),
        ] {
            k[p..p + 4].copy_from_slice(&v.to_le_bytes());
        }
        k[0x48..0x4a].copy_from_slice(&(name.len() as u16).to_le_bytes());
        k.extend(name.as_bytes());
        self.cell(&k)
    }
    fn hive(mut self, node: &Node, name: &str) -> Vec<u8> {
        let root = self.key("ROOT", node, true);
        let size = (self.bin.len() + 8).next_multiple_of(4096);
        let remain = size - self.bin.len();
        self.bin.extend((remain as i32).to_le_bytes());
        self.bin.resize(size, 0);
        self.bin[..4].copy_from_slice(b"hbin");
        self.bin[8..12].copy_from_slice(&(size as u32).to_le_bytes());
        let mut h = vec![0; 4096];
        h[..4].copy_from_slice(b"regf");
        for (p, v) in [
            (4, 1u32),
            (8, 1),
            (20, 1),
            (24, 5),
            (32, 1),
            (36, root),
            (40, size as u32),
        ] {
            h[p..p + 4].copy_from_slice(&v.to_le_bytes());
        }
        for (i, b) in utf16(name).into_iter().take(64).enumerate() {
            h[0x30 + i] = b;
        }
        let sum = (0..508).step_by(4).fold(0u32, |a, i| {
            a ^ u32::from_le_bytes(h[i..i + 4].try_into().unwrap())
        });
        h[508..512].copy_from_slice(&sum.to_le_bytes());
        h.extend(self.bin);
        h
    }
}
/// Kumade: the bytes of a native hive holding `tree`, for the collector's own tests.
pub(crate) fn hive_bytes(tree: &Node, kind: &str) -> Vec<u8> {
    Builder::new().hive(tree, kind)
}
fn save(root: &Path, kind: &str, tree: &Node) {
    let path = if kind == "NTUSER.DAT" {
        root.join("Users/fixture/NTUSER.DAT")
    } else if kind == "USRCLASS.DAT" {
        root.join("Users/fixture/AppData/Local/Microsoft/Windows/UsrClass.dat")
    } else {
        root.join("Windows/System32/config").join(kind)
    };
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, Builder::new().hive(tree, kind)).unwrap();
}

#[test]
fn every_declarative_check_reads_real_native_hive() {
    for check in catalogue()
        .iter()
        .filter(|c| c.implementation == "declarative" || c.id.starts_with("winlogon_"))
    {
        let t = &check.targets[0];
        let dir = tempfile::tempdir().unwrap();
        let mut tree = Node::default();
        let (kind, path) = if t.scope == "HKU" {
            ("NTUSER.DAT", t.path.clone())
        } else {
            let (k, p) = t.path.split_once('\\').unwrap();
            (k, p.replace("{controlset}", "ControlSet001"))
        };
        let path = if t.recurse {
            join(&[&path, "fixture-entry"])
        } else {
            path
        };
        let value_name = if t.values == "*" {
            "FixtureValue"
        } else if t.values == "(Default)" {
            ""
        } else {
            &t.values
        };
        tree.text(&path, value_name, r"C:\fixture.exe");
        save(dir.path(), kind, &tree);
        let ctx = Context::open(dir.path(), true).unwrap();
        let mut run = CheckRun::new(&ctx, check);
        run.declarative();
        assert!(
            !run.findings.is_empty(),
            "{} did not read its declared native hive target {}",
            check.id,
            path
        );
        assert!(run.findings.iter().any(|f| f.value == r"C:\fixture.exe"));
        assert!(
            run.findings
                .iter()
                .all(|f| !f.source_file.is_empty() && !f.key_last_write.is_empty())
        );
    }
}

#[test]
fn custom_checks_find_controlled_native_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let mut sw = Node::default();
    let mut sys = Node::default();
    let mut user = Node::default();
    let mut classes = Node::default();
    let mut sam = Node::default();
    let id = "{11111111-1111-1111-1111-111111111111}";
    let server = join(&[r"Classes\CLSID", id, "InprocServer32"]);
    sw.text(&server, "", r"C:\fixture.dll");
    for p in [
        r"Microsoft\Active Setup\Installed Components\fixture",
        r"Wow6432Node\Microsoft\Active Setup\Installed Components\fixture",
    ] {
        sw.text(p, "StubPath", r"C:\fixture.exe");
    }
    sw.text(
        r"Microsoft\Windows\CurrentVersion\App Paths\fixture.exe",
        "",
        r"C:\fixture.exe",
    );
    sw.text(
        r"Microsoft\Windows NT\CurrentVersion\Windows",
        "AppInit_DLLs",
        "bad.dll other.dll",
    );
    sw.number(
        r"Microsoft\Windows NT\CurrentVersion\Windows",
        "LoadAppInit_DLLs",
        0,
    );
    sw.text(
        r"Microsoft\Windows NT\CurrentVersion\Accessibility\ATs\fixture",
        "StartExe",
        r"C:\fixture.exe",
    );
    user.text(
        r"Software\Microsoft\Windows NT\CurrentVersion\Accessibility",
        "Configuration",
        "fixture",
    );
    sw.text(&join(&[r"Microsoft\AMSI\Providers", id]), "", "");
    sw.text(
        &join(&[
            r"Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects",
            id,
        ]),
        "",
        "",
    );
    sw.text(
        r"Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches\fixture",
        "",
        id,
    );
    sw.text(
        r"Microsoft\Windows\CurrentVersion\Explorer\AppKey\99",
        "ShellExecute",
        r"C:\fixture.exe",
    );
    sw.text(
        r"Classes\Directory\shellex\ContextMenuHandlers\fixture",
        "",
        id,
    );
    sw.text(
        r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TelemetryController\fixture",
        "Binary",
        "bad.dll",
    );
    let ifeo =
        r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options\fixture.exe\nested";
    for n in ["Debugger", "VerifierDlls"] {
        sw.text(ifeo, n, r"C:\fixture.dll");
    }
    sw.text(
        r"Microsoft\Windows NT\CurrentVersion\SilentProcessExit\fixture.exe",
        "MonitorProcess",
        r"C:\fixture.exe",
    );
    user.text(r"Control Panel\Desktop", "SCRNSAVE.EXE", r"C:\fixture.scr");
    sys.text(
        r"ControlSet001\Control\ContentIndex\Language\fixture",
        "DLLOverridePath",
        r"C:\fixture.dll",
    );
    sys.text(
        r"ControlSet001\Control\Session Manager\KnownDLLs",
        "fixture",
        "fixture.dll",
    );
    sys.multi(
        r"ControlSet001\Control\Session Manager",
        "ExcludeFromKnownDlls",
        &["fixture.dll"],
    );
    sys.number(
        r"ControlSet001\Control\Session Manager",
        "SafeDllSearchMode",
        0,
    );
    for n in [
        "DOTNET_STARTUP_HOOKS",
        "COR_PROFILER_PATH",
        "CORECLR_PROFILER_PATH",
    ] {
        sys.text(
            r"ControlSet001\Control\Session Manager\Environment",
            n,
            r"C:\fixture.dll",
        );
    }
    sys.number(r"ControlSet001\Control\Lsa", "DsrmAdminLogonBehavior", 2);
    sys.multi(
        r"ControlSet001\Control\Lsa",
        "Notification Packages",
        &["fixture"],
    );
    let svc = r"ControlSet001\Services\fixture";
    sys.text(svc, "ImagePath", r"C:\fixture.exe");
    sys.text(svc, "FailureCommand", r"C:\recovery.cmd");
    sys.text(&join(&[svc, "Parameters"]), "ServiceDll", r"C:\fixture.dll");
    sys.text(
        &join(&[svc, "NetworkProvider"]),
        "ProviderPath",
        r"C:\fixture.dll",
    );
    sw.text(
        r"Microsoft\Terminal Server Client\Default\AddIns\fixture",
        "Name",
        "fixture.dll",
    );
    sw.text(
        r"Microsoft\Windows NT\CurrentVersion\MiniDumpAuxiliaryDlls",
        "trigger.dll",
        "fixture.dll",
    );
    sw.number(
        r"Microsoft\Windows\Windows Error Reporting\RuntimeExceptionHelperModules",
        r"C:\fixture.dll",
        0,
    );
    sw.number(
        r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Custom\fixture.exe",
        "fixture.sdb",
        0,
    );
    sw.text(
        r"Microsoft\Office\ClickToRun\REGISTRY\MACHINE\Software\Microsoft\Office\16.0\Common\AI",
        "fixture",
        "bad.dll",
    );
    sw.text(
        r"Microsoft\Office\16.0\Word",
        "WwlibtDll",
        r"C:\fixture.dll",
    );
    sw.text(
        r"Microsoft\Office\16.0\Word\Addins\fixture",
        "Manifest",
        r"C:\fixture.vsto",
    );
    user.text(
        r"Software\Microsoft\Office\16.0\Outlook\WebView\Inbox",
        "URL",
        "https://fixture.invalid/",
    );
    sw.text(
        r"Classes\CLSID\{13B4E945-2B11-4B60-94A9-B6CDE52F6F93}\InprocServer32",
        "",
        r"C:\fixture.dll",
    );
    sw.text(r"Classes\.txt\shell\open\command", "", r"C:\fixture.exe %1");
    sw.text(r"Classes\http\shell\open\command", "", r"C:\fixture.exe %1");
    sw.text(&join(&[r"Classes\CLSID", id, "TreatAs"]), "", id);
    classes.text(
        r"TypeLib\{22222222-2222-2222-2222-222222222222}\1.0\0\win32",
        "",
        r"C:\fixture.dll\1",
    );
    sw.number(
        r"Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList",
        "fixture",
        0,
    );
    sw.text(
        r"Microsoft\Windows\CurrentVersion\RunOnceEx\001\nested",
        "Command",
        r"C:\fixture.exe",
    );
    sw.text(r"Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnceEx\001","Command",r"C:\fixture.exe");
    let mut f = vec![0; 0x50];
    f[0x30..0x34].copy_from_slice(&500u32.to_le_bytes());
    sam.put(r"SAM\Domains\Account\Users\000003E8", "F", 3, f);
    for (kind, tree) in [
        ("SOFTWARE", &sw),
        ("SYSTEM", &sys),
        ("NTUSER.DAT", &user),
        ("USRCLASS.DAT", &classes),
        ("SAM", &sam),
    ] {
        save(dir.path(), kind, tree);
    }
    let ctx = Context::open(dir.path(), true).unwrap();
    let results = run(&ctx);
    let ids: BTreeSet<_> = results
        .findings
        .iter()
        .map(|f| f.check_id.as_str())
        .collect();
    for check in catalogue().iter().filter(|c| {
        c.implementation == "custom"
            && !FILE_CHECKS.contains(&c.id.as_str())
            && !c.id.starts_with("winlogon_")
            && c.id != "admin_group_membership"
    }) {
        assert!(
            ids.contains(check.id.as_str()),
            "Custom registry check {} did not find its native fixture",
            check.id
        );
    }
    let appinit = results
        .findings
        .iter()
        .filter(|f| f.check_id == "appinit_dlls")
        .collect::<Vec<_>>();
    assert_eq!(appinit.len(), 2);
    assert!(appinit.iter().all(|f| f.value.contains("INACTIVE")));
    let lsa = results
        .findings
        .iter()
        .find(|f| f.check_id == "lsa_password_filter")
        .unwrap();
    assert_eq!(lsa.resolve_target, r"Windows\System32\fixture.dll");
}

#[test]
fn missing_hives_are_not_reported_as_complete_clean_checks() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = Context::open(dir.path(), true).unwrap();
    let scan = run(&ctx);
    assert!(scan.findings.is_empty());
    assert!(scan.coverage.iter().all(|c| c.status == "not_collected"));
}

fn binary_sid(parts: &[u32]) -> Vec<u8> {
    let mut b = vec![1, parts.len() as u8, 0, 0, 0, 0, 0, 5];
    for n in parts {
        b.extend(n.to_le_bytes());
    }
    b
}
#[test]
fn administrator_membership_ignores_valid_groups_and_foreign_accounts() {
    let dir = tempfile::tempdir().unwrap();
    let mut sam = Node::default();
    let mut sw = Node::default();
    sam.put(r"SAM\Domains\Account", "V", 3, binary_sid(&[21, 1, 2, 3]));
    let name = utf16("hidden-admin");
    let mut v = vec![0; 0xcc];
    v[0x10..0x14].copy_from_slice(&(name.len() as u32).to_le_bytes());
    v.extend(name);
    sam.put(r"SAM\Domains\Account\Users\000003E8", "V", 3, v);
    sam.number(r"SAM\Domains\Account\Groups\000003EB", "fixture", 0);
    let mut members = vec![];
    for parts in [
        [21, 1, 2, 3, 1000],
        [21, 1, 2, 3, 1001],
        [21, 1, 2, 3, 1003],
        [21, 9, 9, 9, 1002],
    ] {
        members.extend(binary_sid(&parts));
    }
    let mut c = vec![0; 0x34];
    c[0x2c..0x30].copy_from_slice(&(members.len() as u32).to_le_bytes());
    c.extend(members);
    sam.put(r"SAM\Domains\Builtin\Aliases\00000220", "C", 3, c);
    sw.number(
        r"Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList",
        "hidden-admin",
        0,
    );
    save(dir.path(), "SAM", &sam);
    save(dir.path(), "SOFTWARE", &sw);
    let ctx = Context::open(dir.path(), true).unwrap();
    let scan = run(&ctx);
    let findings: Vec<_> = scan
        .findings
        .iter()
        .filter(|f| f.check_id == "admin_group_membership")
        .collect();
    assert_eq!(findings.len(), 2);
    assert!(findings.iter().any(|f| f.value.contains("hidden-admin")));
    assert!(
        findings
            .iter()
            .any(|f| f.value.contains("1001") && f.value.contains("no account or group"))
    );
    assert!(
        findings
            .iter()
            .all(|f| !f.value.contains("1003") && !f.value.contains("1002"))
    );
}

fn save_user_classes(root: &Path, user: &str, tree: &Node) {
    let p = root
        .join("Users")
        .join(user)
        .join("AppData/Local/Microsoft/Windows/UsrClass.dat");
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, Builder::new().hive(tree, "UsrClass.dat")).unwrap();
}
#[test]
fn treat_as_resolves_same_users_server_before_machine_and_never_other_users() {
    let dir = tempfile::tempdir().unwrap();
    let mut sw = Node::default();
    let mut alice = Node::default();
    let mut bob = Node::default();
    let source = "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}";
    let target = "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}";
    alice.text(&join(&["CLSID", source, "TreatAs"]), "", target);
    bob.text(
        &join(&["CLSID", target, "InprocServer32"]),
        "",
        r"C:\BobPrivate.dll",
    );
    save_user_classes(dir.path(), "Alice", &alice);
    save_user_classes(dir.path(), "Bob", &bob);
    let ctx = Context::open(dir.path(), true).unwrap();
    let scan = run(&ctx);
    let alice_finding = scan
        .findings
        .iter()
        .find(|f| {
            f.check_id == "com_treat_as" && f.path.contains("Alice") && f.path.ends_with("TreatAs")
        })
        .unwrap();
    assert_eq!(alice_finding.resolve_target, "");
    sw.text(
        &join(&[r"Classes\CLSID", target, "InprocServer32"]),
        "",
        r"C:\Machine.dll",
    );
    alice.text(
        &join(&["CLSID", target, "InprocServer32"]),
        "",
        r"C:\AlicePrivate.dll",
    );
    save(dir.path(), "SOFTWARE", &sw);
    save_user_classes(dir.path(), "Alice", &alice);
    let ctx = Context::open(dir.path(), true).unwrap();
    let scan = run(&ctx);
    let alice_finding = scan
        .findings
        .iter()
        .find(|f| {
            f.check_id == "com_treat_as" && f.path.contains("Alice") && f.path.ends_with("TreatAs")
        })
        .unwrap();
    assert_eq!(alice_finding.resolve_target, r"C:\AlicePrivate.dll");
}

#[test]
fn damaged_registry_values_produce_partial_coverage() {
    let dir = tempfile::tempdir().unwrap();
    let mut sw = Node::default();
    sw.put(
        r"Microsoft\Windows\CurrentVersion\App Paths\fixture.exe",
        "",
        4,
        vec![1, 2, 3],
    );
    save(dir.path(), "SOFTWARE", &sw);
    let ctx = Context::open(dir.path(), true).unwrap();
    let scan = run(&ctx);
    let coverage = scan
        .coverage
        .iter()
        .find(|c| c.check_id == "app_paths")
        .unwrap();
    assert_eq!(coverage.status, "partial");
    assert!(coverage.detail.contains("3 bytes"));
}

#[test]
fn winlogon_comma_separated_commands_resolve_separately() {
    let dir = tempfile::tempdir().unwrap();
    let mut sw = Node::default();
    sw.text(
        r"Microsoft\Windows NT\CurrentVersion\Winlogon",
        "Userinit",
        r"C:\Windows\system32\userinit.exe, C:\bad.exe,,",
    );
    save(dir.path(), "SOFTWARE", &sw);
    let ctx = Context::open(dir.path(), true).unwrap();
    let scan = run(&ctx);
    let values: Vec<_> = scan
        .findings
        .iter()
        .filter(|f| f.check_id == "winlogon_userinit")
        .map(|f| f.value.as_str())
        .collect();
    assert_eq!(
        values,
        vec![r"C:\Windows\system32\userinit.exe", r"C:\bad.exe"]
    );
}

#[test]
fn alternate_shell_uses_active_control_set_and_rates_only_the_default_as_inventory() {
    let check = catalogue()
        .iter()
        .find(|c| c.id == "safe_mode_alternate_shell")
        .unwrap();
    let profile = crate::persistence::engine::profile::Profile::load(None, catalogue()).unwrap();
    for (shell, expected) in [
        (None, None),
        (Some("CmD.ExE"), Some("INFO")),
        (Some("cmd.exe /?"), Some("MEDIUM")),
        (Some(r"C:\Tools\cmd.exe"), Some("MEDIUM")),
        (Some("review.exe"), Some("MEDIUM")),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut system = Node::default();
        system.number("Select", "Current", 2);
        system.text(
            r"ControlSet001\Control\SafeBoot",
            "AlternateShell",
            "stale.exe",
        );
        system.number(
            r"ControlSet002\Control\SafeBoot\Option",
            "UseAlternateShell",
            1,
        );
        if let Some(value) = shell {
            system.text(r"ControlSet002\Control\SafeBoot", "AlternateShell", value);
        }
        save(dir.path(), "SYSTEM", &system);
        let ctx = Context::open(dir.path(), true).unwrap();
        let mut scan = run_definitions(&ctx, std::slice::from_ref(check));
        assert_eq!(scan.findings.len(), usize::from(shell.is_some()));
        if let Some(row) = scan.findings.first_mut() {
            assert_eq!(Some(row.value.as_str()), shell);
            profile.classify(row);
            assert_eq!(Some(row.severity.as_str()), expected);
        }
    }
}

#[test]
fn selected_checks_do_not_execute_other_registry_checks() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = Context::open(dir.path(), true).unwrap();
    let check = catalogue()
        .iter()
        .find(|c| c.id == "run_keys")
        .unwrap()
        .clone();
    let scan = run_definitions(&ctx, &[check]);
    assert_eq!(scan.coverage.len(), 1);
    assert_eq!(scan.coverage[0].check_id, "run_keys");
    assert!(scan.findings.is_empty());
}

#[test]
fn cyclic_ifeo_key_is_reported_as_partial_without_duplicate_findings() {
    let dir = tempfile::tempdir().unwrap();
    let mut sw = Node::default();
    let base = r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    let image = join(&[base, "fixture.exe"]);
    sw.text(&image, "Debugger", r"C:\fixture.exe");
    sw.text(&join(&[&image, "unused-child"]), "", "");
    let mut bytes = Builder::new().hive(&sw, "SOFTWARE");
    let (hive, _) = registry::Hive::open(bytes.clone(), &[]).unwrap();
    let offset = hive.key(&image).unwrap().offset();
    let key_start = 4096 + offset as usize + 4;
    let list = u32::from_le_bytes(
        bytes[key_start + 0x1c..key_start + 0x20]
            .try_into()
            .unwrap(),
    );
    // Make fixture.exe's sole child point back to its IFEO parent. This is a
    // two-key cycle; immediate self-links are already rejected by the hive reader.
    let entry = 4096 + list as usize + 8;
    let parent_offset = hive.key(base).unwrap().offset();
    bytes[entry..entry + 4].copy_from_slice(&parent_offset.to_le_bytes());
    let p = dir.path().join("Windows/System32/config/SOFTWARE");
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, bytes).unwrap();
    let ctx = Context::open(dir.path(), true).unwrap();
    let check = catalogue()
        .iter()
        .find(|c| c.id == "ifeo_debugger")
        .unwrap()
        .clone();
    let scan = run_definitions(&ctx, &[check]);
    assert_eq!(scan.findings.len(), 1);
    assert_eq!(scan.coverage[0].status, "partial");
    assert!(scan.coverage[0].detail.contains("cycle"));
}

#[test]
fn shared_service_images_cannot_date_a_different_services_installation() {
    use super::super::TimeEvidence;
    let dir = tempfile::tempdir().unwrap();
    let mut sys = Node::default();
    sys.number("Select", "Current", 1);
    sys.text(
        r"ControlSet001\Services\FirstService",
        "ImagePath",
        r"%SystemRoot%\System32\svchost.exe -k netsvcs",
    );
    sys.text(
        r"ControlSet001\Services\LaterService",
        "ImagePath",
        r#""C:\Windows\System32\SVCHOST.EXE"   -k NETSVCS"#,
    );
    sys.text(
        r"ControlSet001\Services\UniqueService",
        "ImagePath",
        r"C:\Unique\service.exe --standalone",
    );
    sys.text(
        r"ControlSet002\Services\InactiveService",
        "ImagePath",
        r"C:\Unique\service.exe --standalone",
    );
    save(dir.path(), "SYSTEM", &sys);
    let ctx = Context::open(dir.path(), true).unwrap();
    let check = catalogue()
        .iter()
        .find(|c| c.id == "windows_service_image_path")
        .unwrap()
        .clone();
    let scan = run_definitions(&ctx, &[check]);
    assert_eq!(scan.findings.len(), 3);
    for finding in scan.findings {
        let image_descriptors = finding
            .time_evidence
            .iter()
            .filter(
                |t| matches!(t,TimeEvidence::EventLog{match_field,..} if match_field=="ImagePath"),
            )
            .count();
        if finding.path.contains("UniqueService") {
            assert_eq!(image_descriptors, 1);
        } else {
            assert_eq!(image_descriptors, 0);
        }
        assert!(finding.time_evidence.iter().any(
            |t| matches!(t,TimeEvidence::EventLog{match_field,..} if match_field=="ServiceName")
        ));
    }
}

#[test]
fn unicode_registry_content_cannot_abort_persistence_or_timeline() {
    let dir = tempfile::tempdir().unwrap();
    let mut classes = Node::default();
    classes.text(r"TypeLib\{fixture}\1.0\0\win32", "", "K%APPDATA%\\evil.dll");
    save(dir.path(), "USRCLASS.DAT", &classes);
    let mut sw = Node::default();
    sw.text(
        r"Microsoft\Windows\CurrentVersion\Run",
        "K\\CurrentControlSet\\x",
        r"C:\agent.exe",
    );
    sw.text(
        r"Microsoft\Windows\CurrentVersion\Run",
        "K\\ControlSet001\\x",
        r"C:\agent2.exe",
    );
    save(dir.path(), "SOFTWARE", &sw);
    let ctx = Context::open(dir.path(), true).unwrap();
    let mut scan = run(&ctx);
    assert!(scan.findings.iter().any(|f| f.check_id == "typelib_hijack"
        && f.resolve_target.contains(r"Users\fixture\AppData\Roaming")));
    assert!(scan.findings.iter().any(|f| f.path.contains('K')));
    crate::persistence::engine::timeline::enrich(&ctx, &mut scan.findings, None);
}

#[test]
fn canonical_hives_cannot_be_replaced_by_user_writable_decoys_or_shadow_copies() {
    let dir = tempfile::tempdir().unwrap();
    let mut real = Node::default();
    real.text(
        r"Microsoft\Windows\CurrentVersion\Run",
        "Real",
        r"C:\real.exe",
    );
    save(dir.path(), "SOFTWARE", &real);
    let mut user = Node::default();
    user.text(
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        "Real",
        r"C:\user.exe",
    );
    save(dir.path(), "NTUSER.DAT", &user);
    let mut decoy = Node::default();
    decoy.text(
        r"Microsoft\Windows\CurrentVersion\Run",
        "Decoy",
        r"C:\decoy.exe",
    );
    for path in [
        "Users/Public/Documents/C/Windows/System32/config/SOFTWARE",
        "Users/fixture/AppData/Local/Temp/NTUSER.DAT",
        "uploads/auto/%5C%5C%3F%5CGLOBALROOT%5CDevice%5CHarddiskVolumeShadowCopy1/Users/fixture/NTUSER.DAT",
    ] {
        let path = dir.path().join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let kind = if path.ends_with("SOFTWARE") {
            "SOFTWARE"
        } else {
            "NTUSER.DAT"
        };
        std::fs::write(path, Builder::new().hive(&decoy, kind)).unwrap();
    }
    let ctx = Context::open(dir.path(), true).unwrap();
    assert_eq!(ctx.hives.len(), 2);
    let scan = run(&ctx);
    assert!(scan.findings.iter().any(|f| f.value == r"C:\real.exe"));
    assert!(scan.findings.iter().any(|f| f.value == r"C:\user.exe"));
    assert!(!scan.findings.iter().any(|f| f.value == r"C:\decoy.exe"));
}

#[test]
fn canonical_hive_is_preferred_and_bad_copy_can_fall_back_to_explicit_export() {
    let dir = tempfile::tempdir().unwrap();
    let mut real = Node::default();
    real.text(
        r"Microsoft\Windows\CurrentVersion\Run",
        "Real",
        r"C:\real.exe",
    );
    save(dir.path(), "SOFTWARE", &real);
    std::fs::write(dir.path().join("SOFTWARE"), b"bad exported copy").unwrap();
    let ctx = Context::open(dir.path(), true).unwrap();
    assert!(
        ctx.machine_hive("SOFTWARE")
            .unwrap()
            .path
            .ends_with("Windows/System32/config/SOFTWARE")
    );
    std::fs::write(
        dir.path().join("Windows/System32/config/SOFTWARE"),
        b"bad canonical copy",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("SOFTWARE"),
        Builder::new().hive(&real, "SOFTWARE"),
    )
    .unwrap();
    let ctx = Context::open(dir.path(), true).unwrap();
    assert_eq!(
        ctx.machine_hive("SOFTWARE").unwrap().path,
        dir.path().join("SOFTWARE").canonicalize().unwrap()
    );
    assert!(ctx.issues.iter().any(|i| i.contains("Cannot parse hive")));
}

#[test]
fn a_volume_named_windows_retains_machine_hives_and_user_hives() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("windows");
    let mut sw = Node::default();
    sw.text(
        r"Microsoft\Windows\CurrentVersion\Run",
        "Probe",
        r"C:\probe.exe",
    );
    save(&root, "SOFTWARE", &sw);
    save(&root, "NTUSER.DAT", &Node::default());
    let ctx = Context::open(&root, true).unwrap();
    assert!(ctx.machine_hive("SOFTWARE").is_some());
    assert_eq!(ctx.hives.len(), 2);
    assert!(
        run(&ctx)
            .findings
            .iter()
            .any(|f| f.value == r"C:\probe.exe")
    );
}

#[test]
fn memory_budget_keeps_machine_hives_and_file_checks_and_reports_skips() {
    let dir = tempfile::tempdir().unwrap();
    save(dir.path(), "SYSTEM", &Node::default());
    save(dir.path(), "SOFTWARE", &Node::default());
    save(dir.path(), "NTUSER.DAT", &Node::default());
    let profile = dir
        .path()
        .join("Users/fixture/Documents/PowerShell/profile.ps1");
    std::fs::create_dir_all(profile.parent().unwrap()).unwrap();
    std::fs::write(&profile, "Write-Output fixture").unwrap();
    let ctx = Context::open_with_budget(dir.path(), true, 16_384).unwrap();
    assert!(ctx.machine_hive("SYSTEM").is_some());
    assert!(ctx.machine_hive("SOFTWARE").is_some());
    assert!(!ctx.hives.iter().any(|h| h.kind == "NTUSER.DAT"));
    assert!(
        ctx.issues
            .iter()
            .any(|i| i.contains("Skipped NTUSER.DAT") && i.contains("memory budget"))
    );
    let scan = crate::persistence::engine::file_checks::run(&ctx, catalogue());
    assert!(
        scan.findings
            .iter()
            .any(|f| f.check_id == "powershell_profiles")
    );
    let log = dir.path().join("Windows/System32/config/SYSTEM.LOG1");
    std::fs::write(log, vec![0; 16_384]).unwrap();
    let ctx = Context::open_with_budget(dir.path(), false, 16_384).unwrap();
    assert!(ctx.machine_hive("SYSTEM").is_some());
    assert!(
        ctx.issues
            .iter()
            .any(|i| i.contains("Skipped transaction log"))
    );
}

#[test]
fn original_host_drive_is_mapped_to_the_captured_system_volume() {
    use crate::persistence::engine::{context::Resolution, resolver};
    let dir = tempfile::tempdir().unwrap();
    let captured = dir.path().join("E");
    let mut sw = Node::default();
    sw.text(
        r"Microsoft\Windows NT\CurrentVersion",
        "SystemRoot",
        r"C:\Windows",
    );
    save(&captured, "SOFTWARE", &sw);
    std::fs::write(captured.join("Windows/System32/agent.exe"), b"test").unwrap();
    let ctx = Context::open(dir.path(), true).unwrap();
    assert_eq!(ctx.system_drive(), 'E');
    assert_eq!(ctx.original_system_drive(), 'C');
    for value in [
        r"C:\Windows\System32\agent.exe",
        r"%SystemRoot%\System32\agent.exe",
        r"System32\agent.exe",
    ] {
        let mut finding = Finding {
            value: value.into(),
            ..Default::default()
        };
        resolver::enrich(&ctx, &mut finding);
        assert_eq!(
            finding.resolution_status, "collected",
            "{value}: {}",
            finding.resolution_status
        );
        assert_eq!(finding.is_in_os_directory, Some(true));
        assert!(!finding.sha256.is_empty());
    }
    assert!(matches!(
        ctx.resolve(r"D:\Windows\System32\agent.exe"),
        Resolution::NotCollected
    ));
    assert!(matches!(
        ctx.resolve(r"E:\Windows\System32\agent.exe"),
        Resolution::NotCollected
    ));
}

#[test]
fn user_environment_empty_fanout_keeps_the_run_finding_without_unbounded_work() {
    use crate::persistence::engine::resolver::{enrich, expand_environment};
    let dir = tempfile::tempdir().unwrap();
    let mut user = Node::default();
    for n in 1..8 {
        user.text(
            "Environment",
            &format!("v{n}"),
            &format!("%v{}%", n + 1).repeat(40),
        );
    }
    user.text("Environment", "v8", "");
    let command = r"%v1%C:\agent.exe";
    user.text(
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        "Agent",
        command,
    );
    save(dir.path(), "NTUSER.DAT", &user);
    let ctx = Context::open(dir.path(), true).unwrap();
    assert_eq!(expand_environment(&ctx, command, "fixture"), command);
    let mut scan = run(&ctx);
    let finding = scan
        .findings
        .iter_mut()
        .find(|f| f.check_id == "run_keys" && f.value == command)
        .expect("The unexpanded persistence entry must remain visible");
    enrich(&ctx, finding);
    assert_eq!(finding.value, command);
    assert_ne!(finding.resolution_status, "collected");
}

#[test]
fn profile_homepath_is_taken_after_the_normalized_drive_prefix() {
    use crate::persistence::engine::resolver::expand_environment;
    for prefix in ["\u{3000}", "  ", r"\\?\", r"\??\", r"\\.\"] {
        let dir = tempfile::tempdir().unwrap();
        let mut sw = Node::default();
        sw.text(
            r"Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-0-0",
            "ProfileImagePath",
            &format!("{prefix}D:\\Users\\fixture"),
        );
        save(dir.path(), "SOFTWARE", &sw);
        save(dir.path(), "NTUSER.DAT", &Node::default());
        let ctx = Context::open(dir.path(), true).unwrap();
        assert_eq!(
            expand_environment(&ctx, r"%HOMEDRIVE%%HOMEPATH%\agent.exe", "fixture"),
            r"D:\Users\fixture\agent.exe",
            "prefix {prefix:?}"
        );
        // Every user is expanded by Startup checks, even without a Run value.
        let scan = crate::persistence::engine::file_checks::run(&ctx, catalogue());
        assert!(!scan.coverage.is_empty());
    }
}

#[test]
fn sparse_drive_named_roots_preserve_common_startup_findings() {
    for name in ["evidence", "C", "E", "e", "E%3A"] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join(name);
        let payload =
            root.join("ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/agent.exe");
        std::fs::create_dir_all(payload.parent().unwrap()).unwrap();
        std::fs::write(&payload, b"fixture").unwrap();
        let ctx = Context::open(&root, true).unwrap();
        assert!(ctx.hives.is_empty());
        let scan = crate::persistence::engine::file_checks::run(&ctx, catalogue());
        let finding = scan
            .findings
            .iter()
            .find(|f| f.check_id == "startup_folder" && f.value.ends_with("agent.exe"))
            .unwrap_or_else(|| panic!("Startup file lost for root {name}"));
        assert_eq!(
            finding.source_file,
            payload.canonicalize().unwrap().display().to_string()
        );
        assert_eq!(ctx.system_drive(), ctx.files[0].volume);
    }
}

#[test]
fn startup_redirects_share_bounded_environment_expansion_and_keep_lossy_registry_text() {
    let dir = tempfile::tempdir().unwrap();
    let mut user = Node::default();
    let key = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";
    let mut bytes = utf16(r"%TEMP%\Startup");
    bytes.push(0x41); // Windows accepts a trailing odd byte on this text value.
    user.put(key, "Startup", 2, bytes);
    user.text("Environment", "TEMP", r"%LOCALAPPDATA%\Temp");
    save(dir.path(), "NTUSER.DAT", &user);
    let payload = dir
        .path()
        .join("Users/fixture/AppData/Local/Temp/Startup/agent.exe");
    std::fs::create_dir_all(payload.parent().unwrap()).unwrap();
    std::fs::write(&payload, b"test").unwrap();
    let ctx = Context::open(dir.path(), true).unwrap();
    let scan = crate::persistence::engine::file_checks::run(&ctx, catalogue());
    assert!(
        scan.findings
            .iter()
            .any(|f| f.check_id == "startup_folder" && f.value.ends_with("agent.exe"))
    );
    assert!(scan.coverage.iter().any(|c| c.check_id == "startup_folder"
        && c.status == "partial"
        && c.detail.contains("UTF-16")));
}

#[test]
fn captured_host_names_include_dns_pending_and_client_identities() {
    let dir = tempfile::tempdir().unwrap();
    let mut system = Node::default();
    system.text(
        r"ControlSet001\Control\ComputerName\ComputerName",
        "ComputerName",
        "NETBIOS-LIMITED",
    );
    system.text(
        r"ControlSet001\Control\ComputerName\ActiveComputerName",
        "ComputerName",
        "CURRENT",
    );
    system.text(
        r"ControlSet001\Services\Tcpip\Parameters",
        "Hostname",
        "long-dns-host-name",
    );
    system.text(
        r"ControlSet001\Services\Tcpip\Parameters",
        "NV Hostname",
        "PENDING",
    );
    save(dir.path(), "SYSTEM", &system);
    std::fs::write(
        dir.path().join("client_info.json"),
        br#"{"hostname":"CLIENT","fqdn":"client.example.test"}"#,
    )
    .unwrap();
    let ctx = Context::open(dir.path(), true).unwrap();
    let identities = ctx.host_identities();
    for name in [
        "NETBIOS-LIMITED",
        "CURRENT",
        "long-dns-host-name",
        "PENDING",
        "CLIENT",
        "client.example.test",
    ] {
        assert!(identities.iter().any(|(n, _)| n == name), "{name}");
    }
}

#[test]
fn service_account_default_startup_is_not_misreported_as_a_redirect() {
    for with_software in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let mut sw = Node::default();
        sw.text(
            r"Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-19",
            "ProfileImagePath",
            r"C:\Windows\ServiceProfiles\LocalService",
        );
        if with_software {
            save(dir.path(), "SOFTWARE", &sw);
        }
        let mut user = Node::default();
        user.text(
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
            "Startup",
            r"%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
        );
        let path = dir
            .path()
            .join("Windows/ServiceProfiles/LocalService/NTUSER.DAT");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, Builder::new().hive(&user, "NTUSER.DAT")).unwrap();
        let ctx = Context::open(dir.path(), true).unwrap();
        let scan = crate::persistence::engine::file_checks::run(&ctx, catalogue());
        assert!(
            !scan
                .findings
                .iter()
                .any(|f| f.check_id == "shell_folders_startup")
        );
    }
}

#[test]
fn exported_hives_next_to_a_system32_export_are_not_rebased_as_windows_contents() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("System32")).unwrap();
    std::fs::write(dir.path().join("System32/agent.exe"), b"test").unwrap();
    let bytes = Builder::new().hive(&Node::default(), "SOFTWARE");
    std::fs::write(dir.path().join("SOFTWARE"), bytes).unwrap();
    let ctx = Context::open(dir.path(), true).unwrap();
    assert!(ctx.machine_hive("SOFTWARE").is_some());
}

#[test]
fn startup_redirection_to_a_different_volume_is_preserved_and_scoped() {
    let dir = tempfile::tempdir().unwrap();
    let mut user = Node::default();
    user.text(
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
        "Startup",
        r"D:\Users\fixture\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
    );
    save(&dir.path().join("C"), "NTUSER.DAT", &user);
    for (drive, name) in [("C", "wrong-volume.exe"), ("D", "right-volume.exe")] {
        let file = dir
            .path()
            .join(drive)
            .join("Users/fixture/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup")
            .join(name);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, b"test").unwrap();
    }
    let ctx = Context::open(dir.path(), true).unwrap();
    let scan = crate::persistence::engine::file_checks::run(&ctx, catalogue());
    assert!(
        scan.findings
            .iter()
            .any(|f| f.check_id == "shell_folders_startup" && f.path.starts_with("HKU"))
    );
    assert!(
        scan.findings
            .iter()
            .any(|f| f.check_id == "startup_folder" && f.value.ends_with("right-volume.exe"))
    );
    assert!(
        !scan
            .findings
            .iter()
            .any(|f| f.check_id == "startup_folder" && f.value.ends_with("wrong-volume.exe"))
    );
}

// COM task and Start Menu regression cases use actual registry hive bytes.
fn com_task(root: &Path, name: &str, principal: &str, clsid: &str) {
    let path = root.join("Windows/System32/Tasks").join(name);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, format!(r#"<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Principals><Principal id="P"><UserId>{principal}</UserId></Principal></Principals><Actions Context="P"><ComHandler><ClassId>{clsid}</ClassId></ComHandler></Actions></Task>"#)).unwrap();
}
fn com_scan(root: &Path) -> Scan {
    let ctx = Context::open(root, true).unwrap();
    let mut scan = crate::persistence::engine::file_checks::run(&ctx, catalogue());
    for f in &mut scan.findings {
        crate::persistence::engine::resolver::enrich(&ctx, f);
    }
    scan
}
const COM_ID: &str = "{00112233-4455-6677-8899-AABBCCDDEEFF}";
const APP_ID: &str = "{11223344-5566-7788-99AA-BBCCDDEEFF00}";

#[test]
fn task_com_sid_joins_the_correct_profile_and_keeps_architectures_separate() {
    let dir = tempfile::tempdir().unwrap();
    let mut sw = Node::default();
    sw.text(
        r"Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-1-2-3-1001",
        "ProfileImagePath",
        r"C:\Users\fixture",
    );
    sw.text(
        &format!(r"Classes\CLSID\{COM_ID}\InprocServer32"),
        "",
        r"C:\machine.dll",
    );
    let mut user = Node::default();
    user.text(
        &format!(r"Software\Classes\CLSID\{COM_ID}\InprocServer32"),
        "",
        r"%LOCALAPPDATA%\user.dll",
    );
    let mut classes = Node::default();
    classes.text(
        &format!(r"Wow6432Node\CLSID\{COM_ID}\InprocServer32"),
        "",
        r"C:\wow.dll",
    );
    save(dir.path(), "SOFTWARE", &sw);
    save(dir.path(), "NTUSER.DAT", &user);
    save(dir.path(), "USRCLASS.DAT", &classes);
    let payload = dir.path().join("Users/fixture/AppData/Local/user.dll");
    std::fs::create_dir_all(payload.parent().unwrap()).unwrap();
    std::fs::write(payload, b"inert test bytes").unwrap();
    com_task(dir.path(), "SID", "S-1-5-21-1-2-3-1001", COM_ID);
    let scan = com_scan(dir.path());
    let rows: Vec<_> = scan
        .findings
        .iter()
        .filter(|f| f.check_id == "scheduled_task_files")
        .collect();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|f| f.value != r"C:\machine.dll"));
    assert!(rows.iter().any(
        |f| f.resolved_path == "Users/fixture/AppData/Local/user.dll" && !f.sha256.is_empty()
    ));
    assert!(
        rows.iter()
            .any(|f| f.value == r"C:\wow.dll" && f.description.contains("32-bit view"))
    );
}

fn save_com_user(root: &Path, user: &str, command: &str) {
    let mut classes = Node::default();
    classes.text(&format!(r"CLSID\{COM_ID}\InprocServer32"), "", command);
    let path = root
        .join("Users")
        .join(user)
        .join("AppData/Local/Microsoft/Windows/UsrClass.dat");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, Builder::new().hive(&classes, "USRCLASS.DAT")).unwrap();
}

#[test]
fn task_com_qualified_principals_work_without_volatile_hive_data() {
    for domain in ["HOST", "LAB", "."] {
        let dir = tempfile::tempdir().unwrap();
        let mut sw = Node::default();
        sw.text(
            &format!(r"Classes\CLSID\{COM_ID}\InprocServer32"),
            "",
            r"C:\machine.dll",
        );
        sw.text(
            r"Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-1-2-3-1001",
            "ProfileImagePath",
            r"C:\Users\fixture",
        );
        let mut system = Node::default();
        system.text(
            r"ControlSet001\Control\ComputerName\ComputerName",
            "ComputerName",
            "HOST",
        );
        save(dir.path(), "SOFTWARE", &sw);
        save(dir.path(), "SYSTEM", &system);
        save_com_user(dir.path(), "fixture", r"%LOCALAPPDATA%\user.dll");
        let dll = dir.path().join("Users/fixture/AppData/Local/user.dll");
        std::fs::write(&dll, b"inert payload marker").unwrap();
        com_task(
            dir.path(),
            "Qualified",
            &format!(r"{domain}\fixture"),
            COM_ID,
        );
        let scan = com_scan(dir.path());
        let row = scan
            .findings
            .iter()
            .find(|f| f.check_id == "scheduled_task_files")
            .unwrap();
        assert_eq!(row.value, r"%LOCALAPPDATA%\user.dll");
        assert_eq!(row.exists, Some(true));
        let mut classified = row.clone();
        crate::persistence::engine::profile::Profile::load(None, catalogue())
            .unwrap()
            .classify(&mut classified);
        assert_eq!(
            classified.severity, "MEDIUM",
            "the user override must survive the default severity threshold"
        );
        assert!(row.description.contains("folder-name heuristic"));
        assert!(
            !scan
                .coverage
                .iter()
                .any(|c| c.check_id == "scheduled_task_files"
                    && c.detail.contains("Cannot map principal"))
        );
    }
}

#[test]
fn task_com_qualified_profile_suffix_does_not_borrow_another_domains_user() {
    let dir = tempfile::tempdir().unwrap();
    save(dir.path(), "SOFTWARE", &Node::default());
    save_com_user(dir.path(), "fixture.LAB", r"C:\lab.dll");
    save_com_user(dir.path(), "fixture.OTHER", r"C:\other.dll");
    for domain in ["LAB", "OTHER", "MISSING"] {
        com_task(dir.path(), domain, &format!(r"{domain}\fixture"), COM_ID);
    }
    let scan = com_scan(dir.path());
    for (domain, dll) in [("LAB", r"C:\lab.dll"), ("OTHER", r"C:\other.dll")] {
        let row = scan
            .findings
            .iter()
            .find(|f| f.path.ends_with(domain) && f.check_id == "scheduled_task_files")
            .unwrap();
        assert_eq!(row.value, dll);
        assert!(row.description.contains("folder-name heuristic"));
    }
    let row = scan
        .findings
        .iter()
        .find(|f| f.path.ends_with("MISSING") && f.check_id == "scheduled_task_files")
        .unwrap();
    assert_eq!(row.value, COM_ID);
    assert_eq!(row.resolution_status, "unresolved_com_class");
}

#[test]
fn task_com_prefers_the_qualified_profile_over_an_existing_plain_profile() {
    for (principal, folder) in [
        (r"CORP\Administrator", "Administrator.CORP"),
        (r"HOST\alice", "alice.HOST"),
        (r".\alice", "alice.HOST"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let account = principal.split('\\').next_back().unwrap();
        let mut sw = Node::default();
        sw.text(
            &format!(r"Classes\CLSID\{COM_ID}\InprocServer32"),
            "",
            r"C:\Windows\System32\machine.dll",
        );
        let mut system = Node::default();
        system.text(
            r"ControlSet001\Control\ComputerName\ComputerName",
            "ComputerName",
            "HOST",
        );
        save(dir.path(), "SOFTWARE", &sw);
        save(dir.path(), "SYSTEM", &system);
        save_com_user(dir.path(), account, r"C:\unqualified.dll");
        save_com_user(dir.path(), folder, r"%LOCALAPPDATA%\qualified.dll");
        let dll = dir
            .path()
            .join("Users")
            .join(folder)
            .join("AppData/Local/qualified.dll");
        std::fs::write(&dll, b"inert DLL marker").unwrap();
        com_task(dir.path(), "Qualified", principal, COM_ID);
        let scan = com_scan(dir.path());
        let row = scan
            .findings
            .iter()
            .find(|f| f.check_id == "scheduled_task_files")
            .unwrap();
        assert_eq!(row.value, r"%LOCALAPPDATA%\qualified.dll", "{principal}");
        assert_eq!(row.exists, Some(true));
        assert_eq!(
            row.resolved_path,
            format!("Users/{folder}/AppData/Local/qualified.dll")
        );
        assert!(row.description.contains("folder-name heuristic"));
        assert!(row.description.contains(folder));
        let mut classified = row.clone();
        crate::persistence::engine::profile::Profile::load(None, catalogue())
            .unwrap()
            .classify(&mut classified);
        assert_eq!(classified.severity, "MEDIUM");
        assert!(
            !scan
                .coverage
                .iter()
                .any(|c| c.check_id == "scheduled_task_files"
                    && c.detail.contains("Cannot map principal"))
        );
    }
}

#[test]
fn task_com_explicit_host_suffix_wins_over_other_captured_host_aliases() {
    let dir = tempfile::tempdir().unwrap();
    save(dir.path(), "SOFTWARE", &Node::default());
    let mut system = Node::default();
    system.text(
        r"ControlSet001\Control\ComputerName\ComputerName",
        "ComputerName",
        "HOST",
    );
    system.text(
        r"ControlSet001\Control\ComputerName\ActiveComputerName",
        "ComputerName",
        "OTHERHOST",
    );
    save(dir.path(), "SYSTEM", &system);
    save_com_user(dir.path(), "fixture.HOST", r"C:\host.dll");
    save_com_user(dir.path(), "fixture.OTHERHOST", r"C:\otherhost.dll");
    com_task(dir.path(), "Explicit", r"HOST\fixture", COM_ID);
    let scan = com_scan(dir.path());
    let row = scan
        .findings
        .iter()
        .find(|f| f.check_id == "scheduled_task_files")
        .unwrap();
    assert_eq!(row.value, r"C:\host.dll");
}

#[test]
fn task_com_ambiguous_local_host_profiles_do_not_fall_back_to_the_plain_profile() {
    let dir = tempfile::tempdir().unwrap();
    let mut sw = Node::default();
    sw.text(
        &format!(r"Classes\CLSID\{COM_ID}\InprocServer32"),
        "",
        r"C:\machine.dll",
    );
    let mut system = Node::default();
    system.text(
        r"ControlSet001\Control\ComputerName\ComputerName",
        "ComputerName",
        "HOST",
    );
    system.text(
        r"ControlSet001\Control\ComputerName\ActiveComputerName",
        "ComputerName",
        "OTHERHOST",
    );
    save(dir.path(), "SOFTWARE", &sw);
    save(dir.path(), "SYSTEM", &system);
    for user in ["fixture", "fixture.HOST", "fixture.OTHERHOST"] {
        save_com_user(dir.path(), user, r"C:\must-not-select.dll");
    }
    com_task(dir.path(), "Ambiguous", r".\fixture", COM_ID);
    let scan = com_scan(dir.path());
    let row = scan
        .findings
        .iter()
        .find(|f| f.check_id == "scheduled_task_files")
        .unwrap();
    assert_eq!(row.value, r"C:\machine.dll");
    assert!(row.description.contains("per-user COM lookup unavailable"));
    assert!(
        scan.coverage
            .iter()
            .any(|c| c.check_id == "scheduled_task_files"
                && c.status == "partial"
                && c.detail.contains("Cannot map principal"))
    );
}

#[test]
fn group_principal_notices_do_not_hide_malformed_task_evidence() {
    for damaged in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut sw = Node::default();
        sw.text(
            &format!(r"Classes\CLSID\{COM_ID}\InprocServer32"),
            "",
            r"C:\group.dll",
        );
        save(dir.path(), "SOFTWARE", &sw);
        let root = dir.path().join("Windows/System32/Tasks");
        let builtin = root.join("Microsoft/Windows/Builtin");
        std::fs::create_dir_all(&builtin).unwrap();
        for n in 0..21 {
            std::fs::write(builtin.join(format!("Task{n:02}")), format!(r#"<Task><Principals><Principal><GroupId>S-1-5-32-545</GroupId></Principal></Principals><Actions><ComHandler><ClassId>{COM_ID}</ClassId></ComHandler></Actions></Task>"#)).unwrap();
        }
        if damaged {
            std::fs::write(root.join("Updater"), "<Task><Actions><Exec>").unwrap();
        }
        let scan = com_scan(dir.path());
        let coverage = scan
            .coverage
            .iter()
            .find(|c| c.check_id == "scheduled_task_files")
            .unwrap();
        assert!(
            !coverage
                .detail
                .contains("No unambiguous individual task principal")
        );
        if damaged {
            assert_eq!(coverage.status, "partial");
            assert!(coverage.detail.contains("Updater"));
            assert!(coverage.detail.contains("1 issue(s)"));
        } else {
            assert_eq!(coverage.status, "complete");
        }
        let rows: Vec<_> = scan
            .findings
            .iter()
            .filter(|f| f.check_id == "scheduled_task_files")
            .collect();
        assert_eq!(rows.len(), 21);
        assert!(
            rows.iter()
                .all(|f| f.description.contains("individual user unknown"))
        );
    }
}

#[test]
fn task_com_user_classes_only_sid_profile_is_supported() {
    let dir = tempfile::tempdir().unwrap();
    let mut sw = Node::default();
    sw.text(
        r"Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-1-2-3-1001",
        "ProfileImagePath",
        r"C:\Users\fixture",
    );
    let mut user = Node::default();
    user.text(
        &format!(r"CLSID\{COM_ID}\InprocServer32"),
        "",
        r"C:\classes-only.dll",
    );
    save(dir.path(), "SOFTWARE", &sw);
    save(dir.path(), "USRCLASS.DAT", &user);
    com_task(dir.path(), "ClassesOnly", "S-1-5-21-1-2-3-1001", COM_ID);
    assert!(
        com_scan(dir.path())
            .findings
            .iter()
            .any(|f| f.value == r"C:\classes-only.dll")
    );
}

#[test]
fn an_incomplete_per_user_class_does_not_fall_back_to_the_shadowed_machine_class() {
    let dir = tempfile::tempdir().unwrap();
    let mut sw = Node::default();
    sw.text(
        &format!(r"Classes\CLSID\{COM_ID}\InprocServer32"),
        "",
        r"C:\machine.dll",
    );
    let mut user = Node::default();
    user.text(
        &format!(r"Software\Classes\CLSID\{COM_ID}"),
        "",
        "incomplete user override",
    );
    save(dir.path(), "SOFTWARE", &sw);
    save(dir.path(), "NTUSER.DAT", &user);
    com_task(dir.path(), "Shadow", "fixture", COM_ID);
    let scan = com_scan(dir.path());
    let row = scan
        .findings
        .iter()
        .find(|f| f.check_id == "scheduled_task_files")
        .unwrap();
    assert_eq!(row.value, COM_ID);
    assert_eq!(row.resolution_status, "unresolved_com_class");
    assert!(row.resolved_path.is_empty() && row.exists.is_none() && row.sha256.is_empty());
}

#[test]
fn managed_com_uses_local_codebase_and_keeps_version_registrations() {
    for versioned in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut sw = Node::default();
        let base = format!(r"Classes\CLSID\{COM_ID}\InprocServer32");
        sw.text(&base, "", r"C:\Windows\System32\mscoree.dll");
        let key = if versioned {
            format!(r"{base}\1.0.0.0")
        } else {
            base
        };
        sw.text(
            &key,
            "CodeBase",
            "file:///C:/Program%20Files/Test/assembly.dll",
        );
        save(dir.path(), "SOFTWARE", &sw);
        let payload = dir.path().join("Program Files/Test/assembly.dll");
        std::fs::create_dir_all(payload.parent().unwrap()).unwrap();
        std::fs::write(payload, b"not executable").unwrap();
        com_task(dir.path(), "Managed", "SYSTEM", COM_ID);
        let scan = com_scan(dir.path());
        let row = scan
            .findings
            .iter()
            .find(|f| f.check_id == "scheduled_task_files")
            .unwrap();
        assert_eq!(row.resolved_path, "Program Files/Test/assembly.dll");
        assert!(row.description.contains("CodeBase") && row.exists == Some(true));
    }
}

#[test]
fn remote_or_damaged_managed_codebases_are_retained_as_unresolved_evidence() {
    for codebase in [
        "https://example.invalid/a.dll",
        "file://server/share/a.dll",
        "file:///C:/a%ZZ.dll",
        "file:///C:/a%00.dll",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut sw = Node::default();
        let base = format!(r"Classes\CLSID\{COM_ID}\InprocServer32");
        sw.text(&base, "", "mscoree.dll");
        sw.text(&base, "CodeBase", codebase);
        save(dir.path(), "SOFTWARE", &sw);
        com_task(dir.path(), "Remote", "SYSTEM", COM_ID);
        let scan = com_scan(dir.path());
        let row = scan
            .findings
            .iter()
            .find(|f| f.check_id == "scheduled_task_files")
            .unwrap();
        assert_eq!(row.resolution_status, "unresolved_com_class");
        assert!(row.description.contains(codebase));
        assert!(row.exists.is_none());
    }
}

#[test]
fn appid_service_is_joined_to_collected_system_and_aliases_do_not_guess_paths() {
    for service in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut sw = Node::default();
        sw.text(&format!(r"Classes\CLSID\{COM_ID}"), "AppID", APP_ID);
        sw.text(r"Classes\AppID\example.exe", "AppID", APP_ID);
        if service {
            sw.text(
                &format!(r"Classes\AppID\{APP_ID}"),
                "LocalService",
                "ExampleSvc",
            );
            let mut system = Node::default();
            system.text(
                r"ControlSet001\Services\ExampleSvc",
                "ImagePath",
                r"C:\service.exe -Embedding",
            );
            save(dir.path(), "SYSTEM", &system);
        }
        save(dir.path(), "SOFTWARE", &sw);
        com_task(dir.path(), "AppID", "SYSTEM", COM_ID);
        let scan = com_scan(dir.path());
        let row = scan
            .findings
            .iter()
            .find(|f| f.check_id == "scheduled_task_files")
            .unwrap();
        if service {
            assert_eq!(row.value, r"C:\service.exe -Embedding");
            assert!(row.description.contains("LocalService=ExampleSvc"));
        } else {
            assert_eq!(row.value, "example.exe");
            assert_eq!(row.resolution_status, "unresolved_com_class");
            assert!(row.resolved_path.is_empty() && row.exists.is_none());
            assert!(row.description.contains("association only"));
        }
    }
}

#[test]
fn start_menu_com_finds_library_urls_and_empty_clsid_folders_but_not_other_documents() {
    let dir = tempfile::tempdir().unwrap();
    let mut sw = Node::default();
    sw.text(
        &format!(r"Classes\CLSID\{COM_ID}\InprocServer32"),
        "",
        r"C:\trigger.dll",
    );
    save(dir.path(), "SOFTWARE", &sw);
    save(dir.path(), "NTUSER.DAT", &Node::default());
    let menu = dir
        .path()
        .join("Users/fixture/AppData/Roaming/Microsoft/Windows/Start Menu");
    std::fs::create_dir_all(menu.join(format!("Programs/Folder.{COM_ID}"))).unwrap();
    std::fs::create_dir_all(menu.join(format!("Programs/NotAFolder.{COM_ID}.bak"))).unwrap();
    let library = format!(
        r#"<libraryDescription><searchConnectorDescription><simpleLocation><url>shell:::{COM_ID}</url></simpleLocation></searchConnectorDescription></libraryDescription>"#
    );
    std::fs::write(menu.join("Example.library-ms"), &library).unwrap();
    std::fs::write(menu.join("ordinary.txt"), &library).unwrap();
    let elsewhere = dir.path().join("Users/fixture/Documents");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::write(elsewhere.join("NotStartup.library-ms"), &library).unwrap();
    let scan = com_scan(dir.path());
    let rows: Vec<_> = scan
        .findings
        .iter()
        .filter(|f| f.check_id == "start_menu_com")
        .collect();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|f| f.value == r"C:\trigger.dll"));
    assert!(
        rows.iter()
            .any(|f| f.source_file.ends_with("Example.library-ms"))
    );
    assert!(
        rows.iter()
            .any(|f| f.description.contains("CLSID-named Start Menu folder"))
    );
}

#[test]
fn start_menu_com_retains_missing_server_and_marks_malformed_input_partial() {
    let dir = tempfile::tempdir().unwrap();
    let menu = dir
        .path()
        .join("Users/fixture/AppData/Roaming/Microsoft/Windows/Start Menu");
    std::fs::create_dir_all(menu.join(format!("Folder.{COM_ID}"))).unwrap();
    std::fs::write(
        menu.join("bad.library-ms"),
        b"<!DOCTYPE libraryDescription><libraryDescription/>",
    )
    .unwrap();
    let scan = com_scan(dir.path());
    let row = scan
        .findings
        .iter()
        .find(|f| f.check_id == "start_menu_com")
        .unwrap();
    assert_eq!(row.value, COM_ID);
    assert_eq!(row.resolution_status, "unresolved_com_class");
    assert!(scan.coverage.iter().any(|c| c.check_id == "start_menu_com"
        && c.status == "partial"
        && c.detail.contains("DTD")));
}

#[test]
fn inproc_com_dll_paths_with_spaces_are_not_split_as_command_lines() {
    let dir = tempfile::tempdir().unwrap();
    let mut sw = Node::default();
    sw.text(
        &format!(r"Classes\CLSID\{COM_ID}\InprocServer32"),
        "",
        r"C:\Program Files\Example\server.dll",
    );
    save(dir.path(), "SOFTWARE", &sw);
    let payload = dir.path().join("Program Files/Example/server.dll");
    std::fs::create_dir_all(payload.parent().unwrap()).unwrap();
    std::fs::write(&payload, b"inert DLL placeholder").unwrap();
    com_task(dir.path(), "SpacedDLL", "SYSTEM", COM_ID);
    let scan = com_scan(dir.path());
    let row = scan
        .findings
        .iter()
        .find(|f| f.check_id == "scheduled_task_files")
        .unwrap();
    assert_eq!(row.value, r"C:\Program Files\Example\server.dll");
    assert_eq!(row.resolved_path, "Program Files/Example/server.dll");
    assert_eq!(row.exists, Some(true));
    assert!(!row.sha256.is_empty());
}
