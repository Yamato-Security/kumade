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

//! Windows opens a `create-shortcut` link and starts the program beside it.
#![cfg(windows)]

use kumade::shortcut::{command_line, shell_link};
use std::{
    fs,
    process::Command,
    thread::sleep,
    time::{Duration, Instant},
};

#[test]
fn windows_starts_the_program_beside_a_moved_shortcut() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("evidence source");
    fs::create_dir_all(source.join("Windows/Prefetch")).unwrap();
    fs::write(source.join("Windows/Prefetch/ONE.pf"), b"evidence").unwrap();
    let output = temp.path().join("plan output");
    let args: Vec<String> = ["collect-test", "-q", "-X", "-d"]
        .iter()
        .map(|s| (*s).to_owned())
        .chain([
            source.display().to_string(),
            "-o".into(),
            output.display().to_string(),
        ])
        .collect();
    let arguments = command_line(&args);
    let kit = temp.path().join("first kit");
    fs::create_dir(&kit).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_kumade"), kit.join("kumade.exe")).unwrap();
    let link = shell_link("kumade.exe", &arguments, "Kumade shortcut test", false).unwrap();
    fs::write(kit.join("Run.lnk"), link).unwrap();
    // Only the relative path beside the link can find the program in its new folder.
    let moved = temp.path().join("moved kit");
    fs::rename(&kit, &moved).unwrap();
    let path = moved.join("Run.lnk");
    let script = format!(
        "$s = (New-Object -ComObject WScript.Shell).CreateShortcut('{0}'); $s.Arguments; $s.Description; Start-Process -FilePath '{0}'",
        path.display()
    );
    let result = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(
        result.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(stdout.contains(&arguments), "{stdout}");
    assert!(stdout.contains("Kumade shortcut test"), "{stdout}");
    let deadline = Instant::now() + Duration::from_secs(120);
    while !output.join("Plan.json").is_file() {
        assert!(
            Instant::now() < deadline,
            "The shortcut did not start kumade.exe from {}",
            moved.display()
        );
        sleep(Duration::from_millis(500));
    }
}
