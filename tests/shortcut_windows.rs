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

//! Windows opens a `custom-collector` link and starts the program beside it.
#![cfg(windows)]

use kumade::{
    shortcut::{command_line, save_link, shell_link},
    wizard::Prompt,
};
use std::{
    fs,
    path::Path,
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
    let mut prompt = Prompt::new(std::io::empty(), Vec::new());
    save_link(&mut prompt, &kit.join("Run.lnk"), &link).unwrap();
    // Only the relative path beside the link can find the program in its new folder.
    let moved = temp.path().join("moved kit");
    fs::rename(&kit, &moved).unwrap();
    launch(&moved.join("Run.lnk"), &arguments);
    wait_for(|| output.join("Plan.json").is_file(), &moved);
}

fn launch(path: &Path, arguments: &str) {
    let script = r#"$ErrorActionPreference = 'Stop'
        $s = (New-Object -ComObject WScript.Shell).CreateShortcut($env:KUMADE_TEST_LINK)
        $s.Arguments
        $s.Description
        Start-Process -FilePath $env:KUMADE_TEST_LINK"#;
    let result = Command::new("powershell")
        .env("KUMADE_TEST_LINK", path)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(
        result.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(stdout.contains(arguments), "{stdout}");
    assert!(stdout.contains("Kumade shortcut test"), "{stdout}");
}

fn wait_for(done: impl Fn() -> bool, folder: &Path) {
    let deadline = Instant::now() + Duration::from_secs(120);
    while !done() {
        assert!(
            Instant::now() < deadline,
            "The shortcut did not start kumade.exe from {}",
            folder.display()
        );
        sleep(Duration::from_millis(500));
    }
}

#[test]
fn copied_kit_uses_its_own_executable_while_the_original_still_exists() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("test source");
    fs::create_dir_all(source.join("Windows/Prefetch")).unwrap();
    fs::write(source.join("Windows/Prefetch/ONE.pf"), b"fixture").unwrap();
    // A bare --zip writes beside the running .exe, so the actual destination
    // distinguishes which binary Explorer launched, even if both are identical.
    let arguments = command_line(&[
        "collect".into(),
        "--no-wizard".into(),
        "-q".into(),
        "-X".into(),
        "-d".into(),
        source.display().to_string(),
        "--reserve-mib".into(),
        "0".into(),
        "-a".into(),
        "windows.prefetch".into(),
        "--no-persistence-files".into(),
        "--zip".into(),
    ]);
    let original = temp.path().join("original kit");
    let copied = temp.path().join("second kit");
    fs::create_dir(&original).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_kumade"), original.join("kumade.exe")).unwrap();
    let link = shell_link("kumade.exe", &arguments, "Kumade shortcut test", false).unwrap();
    let mut prompt = Prompt::new(std::io::empty(), Vec::new());
    save_link(&mut prompt, &original.join("Run.lnk"), &link).unwrap();
    let run = |kit: &Path| {
        let path = kit.join("Run.lnk");
        assert!(path.metadata().unwrap().permissions().readonly());
        launch(&path, &arguments);
        wait_for(
            || {
                kit.join("Kumade-Results")
                    .read_dir()
                    .into_iter()
                    .flatten()
                    .flatten()
                    .any(|f| f.path().extension().is_some_and(|ext| ext == "zip"))
            },
            kit,
        );
        assert!(
            fs::read(path).unwrap() == link,
            "Windows rewrote the shortcut"
        );
    };
    run(&original);
    fs::create_dir(&copied).unwrap();
    for name in ["kumade.exe", "Run.lnk"] {
        fs::copy(original.join(name), copied.join(name)).unwrap();
    }
    run(&copied);
}
