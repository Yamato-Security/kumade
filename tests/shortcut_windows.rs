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

#[test]
fn a_shortcut_records_its_case_details_exactly() {
    use kumade::case_metadata::{CaseMetadata, CaseOptions};

    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("case source");
    fs::create_dir_all(source.join("Windows/Prefetch")).unwrap();
    fs::write(source.join("Windows/Prefetch/ONE.pf"), b"fixture").unwrap();
    let results = temp.path().join("case results");
    let kit = temp.path().join("case kit");
    fs::create_dir(&kit).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_kumade"), kit.join("kumade.exe")).unwrap();
    let case = CaseOptions {
        metadata: CaseMetadata {
            case_id: Some("IR-042".into()),
            examiner: Some(r#"A. "Sam" Sato"#.into()),
            notes: vec![
                "-before restart".into(),
                r#"C:\Users\ "x" \"#.into(),
                "東京".into(),
            ],
        },
        case_in_name: true,
    };
    let mut args: Vec<String> = ["collect", "--no-wizard", "-q", "-X", "-d"]
        .map(String::from)
        .into();
    args.push(source.display().to_string());
    args.extend(
        [
            "--computer",
            "SYNTHETIC",
            "--reserve-mib",
            "0",
            "-a",
            "windows.prefetch",
            "--no-persistence-files",
        ]
        .map(String::from),
    );
    args.extend(kumade::shortcut::case_arguments(&case).unwrap());
    // Windows expands %NAME% in a shortcut's arguments when it opens the link,
    // which is why custom-collector refuses % in case information.
    args.push("--note=%KUMADE_CASE_TEST%".into());
    args.extend(["--zip".into(), results.display().to_string()]);
    let link = shell_link(
        "kumade.exe",
        &command_line(&args),
        "Kumade case test",
        false,
    )
    .unwrap();
    let mut prompt = Prompt::new(std::io::empty(), Vec::new());
    save_link(&mut prompt, &kit.join("Case.lnk"), &link).unwrap();
    let opened = Command::new("powershell")
        .env("KUMADE_TEST_LINK", kit.join("Case.lnk"))
        .env("KUMADE_CASE_TEST", "expanded")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$ErrorActionPreference = 'Stop'; Start-Process -FilePath $env:KUMADE_TEST_LINK",
        ])
        .output()
        .unwrap();
    assert!(
        opened.status.success(),
        "{}",
        String::from_utf8_lossy(&opened.stderr)
    );

    // The ZIP appears complete, but Kumade may still hold it open briefly.
    let records = || -> Option<(String, Vec<CaseMetadata>)> {
        let zip = results
            .read_dir()
            .ok()?
            .flatten()
            .map(|f| f.path())
            .find(|p| p.extension().is_some_and(|ext| ext == "zip"))?;
        let stem = zip.file_stem()?.to_str()?.to_owned();
        let mut archive = zip::ZipArchive::new(fs::File::open(&zip).ok()?).ok()?;
        let mut saved = Vec::new();
        for record in ["Run.json", "Summary.json"] {
            let entry = archive.by_name(&format!("{stem}/Kumade/{record}")).ok()?;
            saved.push(serde_json::from_reader(entry).ok()?);
        }
        Some((stem, saved))
    };
    wait_for(|| records().is_some(), &kit);
    let (stem, saved) = records().unwrap();
    assert!(
        stem.starts_with("SYNTHETIC_") && stem.ends_with("_IR-042"),
        "{stem}"
    );
    let mut expected = case.metadata;
    expected.notes.push("expanded".into());
    assert_eq!(saved, [expected.clone(), expected]);
}
