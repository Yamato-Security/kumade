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

use base64::{Engine, engine::general_purpose::STANDARD};
use kumade::{model, verify};
use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};
use tempfile::tempdir;

#[path = "fixtures/inert_pe.rs"]
mod inert_pe;
use inert_pe::pe;

fn decode(text: &str) -> Vec<u8> {
    STANDARD
        .decode(text.split_whitespace().collect::<String>())
        .unwrap()
}
fn signed() -> Vec<u8> {
    let mut b = pe();
    let cert = decode(include_str!("fixtures/pe-embedded.b64"));
    b[280..284].copy_from_slice(&1536u32.to_le_bytes());
    b[284..288].copy_from_slice(&(cert.len() as u32).to_le_bytes());
    b.extend(cert);
    b
}
fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kumade"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}
fn success(dir: &Path, args: &[&str]) {
    let output = run(dir, args);
    assert!(
        output.status.success(),
        "{args:?}\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
fn json(path: impl AsRef<Path>) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}
fn rows(root: &Path) -> Vec<Value> {
    // A collection keeps the report in ScanResults; a plan keeps it beside Plan.json.
    let collected = root.join(kumade::paths::scan_result("UnsignedPE.jsonl"));
    let report = if collected.exists() {
        collected
    } else {
        root.join("UnsignedPE.jsonl")
    };
    fs::read_to_string(report)
        .unwrap()
        .lines()
        .map(|v| serde_json::from_str(v).unwrap())
        .collect()
}
fn preview(dir: &Path) {
    success(
        dir,
        &[
            "collect-test",
            "--allow-same-volume-output",
            "-d",
            "C",
            "--artifact",
            "windows.ransomware",
            "-u",
            "-o",
            "plan",
        ],
    );
}

#[test]
fn signatures_require_intact_content_and_an_authentic_signature() {
    let root = tempdir().unwrap();
    let src = root.path().join("C");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("embedded.exe"), signed()).unwrap();
    let mut changed = signed();
    changed[1097] ^= 1;
    fs::write(src.join("changed.exe"), changed).unwrap();
    let mut bad_signature = signed();
    let n = bad_signature.len();
    bad_signature[n - 16] ^= 1;
    fs::write(src.join("signature.exe"), bad_signature).unwrap();
    let mut overlay = signed();
    overlay.push(1);
    fs::write(src.join("overlay.exe"), overlay).unwrap();
    let mut bogus = pe();
    bogus[280..288].fill(255);
    fs::write(src.join("invalid.exe"), bogus).unwrap();
    let mut padding = signed();
    *padding.last_mut().unwrap() = 1;
    fs::write(src.join("padding.exe"), padding).unwrap();
    fs::write(src.join("empty.exe"), b"").unwrap();
    fs::write(src.join("misnamed.EXE"), b"not a PE").unwrap();
    preview(root.path());
    let out = root.path().join("plan");
    let summary = json(out.join("UnsignedPESummary.json"));
    let counts = &summary["Sources"][0];
    assert_eq!(counts["Embedded"], 1, "{counts}");
    assert_eq!(counts["SignatureReview"], 5);
    assert_eq!(counts["NonPE"], 2);
    assert_eq!(counts["UnsignedCandidates"], 0);
    let rr = rows(&out);
    assert_eq!(rr.len(), 5);
    for r in rr {
        assert_ne!(r["RelativePath"], "embedded.exe");
        assert_eq!(r["SignatureStatus"], "SignatureReview");
        assert_eq!(r["CatalogCoverage"], "Unavailable");
        assert_eq!(r["Machine"], "0x014C");
        assert_eq!(
            r["SHA256"],
            model::sha256(&fs::read(src.join(r["RelativePath"].as_str().unwrap())).unwrap())
        );
        assert!(r["HashMatchesAnalysis"].is_null());
    }
    assert!(!out.join("C").exists());
}

#[test]
fn only_executables_are_candidates_even_with_broad_custom_globs() {
    let root = tempdir().unwrap();
    let src = root.path().join("C");
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::write(src.join("root.EXE"), pe()).unwrap();
    fs::write(src.join("sub/also.ExE"), pe()).unwrap();
    // These have valid executable headers, but none has an .exe extension.
    for name in [
        "tool.dll",
        "driver.sys",
        "file.scr",
        "copy.exe.tmp",
        "no_extension",
    ] {
        fs::write(src.join(name), pe()).unwrap();
    }
    // Renamed DLLs and .NET native images can set both executable and DLL bits.
    let mut dll = pe();
    dll[150..152].copy_from_slice(&0x2002u16.to_le_bytes());
    fs::write(src.join("lib.ni.exe"), dll).unwrap();

    let args = [
        "collect-test",
        "--allow-same-volume-output",
        "-d",
        "C",
        "--artifact",
        "windows.ransomware",
        "-o",
        "plan",
    ];
    let out = root.path().join("plan");
    success(root.path(), &args);
    assert!(!out.join("UnsignedPE.csv").exists());
    assert!(json(out.join("Plan.json"))["UnsignedPE"].is_null());

    for extra in [
        &["-u"][..],
        &["--unsigned-pe", "--unsigned-pe-pattern", "**/*"],
        &["-u", "--unsigned-pe-pattern", "**/*.{exe,dll,sys,scr,tmp}"],
    ] {
        success(root.path(), &[&args[..], extra].concat());
        let rr = rows(&out);
        assert_eq!(rr.len(), 2);
        assert_eq!(rr[0]["RelativePath"], "root.EXE");
        assert_eq!(rr[1]["RelativePath"], "sub/also.ExE");
        let summary = json(out.join("UnsignedPESummary.json"));
        let counts = &summary["Sources"][0];
        assert_eq!(counts["Inspected"], 3, "{counts}");
        assert_eq!(counts["SkippedDLLs"], 1);
        assert_eq!(counts["UnsignedCandidates"], 2);
        assert_eq!(counts["AdditionalFiles"], 2);
        assert_eq!(counts["Errors"], 0);
    }
    success(
        root.path(),
        &[&args[..], &["-u", "--unsigned-pe-pattern", "SUB/*"]].concat(),
    );
    let rr = rows(&out);
    assert_eq!(rr.len(), 1);
    assert_eq!(rr[0]["RelativePath"], "sub/also.ExE");
}

#[test]
fn catalog_is_verified_bound_to_its_file_and_local_to_its_source() {
    let root = tempdir().unwrap();
    let cat = root.path().join("C/Windows/System32/CatRoot/catalog");
    fs::create_dir_all(&cat).unwrap();
    fs::create_dir(root.path().join("D")).unwrap();
    let mut der = decode(include_str!("fixtures/pe-catalog.b64"));
    fs::write(cat.join("test.cat"), &der).unwrap();
    for name in ["C", "D"] {
        fs::write(root.path().join(name).join("test.exe"), pe()).unwrap();
    }
    let mut other = pe();
    other[1097] ^= 1;
    fs::write(root.path().join("C/other.EXE"), other).unwrap();
    let args = [
        "collect-test",
        "--allow-same-volume-output",
        "-d",
        "C",
        "-d",
        "D",
        "--unsigned-pe",
        "--unsigned-pe-pattern",
        "*.exe",
        "-o",
        "plan",
    ];
    success(root.path(), &args);
    let out = root.path().join("plan");
    let summary = json(out.join("UnsignedPESummary.json"));
    assert_eq!(summary["Sources"][0]["CatalogSigned"], 1, "{summary}");
    let rr = rows(&out);
    assert_eq!(rr.len(), 2);
    assert_eq!(rr[0]["RelativePath"], "other.EXE");
    assert_eq!(rr[0]["CatalogCoverage"], "Indexed");
    assert_eq!(rr[1]["RelativePath"], "test.exe");
    assert_eq!(rr[1]["CatalogCoverage"], "Unavailable");
    *der.last_mut().unwrap() ^= 1;
    fs::write(cat.join("test.cat"), &der).unwrap();
    success(root.path(), &args);
    let rr = rows(&out);
    assert_eq!(rr.len(), 3);
    assert_eq!(rr[0]["CatalogCoverage"], "Unavailable");
    assert_eq!(
        json(out.join("UnsignedPESummary.json"))["Sources"][0]["CatalogsUnverified"],
        1
    );
}

#[test]
fn collection_is_opt_in_reuses_catalog_copies_and_seals_its_reports() {
    let t = tempdir().unwrap();
    let root = t.path();
    fs::create_dir_all(root.join("C/sub")).unwrap();
    fs::write(root.join("C/existing.exe"), pe()).unwrap();
    fs::write(root.join("C/sub/also.EXE"), pe()).unwrap();
    fs::write(root.join("C/sub/other.tmp"), pe()).unwrap();
    fs::write(root.join("C/ignored.dll"), pe()).unwrap();
    fs::write(root.join("C/pagefile.sys"), pe()).unwrap();
    fs::write(root.join("catalog.yml"),"SchemaVersion: 1\nArtifacts:\n - {Id: one, Name: One, Category: Test, Patterns: ['existing.exe']}\n").unwrap();
    let args = [
        "collect",
        "-w",
        "--allow-same-volume-output",
        "-d",
        "C",
        "--catalog",
        "catalog.yml",
        "--no-persistence-files",
        "--reserve-mib",
        "0",
        "-o",
    ];
    success(root, &[args.as_slice(), &["default"]].concat());
    let ordinary = fs::read_dir(root.join("default"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert!(
        !ordinary
            .join(kumade::paths::scan_result("UnsignedPE.csv"))
            .exists()
    );
    assert_eq!(verify::verify(&ordinary).unwrap(), (1, true));
    success(
        root,
        &[
            args.as_slice(),
            &[
                "selected",
                "-u",
                "--unsigned-pe-pattern",
                "*.exe",
                "--unsigned-pe-pattern",
                "SUB/*",
                "--unsigned-pe-pattern",
                "*.sys",
            ],
        ]
        .concat(),
    );
    let dir = fs::read_dir(root.join("selected"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert_eq!(verify::verify(&dir).unwrap(), (2, true));
    let rr = rows(&dir);
    assert_eq!(rr.len(), 2);
    assert_eq!(rr[0]["AlreadyPlanned"], true);
    assert_eq!(rr[0]["Method"], "CollectedCopy");
    assert_eq!(rr[1]["AlreadyPlanned"], false);
    assert_eq!(rr[1]["RelativePath"], "sub/also.EXE");
    assert_eq!(
        json(dir.join(kumade::paths::record("Plan.json")))["UnsignedPE"]["Sources"][0]["AdditionalFiles"],
        1
    );
    assert_eq!(
        csv::Reader::from_path(dir.join(kumade::paths::scan_result("UnsignedPE.csv")))
            .unwrap()
            .records()
            .count(),
        2
    );
    for r in rr {
        assert_eq!(r["SignatureStatus"], "UnsignedCandidate");
        assert_eq!(r["HashMatchesAnalysis"], true);
        assert_eq!(r["AcquiredSHA256"], model::sha256(&pe()));
        assert_eq!(
            fs::read(dir.join(r["RelativeOutputPath"].as_str().unwrap())).unwrap(),
            pe()
        );
    }
    fs::write(
        dir.join(kumade::paths::scan_result("UnsignedPE.jsonl")),
        b"tampered",
    )
    .unwrap();
    assert!(verify::verify(&dir).is_err());
}

#[test]
fn patterns_cannot_escape_the_source_or_silently_enable_collection() {
    let t = tempdir().unwrap();
    for args in [
        &["--unsigned-pe-pattern", "*.exe"][..],
        &["-u", "--unsigned-pe-pattern", "../*.exe"],
        &["-u", "--unsigned-pe-pattern", "/absolute/*"],
    ] {
        let r = run(
            t.path(),
            &[&["collect", "-w", "-o", "output"], args].concat(),
        );
        assert_eq!(r.status.code(), Some(2));
        assert!(!t.path().join("output").exists());
    }
}

#[test]
fn raw_and_segmented_images_scan_the_selected_ntfs_record_and_acquire_identical_bytes() {
    use ewf_image::{SequentialOptions, SequentialWriter};
    let t = tempdir().unwrap();
    let root = t.path();
    let mut image = include_bytes!("fixtures/ntfs-testfs1.img").to_vec();
    // Change the equal-length UTF-16LE name in record 66 and the directory
    // index on a private copy. The source fixture is never modified.
    let utf16 = |s: &str| {
        s.encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>()
    };
    let old = utf16("1000-bytes-file");
    let new = utf16("1000-bytes1.ExE");
    let offsets: Vec<_> = image
        .windows(old.len())
        .enumerate()
        .filter_map(|(offset, name)| (name == old).then_some(offset))
        .collect();
    assert_eq!(offsets.len(), 2);
    for offset in offsets {
        image[offset..offset + old.len()].copy_from_slice(&new);
    }
    let at = 2567 * 512;
    assert_eq!(&image[at..at + 1000], b"12345".repeat(200));
    let mut payload = pe();
    payload.truncate(1000);
    payload[392..396].copy_from_slice(&488u32.to_le_bytes());
    payload[396..400].copy_from_slice(&512u32.to_le_bytes());
    image[at..at + 1000].copy_from_slice(&payload);
    fs::write(root.join("disk.dd"), &image).unwrap();
    let mut options = SequentialOptions::new(image.len() as u64);
    options.chunks_per_segment = 8;
    options.write.format = ewf_image::WriteFormat::Ewf1Physical;
    options.write.compression = ewf_image::WriteCompression::Zlib;
    let mut writer = SequentialWriter::create(root.join("disk.E01"), options).unwrap();
    writer.write_all(&image).unwrap();
    writer.finish().unwrap();
    assert!(root.join("disk.E02").exists());
    for (file, dest) in [("disk.dd", "raw"), ("disk.E01", "ewf")] {
        success(
            root,
            &[
                "collect",
                "-w",
                "--image",
                file,
                "--no-persistence-files",
                "--artifact",
                "windows.ransomware",
                "--reserve-mib",
                "0",
                "-u",
                "-o",
                dest,
            ],
        );
        let dir = fs::read_dir(root.join(dest))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let rr = rows(&dir);
        assert_eq!(rr.len(), 1);
        assert_eq!(rr[0]["Method"], "ImageNTFS");
        assert_eq!(rr[0]["SHA256"], model::sha256(&payload));
        assert_eq!(rr[0]["HashMatchesAnalysis"], true);
        assert_eq!(
            fs::read(dir.join("Volume-1/1000-bytes1.ExE")).unwrap(),
            payload
        );
        assert_eq!(verify::verify(&dir).unwrap(), (1, true));
    }
}

#[test]
fn malformed_pe_is_reported_and_does_not_block_remaining_evidence() {
    let root = tempdir().unwrap();
    let src = root.path().join("C");
    fs::create_dir(&src).unwrap();
    let mut bad = pe();
    bad[396..400].fill(255);
    fs::write(src.join("broken.exe"), bad).unwrap();
    fs::write(src.join("present.exe"), pe()).unwrap();
    let r = run(
        root.path(),
        &[
            "collect",
            "-w",
            "--allow-same-volume-output",
            "-d",
            "C",
            "--no-persistence-files",
            "--artifact",
            "windows.ransomware",
            "-u",
            "--reserve-mib",
            "0",
            "-o",
            "output",
        ],
    );
    assert_eq!(
        r.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
    let dir = fs::read_dir(root.path().join("output"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert_eq!(rows(&dir)[0]["RelativePath"], "present.exe");
    assert!(
        fs::read_to_string(dir.join(kumade::paths::record("DiscoveryIssues.csv")))
            .unwrap()
            .contains("broken.exe")
    );
    assert_eq!(verify::verify(&dir).unwrap(), (1, false));
}

#[test]
fn yara_preserves_hashes_and_distinguishes_catalog_embedded_and_uncertain_signatures() {
    let t = tempdir().unwrap();
    let root = t.path().join("C");
    let cat = root.join("Windows/System32/CatRoot/catalog");
    fs::create_dir_all(&cat).unwrap();
    fs::write(
        cat.join("test.cat"),
        decode(include_str!("fixtures/pe-catalog.b64")),
    )
    .unwrap();
    fs::write(
        t.path().join("test.yar"),
        "rule Hit { condition: uint16(0) == 0x5a4d }",
    )
    .unwrap();
    fs::write(root.join("catalog.exe"), pe()).unwrap();
    fs::write(root.join("embedded.exe"), signed()).unwrap();
    let mut damaged = signed();
    damaged[1097] ^= 1;
    fs::write(root.join("damaged.exe"), damaged).unwrap();
    // Inert DLL with one import. This metadata is reported even when the
    // matching rule has no dependency on the YARA PE module.
    let mut dll = pe();
    dll[151] = 0x20;
    for (offset, n) in [
        (184, 4096u32),
        (188, 512),
        (384, 512),
        (388, 4096),
        (256, 4096),
        (260, 40),
        (1024, 4160),
        (1036, 4192),
        (1040, 4176),
        (1088, 4224),
        (1104, 4224),
    ] {
        dll[offset..offset + 4].copy_from_slice(&n.to_le_bytes());
    }
    dll[1097] = 0;
    dll[1120..1132].copy_from_slice(b"KERNEL32.dll");
    dll[1154..1166].copy_from_slice(b"GetTickCount");
    fs::write(root.join("fixture.dll"), &dll).unwrap();
    let scan = |name: &str| {
        success(
            t.path(),
            &[
                "scan-files",
                "-q",
                "-d",
                "C",
                "-c",
                "HOST",
                "-r",
                "test.yar",
                "-o",
                name,
            ],
        );
        let mut reader =
            csv::Reader::from_path(t.path().join(name).join("YaraDetections.csv")).unwrap();
        let rows: Vec<std::collections::HashMap<String, String>> =
            reader.deserialize().map(Result::unwrap).collect();
        rows
    };
    let hits = scan("scan");
    assert_eq!(hits.len(), 4);
    let get = |name: &str| hits.iter().find(|r| r["FilePath"] == name).unwrap();
    for (name, kind) in [
        ("embedded.exe", "Embedded Authenticode"),
        ("catalog.exe", "Windows catalog"),
    ] {
        let row = get(name);
        assert_eq!(row["Signed"], "Yes");
        assert_eq!(row["SignatureEvidence"], kind);
        assert!(!row["Publisher"].is_empty());
        assert_eq!(row["SignerGroup"], "Unknown"); // self-signed fixture
        assert!(row["ImpHash"].is_empty());
    }
    assert_eq!(get("damaged.exe")["Signed"], "Unknown");
    assert!(get("damaged.exe")["Publisher"].is_empty());
    let row = get("fixture.dll");
    assert_eq!(row["Signed"], "No");
    assert_eq!(row["SHA256"], model::sha256(&dll));
    assert_eq!(row["ImpHash"], "27abfd9cfda7519d5efb3f08a2a4f3ce"); // YARA + pefile
    fs::write(cat.join("additional.cat"), b"corrupt").unwrap();
    let rows = scan("incomplete");
    assert_eq!(
        rows.iter()
            .find(|r| r["FilePath"] == "fixture.dll")
            .unwrap()["Signed"],
        "Unknown"
    );
    assert_eq!(
        rows.iter()
            .find(|r| r["FilePath"] == "catalog.exe")
            .unwrap()["Signed"],
        "Yes"
    );
}
