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

use ewf_image::{SequentialOptions, SequentialWriter};
use kumade::model::{Plan, Record, sha256};
use std::{
    fs,
    io::{BufRead, BufReader},
    path::Path,
    process::{Command, Output, Stdio},
};
use tempfile::tempdir;

const NTFS: &[u8] = include_bytes!("fixtures/ntfs-testfs1.img");
const CATALOG: &str = r#"
SchemaVersion: 1
Artifacts:
 - Id: test.image
   Name: Image test
   Category: Test
   Patterns: ['file-with-12345', 'sparse-file', 'empty-file', '$MFT']
   RawPaths: ['$MFT', '$secure:$SDS', '$Secure:absent']
"#;
// Computed independently with Sleuth Kit icat, using attribute addresses
// 65-128-2, 67-128-2, 64-128-2, 0-128-1, and 9-128-2 respectively.
const HASHES: [&str; 5] = [
    "5994471abb01112afcc18159f6cc74b4f511b99806da59b3caf5a9c173cacfc5",
    "e044906d742cb7611c72106cc5efc09955a4acf71af581a8b795af8823e7ec3b",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "2809b89d98e7db8b1613a7a9ad26aa5400840054d005d8293fde00c229d0f5b4",
    "95aefacfebf228fd2c9e150a86b0eb1a3924fb25b0995c6e0e7c34feeade0a76",
];

fn command(work: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kumade"))
        .current_dir(work)
        .args(args)
        .output()
        .unwrap()
}

fn success(work: &Path, args: &[&str]) {
    let output = command(work, args);
    assert!(
        output.status.success(),
        "{args:?}\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn segmented(path: &Path) {
    let mut options = SequentialOptions::new(NTFS.len() as u64);
    options.chunks_per_segment = 8;
    options.write.format = ewf_image::WriteFormat::Ewf1Physical;
    options.write.compression = ewf_image::WriteCompression::Zlib;
    let mut writer = SequentialWriter::create(path, options).unwrap();
    writer.write_all(NTFS).unwrap();
    writer.finish().unwrap();
    assert!(path.with_extension("E02").is_file());
}

fn assert_image_collection(root: &Path, output: &str) {
    let run = fs::read_dir(root.join(output))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert!(run.join(kumade::paths::record("Seal.json")).is_file());
    success(root, &["verify", run.to_str().unwrap()]);
    let plan: Plan =
        serde_json::from_slice(&fs::read(run.join(kumade::paths::record("Plan.json"))).unwrap())
            .unwrap();
    assert_eq!(plan.sources.len(), 1);
    assert_eq!(plan.sources[0].image.as_ref().unwrap().offset, 0);
    assert_eq!(plan.files.len(), 5);
    assert!(plan.issues.is_empty());
    let records = fs::read_to_string(run.join(kumade::paths::record("Manifest.jsonl"))).unwrap();
    let mut hashes = vec![];
    for line in records.lines() {
        let row: Record = serde_json::from_str(line).unwrap();
        assert_eq!(row.method, "ImageNTFS");
        assert_eq!(row.status, "Acquired");
        if row.source_path.ends_with("file-with-12345") {
            assert!(
                row.created_utc
                    .as_deref()
                    .unwrap()
                    .starts_with("2023-01-23T20:45:12")
            );
        }
        let hash = sha256(&fs::read(run.join(row.relative_output_path.unwrap())).unwrap());
        assert_eq!(row.sha256.as_deref(), Some(hash.as_str()));
        hashes.push(hash);
    }
    hashes.sort();
    let mut expected = HASHES;
    expected.sort();
    assert_eq!(hashes, expected);
}

#[test]
fn closing_the_progress_reader_does_not_interrupt_acquisition() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    fs::write(root.join("case.dd"), NTFS).unwrap();
    fs::write(root.join("catalog.yaml"), CATALOG).unwrap();
    for (output, close_before_start) in [("closed", true), ("during", false)] {
        let (reader, writer) = std::io::pipe().unwrap();
        // Drop before spawning for a deterministic broken pipe, or disconnect
        // the log viewer after the first acquisition stage has started.
        let reader = (!close_before_start).then_some(reader);
        let child = Command::new(env!("CARGO_BIN_EXE_kumade"))
            .current_dir(root)
            .args([
                "collect",
                "-w",
                "--image",
                "case.dd",
                "--catalog",
                "catalog.yaml",
                "--reserve-mib",
                "0",
                "-o",
                output,
            ])
            .stdout(writer)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let saw_stage = reader.is_none_or(|pipe| {
            BufReader::new(pipe)
                .lines()
                .any(|line| line.unwrap().contains("Acquisition stage: MFT"))
        });
        let result = child.wait_with_output().unwrap();
        assert!(
            result.status.success() && saw_stage,
            "{output}: {}: {}",
            result.status,
            String::from_utf8_lossy(&result.stderr)
        );
        assert_image_collection(root, output);
    }
}

#[test]
fn storage_recovers_mft_mirror_bytes_from_dd_and_segmented_e01() {
    let t = tempdir().unwrap();
    let root = t.path();
    fs::write(root.join("mirror.dd"), NTFS).unwrap();
    segmented(&root.join("mirror.E01"));
    // The mirror on this test volume is contiguous. Also confirmed with icat 1-128-1.
    let cluster_size =
        usize::from(u16::from_le_bytes([NTFS[11], NTFS[12]])) * usize::from(NTFS[13]);
    let offset = u64::from_le_bytes(NTFS[56..64].try_into().unwrap()) as usize * cluster_size;
    let expected = &NTFS[offset..offset + 4096];
    assert_eq!(
        sha256(expected),
        "20df67e8342e73ae2e110ef3f85390a46ef06c8ef2ad136d8a4161c0d412d03f"
    );
    for (input, out) in [("mirror.dd", "raw"), ("mirror.E01", "ewf")] {
        success(
            root,
            &[
                "collect",
                "-w",
                "-P",
                "-i",
                input,
                "-a",
                "windows.storage",
                "--reserve-mib",
                "0",
                "-o",
                out,
            ],
        );
        let run = fs::read_dir(root.join(out))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let plan: Plan = serde_json::from_slice(
            &fs::read(run.join(kumade::paths::record("Plan.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(plan.files.len(), 1);
        assert_eq!(plan.files[0].artifacts, ["windows.ntfs.mirror"]);
        assert_eq!(fs::read(run.join("Volume-1/$MFTMirr")).unwrap(), expected);
        success(root, &["verify", run.to_str().unwrap()]);
    }
}

#[test]
fn collect_raw_and_segmented_e01_agrees_with_independent_ntfs_reader() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    fs::write(root.join("case.dd"), NTFS).unwrap();
    fs::write(root.join("catalog.yaml"), CATALOG).unwrap();
    segmented(&root.join("case.E01"));
    for (input, output) in [("case.dd", "raw"), ("case.E01", "ewf")] {
        success(
            root,
            &[
                "collect",
                "-w",
                "--image",
                input,
                "--catalog",
                "catalog.yaml",
                "--reserve-mib",
                "0",
                "-o",
                output,
            ],
        );
        assert_image_collection(root, output);
    }
    assert_eq!(fs::read(root.join("case.dd")).unwrap(), NTFS);
    fs::remove_file(root.join("case.E02")).unwrap();
    assert!(
        !command(
            root,
            &["collect-test", "--image", "case.E01", "-o", "broken"]
        )
        .status
        .success()
    );
    assert!(!root.join("broken/Plan.json").exists());
}

#[test]
fn whole_disk_preserves_offsets_for_512_and_4096_byte_partition_tables() {
    let tmp = tempdir().unwrap();
    for sector in [512usize, 4096] {
        let first = sector;
        let second = first + NTFS.len();
        let mut disk = vec![0; second + NTFS.len()];
        disk[510..512].copy_from_slice(&[0x55, 0xaa]);
        for (index, at) in [first, second].into_iter().enumerate() {
            let row = 446 + index * 16;
            disk[row + 4] = 7;
            disk[row + 8..row + 12].copy_from_slice(&((at / sector) as u32).to_le_bytes());
            disk[row + 12..row + 16].copy_from_slice(&((NTFS.len() / sector) as u32).to_le_bytes());
            disk[at..at + NTFS.len()].copy_from_slice(NTFS);
        }
        let output = format!("plan-{sector}");
        fs::write(tmp.path().join("disk.dd"), disk).unwrap();
        success(
            tmp.path(),
            &[
                "collect-test",
                "--image",
                "disk.dd",
                "--artifact",
                "windows.ntfs.mft",
                "-o",
                &output,
            ],
        );
        let out = tmp.path().join(output);
        assert!(!out.join("Volume-1").exists());
        let plan: Plan = serde_json::from_slice(&fs::read(out.join("Plan.json")).unwrap()).unwrap();
        assert_eq!(plan.files.len(), 2);
        let offsets: Vec<_> = plan
            .sources
            .iter()
            .map(|s| s.image.as_ref().unwrap().offset)
            .collect();
        assert_eq!(offsets, [first as u64, second as u64]);
        assert_ne!(plan.files[0].source_id, plan.files[1].source_id);
    }
}

#[test]
fn a_bitlocker_partition_makes_the_collection_partial_instead_of_disappearing() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    // An encrypted system volume followed by a readable NTFS partition, as on a BitLocker
    // laptop whose recovery partition is the only volume the image reader can open.
    let (encrypted, readable) = (512usize, 512 + 4096);
    let mut disk = vec![0; readable + NTFS.len()];
    disk[510..512].copy_from_slice(&[0x55, 0xaa]);
    for (index, (at, len)) in [(encrypted, 4096), (readable, NTFS.len())]
        .into_iter()
        .enumerate()
    {
        let row = 446 + index * 16;
        disk[row + 4] = 7;
        disk[row + 8..row + 12].copy_from_slice(&((at / 512) as u32).to_le_bytes());
        disk[row + 12..row + 16].copy_from_slice(&((len / 512) as u32).to_le_bytes());
    }
    disk[encrypted + 3..encrypted + 11].copy_from_slice(b"-FVE-FS-");
    disk[encrypted + 510..encrypted + 512].copy_from_slice(&[0x55, 0xaa]);
    disk[readable..].copy_from_slice(NTFS);
    fs::write(root.join("disk.dd"), disk).unwrap();
    let result = command(
        root,
        &[
            "collect",
            "-w",
            "--image",
            "disk.dd",
            "--artifact",
            "windows.ntfs.mft",
            "--reserve-mib",
            "0",
            "-o",
            "out",
        ],
    );
    assert_eq!(
        result.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let run = fs::read_dir(root.join("out"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let plan: Plan =
        serde_json::from_slice(&fs::read(run.join(kumade::paths::record("Plan.json"))).unwrap())
            .unwrap();
    assert_eq!(plan.sources.len(), 1);
    assert_eq!(
        plan.sources[0].image.as_ref().unwrap().offset,
        readable as u64
    );
    assert_eq!(plan.issues.len(), 1);
    assert_eq!(plan.issues[0].status, "Failed");
    assert!(
        plan.issues[0].reason.starts_with(&format!(
            "partition at byte {encrypted}: BitLocker-encrypted"
        )),
        "{:?}",
        plan.issues
    );
    let summary: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join(kumade::paths::record("Summary.json"))).unwrap())
            .unwrap();
    assert_eq!(summary["Completeness"], "Partial");
}

#[test]
fn rejects_invalid_inputs_and_live_options_before_collection() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    fs::write(root.join("case.dd"), [0; 512]).unwrap();
    for extra in [
        &[][..],
        &["-m"][..],
        &["-d", "."][..],
        &["--scan-processes"][..],
        &["--create-vss-snapshot"][..],
    ] {
        let mut args = vec!["collect", "-w", "--image", "case.dd", "-o", "out"];
        args.extend_from_slice(extra);
        let result = command(root, &args);
        assert!(!result.status.success());
        assert!(!root.join("out").exists());
        if !extra.is_empty() {
            assert!(
                String::from_utf8_lossy(&result.stderr).contains("cannot be used with"),
                "{args:?}"
            );
        }
    }
}

// Build a disk with real Windows catalog paths using a second NTFS implementation.
#[cfg(target_pointer_width = "64")]
#[test]
fn zip_from_gpt_uses_volume_and_profile_patterns_and_omits_unselected_files() {
    use fstool::{
        block::{BlockDevice, FileBackend},
        fs::{FileMeta, ntfs::Ntfs},
        part::{Gpt, Partition, PartitionKind, PartitionTable, slice_partition},
    };
    use std::io::Read;
    let temp = tempdir().unwrap();
    let root = temp.path();
    let payload = b"selected evidence";
    let hive = include_bytes!("fixtures/persistence/synthetic/NTUSER.DAT");
    {
        let mut disk = FileBackend::create(root.join("case.dd"), 66 << 20).unwrap();
        let table = Gpt::build(vec![Partition::new(
            2048,
            131072,
            PartitionKind::MicrosoftBasicData,
        )])
        .unwrap();
        table.write(&mut disk).unwrap();
        {
            let mut volume = slice_partition(&table, &mut disk, 0).unwrap();
            let mut ntfs = Ntfs::format(&mut volume, &Default::default()).unwrap();
            let meta = FileMeta::default();
            for path in [
                "/Users",
                "/Users/Alice",
                "/Boot",
                "/MOVEitTransfer",
                "/MOVEitTransfer/Logs",
                "/MOVEitTransfer/wwwroot",
                "/Users/Alice/.codex",
                "/Users/Alice/.codex/sessions",
                "/Users/Alice/AppData",
                "/Users/Alice/AppData/Roaming",
                "/Users/Alice/AppData/Roaming/Signal",
                "/Users/Alice/AppData/Roaming/Signal/sql",
                "/Users/Alice/AppData/Roaming/Signal/attachments.noindex",
                "/Users/Alice/AppData/Roaming/Signal/attachments.noindex/01",
                "/Users/Alice/AppData/Roaming/TeraCopy",
                "/Users/Alice/AppData/Roaming/TeraCopy/History",
                "/Users/Alice/Videos",
                "/Users/Alice/AppData/Local",
                "/Users/Alice/AppData/Local/npm-cache",
                "/Users/Alice/AppData/Local/npm-cache/_logs",
                "/Users/Alice/AppData/Local/Microsoft",
                "/Users/Alice/AppData/Local/Microsoft/Edge Beta",
                "/Users/Alice/AppData/Local/Microsoft/Edge Beta/User Data",
                "/Users/Alice/AppData/Local/Microsoft/Edge Beta/User Data/Profile 1",
                "/Users/Alice/AppData/Local/Microsoft/Edge Beta/User Data/Profile 1/Cache",
                "/Users/Alice/AppData/Local/Microsoft/Group Policy",
                "/Users/Alice/AppData/Local/Microsoft/Group Policy/History",
                "/Windows",
                "/Windows/System32",
                "/Windows/System32/config",
                "/Documents and Settings",
                "/Documents and Settings/Old",
                "/Windows/System32/CatRoot",
                "/Windows/System32/CatRoot/Example",
                "/Windows/System32/winevt",
                "/Windows/System32/winevt/Logs",
            ] {
                ntfs.create_dir(&mut volume, path, meta).unwrap();
            }
            for (path, payload) in [
                (
                    "/Windows/System32/winevt/Logs/Security.evtx",
                    payload.as_slice(),
                ),
                (
                    "/Windows/System32/CatRoot/Example/fixture.cat",
                    b"damaged catalog".as_slice(),
                ),
                (
                    "/Users/Alice/.codex/sessions/rollout.jsonl",
                    payload.as_slice(),
                ),
                (
                    "/Users/Alice/AppData/Roaming/TeraCopy/History/job.db-wal",
                    payload.as_slice(),
                ),
                ("/Boot/BCD.LOG2", payload.as_slice()),
                ("/Users/Alice/.wslconfig", payload.as_slice()),
                ("/Documents and Settings/Old/NTUSER.DAT", hive.as_slice()),
                ("/Windows/System32/config/SecEvent.evt", payload.as_slice()),
                ("/Windows/System32/config/ModernHive", hive.as_slice()),
                (
                    "/Users/Alice/AppData/Local/npm-cache/_logs/install.log",
                    payload.as_slice(),
                ),
                (
                    "/Users/Alice/AppData/Local/npm-cache/large-cache-item",
                    payload.as_slice(),
                ),
                ("/MOVEitTransfer/Logs/DMZ_WEB.OL2", payload.as_slice()),
                ("/MOVEitTransfer/wwwroot/human2.aspx", payload.as_slice()),
                ("/Users/Alice/Videos/vlc-video.avi", payload.as_slice()),
                (
                    "/Users/Alice/AppData/Local/Microsoft/Edge Beta/User Data/Profile 1/History-wal",
                    payload.as_slice(),
                ),
                (
                    "/Users/Alice/AppData/Local/Microsoft/Edge Beta/User Data/Profile 1/Cache/item",
                    payload.as_slice(),
                ),
                (
                    "/Users/Alice/AppData/Local/Microsoft/Edge Beta/User Data/Profile 1/Login Data",
                    payload.as_slice(),
                ),
                (
                    "/Users/Alice/AppData/Roaming/Signal/sql/db.sqlite-wal",
                    payload.as_slice(),
                ),
                (
                    "/Users/Alice/AppData/Roaming/Signal/config.json",
                    br#"{"synthetic":true}"#.as_slice(),
                ),
                (
                    "/Users/Alice/AppData/Roaming/Signal/attachments.noindex/01/attachment",
                    payload.as_slice(),
                ),
                ("/Users/Alice/.codex/other.txt", payload.as_slice()),
                ("/Users/Alice/NTUSER.DAT", hive.as_slice()),
                (
                    "/Users/Alice/AppData/Local/Microsoft/Group Policy/History/Registry.xml",
                    payload.as_slice(),
                ),
                ("/Users/Alice/unrelated.txt", payload.as_slice()),
            ] {
                ntfs.create_file_from_reader(
                    &mut volume,
                    path,
                    &mut &payload[..],
                    payload.len() as u64,
                    meta,
                )
                .unwrap();
            }
            ntfs.flush(&mut volume).unwrap();
        }
        disk.sync().unwrap();
    }
    success(
        root,
        &[
            "collect",
            "-w",
            "--image",
            "case.dd",
            "--computer",
            "HOST",
            "--artifact",
            "windows.registry.profiles",
            "--artifact",
            "windows.gpo",
            "--artifact",
            "windows.apps.teracopy",
            "--artifact",
            "windows.comms.signal",
            "--artifact",
            "windows.browser-activity.edge",
            "--server-logs",
            "--software",
            "--storage",
            "--artifact",
            "windows.registry.system",
            "--artifact",
            "windows.ai.codex",
            "--artifact",
            "windows.eventlogs",
            "--zip",
            "triage.zip",
            "--reserve-mib",
            "0",
        ],
    );
    let mut zip = zip::ZipArchive::new(fs::File::open(root.join("triage.zip")).unwrap()).unwrap();
    let names: Vec<_> = zip.file_names().map(|n| n.unwrap().into_owned()).collect();
    assert!(!names.iter().any(|n| n.ends_with("/unrelated.txt")));
    assert!(
        !names
            .iter()
            .any(|n| n.ends_with("/Old/NTUSER.DAT") || n.ends_with("/SecEvent.evt"))
    );
    assert!(!names.iter().any(|n| n.ends_with("/vlc-video.avi")));
    assert!(!names.iter().any(|n| n.ends_with("/human2.aspx")));
    assert!(!names.iter().any(|n| n.ends_with("/large-cache-item")));
    assert!(
        !names
            .iter()
            .any(|n| n.ends_with("/Cache/item") || n.ends_with("/Login Data"))
    );
    assert!(!names.iter().any(|n| n.ends_with("/01/attachment")));
    assert!(!names.iter().any(|n| n.ends_with("/.codex/other.txt")));
    // Signing catalogs must be read from the image even if collection does not include them.
    assert!(!names.iter().any(|n| n.ends_with("fixture.cat")));
    let summary = names
        .iter()
        .find(|n| n.ends_with("/PersistenceSummary.json"))
        .unwrap();
    let report: serde_json::Value = serde_json::from_reader(zip.by_name(summary).unwrap()).unwrap();
    assert_eq!(report["Catalogs"], 1);
    for (path, expected) in [
        ("/Volume-1/Boot/BCD.LOG2", payload.as_slice()),
        ("/Volume-1/Users/Alice/.wslconfig", payload.as_slice()),
        (
            "/Volume-1/Windows/System32/config/ModernHive",
            hive.as_slice(),
        ),
        (
            "/Volume-1/Users/Alice/AppData/Local/npm-cache/_logs/install.log",
            payload.as_slice(),
        ),
        (
            "/Volume-1/MOVEitTransfer/Logs/DMZ_WEB.OL2",
            payload.as_slice(),
        ),
        (
            "/Volume-1/Users/Alice/.codex/sessions/rollout.jsonl",
            payload.as_slice(),
        ),
        (
            "/Volume-1/Users/Alice/AppData/Roaming/Signal/sql/db.sqlite-wal",
            payload.as_slice(),
        ),
        (
            "/Volume-1/Users/Alice/AppData/Roaming/Signal/config.json",
            br#"{"synthetic":true}"#.as_slice(),
        ),
        (
            "/Volume-1/Users/Alice/AppData/Roaming/TeraCopy/History/job.db-wal",
            payload.as_slice(),
        ),
        (
            "/Volume-1/Users/Alice/AppData/Local/Microsoft/Edge Beta/User Data/Profile 1/History-wal",
            payload.as_slice(),
        ),
        ("/Volume-1/Users/Alice/NTUSER.DAT", hive.as_slice()),
        (
            "/Volume-1/Users/Alice/AppData/Local/Microsoft/Group Policy/History/Registry.xml",
            payload.as_slice(),
        ),
        (
            "/Volume-1/Windows/System32/winevt/Logs/Security.evtx",
            payload.as_slice(),
        ),
    ] {
        let name = names.iter().find(|n| n.ends_with(path)).unwrap();
        let mut bytes = vec![];
        zip.by_name(name).unwrap().read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, expected);
    }
}

// fstool is a 64-bit-only dependency; tests/core.rs covers the same planning on 32-bit.
#[cfg(target_pointer_width = "64")]
#[test]
fn image_follows_iis_log_folders_from_applicationhost_config() {
    use fstool::{
        block::{BlockDevice, FileBackend},
        fs::{FileMeta, ntfs::Ntfs},
        part::{Gpt, Partition, PartitionKind, PartitionTable, slice_partition},
    };
    use std::io::Read;
    let temp = tempdir().unwrap();
    let root = temp.path();
    let redirect = br#"<configuration><configurationRedirection enabled="true" path="%SystemDrive%\IISConfig"/></configuration>"#;
    let config = br#"<configuration><system.applicationHost><sites configSource="sites.config"/></system.applicationHost></configuration>"#;
    let sites = br#"<sites><siteDefaults><logFile directory="%SystemDrive%\Logs\IIS" /></siteDefaults></sites>"#;
    let access_log = b"#Fields: date time cs-method cs-uri-stem sc-status\r\n2026-12-09 12:00:00 GET /index.aspx 200\r\n";
    let previous_log = b"#Fields: date time cs-method cs-uri-stem sc-status\r\n2026-12-08 23:59:59 POST /upload 403\r\n";
    let http_error = b"#Fields: date time s-reason\r\n2026-12-09 12:01:00 BadRequest\r\n";
    {
        let mut disk = FileBackend::create(root.join("web.dd"), 66 << 20).unwrap();
        let table = Gpt::build(vec![Partition::new(
            2048,
            131072,
            PartitionKind::MicrosoftBasicData,
        )])
        .unwrap();
        table.write(&mut disk).unwrap();
        {
            let mut volume = slice_partition(&table, &mut disk, 0).unwrap();
            let mut ntfs = Ntfs::format(&mut volume, &Default::default()).unwrap();
            let meta = FileMeta::default();
            for path in [
                "/Windows",
                "/Windows/System32",
                "/Windows/System32/inetsrv",
                "/Windows/System32/inetsrv/config",
                "/Windows/System32/LogFiles",
                "/Windows/System32/LogFiles/HTTPERR",
                "/Logs",
                "/Logs/IIS",
                "/Logs/IIS/W3SVC1",
                "/Logs/IIS/accounting",
                "/IISConfig",
                "/Logs/Other",
            ] {
                ntfs.create_dir(&mut volume, path, meta).unwrap();
            }
            let mut add = |path: &str, bytes: &[u8]| {
                ntfs.create_file_from_reader(
                    &mut volume,
                    path,
                    &mut &bytes[..],
                    bytes.len() as u64,
                    meta,
                )
                .unwrap();
            };
            add(
                "/Windows/System32/inetsrv/config/redirection.config",
                redirect,
            );
            add("/IISConfig/applicationHost.config", config);
            add("/IISConfig/sites.config", sites);
            add("/Logs/IIS/accounting/unrelated.csv", b"unrelated");
            add("/Logs/IIS/W3SVC1/u_ex261209.log", access_log);
            add("/Logs/IIS/W3SVC1/u_ex261208.log", previous_log);
            add(
                "/Windows/System32/LogFiles/HTTPERR/httperr1.log",
                http_error,
            );
            add("/Logs/Other/app.log", b"unrelated");
            ntfs.flush(&mut volume).unwrap();
        }
        disk.sync().unwrap();
    }
    success(
        root,
        &[
            "collect",
            "-w",
            "--image",
            "web.dd",
            "--computer",
            "WEB",
            "--artifact",
            "windows.iis",
            "--zip",
            "triage.zip",
            "--reserve-mib",
            "0",
        ],
    );
    let mut zip = zip::ZipArchive::new(fs::File::open(root.join("triage.zip")).unwrap()).unwrap();
    let names: Vec<_> = zip.file_names().map(|n| n.unwrap().into_owned()).collect();
    for (path, expected) in [
        (
            "/Volume-1/Logs/IIS/W3SVC1/u_ex261209.log",
            access_log.as_slice(),
        ),
        (
            "/Volume-1/Logs/IIS/W3SVC1/u_ex261208.log",
            previous_log.as_slice(),
        ),
        (
            "/Volume-1/Windows/System32/LogFiles/HTTPERR/httperr1.log",
            http_error.as_slice(),
        ),
        (
            "/Volume-1/Windows/System32/inetsrv/config/redirection.config",
            redirect.as_slice(),
        ),
        (
            "/Volume-1/IISConfig/applicationHost.config",
            config.as_slice(),
        ),
        ("/Volume-1/IISConfig/sites.config", sites.as_slice()),
    ] {
        let name = names
            .iter()
            .find(|n| n.ends_with(path))
            .unwrap_or_else(|| panic!("Missing {path}"));
        let mut bytes = Vec::new();
        zip.by_name(name).unwrap().read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, expected, "{path}");
    }
    assert!(
        !names.iter().any(|n| n.ends_with("/Logs/Other/app.log")
            || n.ends_with("/Logs/IIS/accounting/unrelated.csv"))
    );
}

#[test]
fn missing_partition_in_truncated_dd_makes_readable_collection_partial() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    let mut bytes = vec![0u8; 512];
    bytes[510..512].copy_from_slice(&[0x55, 0xaa]);
    for (slot, lba) in [(0, 1u32), (1, 8192u32)] {
        let entry = &mut bytes[446 + slot * 16..462 + slot * 16];
        entry[4] = 7;
        entry[8..12].copy_from_slice(&lba.to_le_bytes());
        entry[12..16].copy_from_slice(&((NTFS.len() / 512) as u32).to_le_bytes());
    }
    bytes.extend_from_slice(NTFS);
    fs::write(root.join("truncated.dd"), bytes).unwrap();
    let result = command(
        root,
        &[
            "collect",
            "-w",
            "--image",
            "truncated.dd",
            "--artifact",
            "windows.ntfs.mft",
            "--reserve-mib",
            "0",
            "-o",
            "out",
        ],
    );
    assert_eq!(
        result.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let run = fs::read_dir(root.join("out"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let plan: Plan =
        serde_json::from_slice(&fs::read(run.join(kumade::paths::record("Plan.json"))).unwrap())
            .unwrap();
    assert_eq!(plan.issues.len(), 1);
    assert!(plan.issues[0].reason.contains("partition at byte 4194304"));
    assert_eq!(
        sha256(&fs::read(run.join("Volume-1/$MFT")).unwrap()),
        HASHES[3]
    );
    let summary: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join(kumade::paths::record("Summary.json"))).unwrap())
            .unwrap();
    assert_eq!(summary["Completeness"], "Partial");
}

#[test]
fn wof_and_app_aliases_in_raw_and_segmented_images() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    let mut disk = NTFS.to_vec();
    // The fixture's MFT starts at cluster 32 (512-byte clusters).
    // Replace record 65's data and give the empty record 64 an alias tag.
    let file_at = 32 * 512 + 65 * 1024;
    let alias_at = file_at - 1024;
    let data_at = 352;
    let alias_rp = 344 + 24;

    // A sparse 4 KiB file, a resident WofCompressedData stream compressed
    // by wimlib (LZX, "regf" and 4092 zeros), and its WOF file-provider tag.
    let file = &mut disk[file_at..file_at + 1024];
    assert_eq!(&file[..4], b"FILE");
    assert_eq!(file[data_at], 0x80);
    let fixup = [file[510], file[511]];
    let a = &mut file[data_at..data_at + 256];
    a.fill(0);
    a[..16].copy_from_slice(&[128, 0, 0, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 128, 2, 0]);
    a[24] = 8 - 1;
    a[32] = 72;
    for i in [40, 48, 56] {
        a[i..i + 8].copy_from_slice(&4096u64.to_le_bytes());
    }
    a[72..75].copy_from_slice(&[1, 8, 0]);
    a[80..104].copy_from_slice(&[
        128, 0, 0, 0, 120, 0, 0, 0, 0, 17, 24, 0, 0, 0, 4, 0, 56, 0, 0, 0, 64, 0, 0, 0,
    ]);
    let name: Vec<_> = "WofCompressedData"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    a[104..104 + name.len()].copy_from_slice(&name);
    let packed = [
        0, 33, 0, 0, 0, 0, 0, 0, 50, 0, 49, 0, 251, 12, 187, 186, 190, 79, 0, 152, 0, 0, 0, 0, 0,
        0, 16, 1, 115, 134, 190, 239, 0, 249, 0, 0, 0, 0, 0, 0, 2, 0, 31, 2, 255, 255, 160, 241,
        179, 111, 85, 149, 85, 85, 0, 0,
    ];
    a[144..200].copy_from_slice(&packed);
    a[200..224].copy_from_slice(&[
        192, 0, 0, 0, 48, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 24, 0, 0, 0, 24, 0, 0, 0,
    ]);
    a[224..248].copy_from_slice(&[
        23, 0, 0, 128, 16, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0,
    ]);
    a[248..252].fill(255);
    file[24..28].copy_from_slice(&((data_at + 256) as u32).to_le_bytes());
    file.copy_within(510..512, 50);
    file[510..512].copy_from_slice(&fixup);
    let alias = &mut disk[alias_at..alias_at + 1024];
    assert_eq!(&alias[..4], b"FILE");
    assert_eq!(alias[alias_rp], 255);
    let raw = [27, 0, 0, 128, 4, 0, 0, 0, 3, 0, 0, 0];
    // A separate, explicitly requested named stream on the alias is data.
    let extra = &mut alias[alias_rp..alias_rp + 40];
    extra.fill(0);
    extra[..24].copy_from_slice(&[
        128, 0, 0, 0, 40, 0, 0, 0, 0, 3, 24, 0, 0, 0, 3, 0, 4, 0, 0, 0, 32, 0, 0, 0,
    ]);
    extra[24..30].copy_from_slice(b"t\0a\0g\0");
    extra[32..36].copy_from_slice(b"note");
    let attr = &mut alias[alias_rp + 40..alias_rp + 88];
    attr.fill(0);
    attr[..24].copy_from_slice(&[
        192, 0, 0, 0, 40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 12, 0, 0, 0, 24, 0, 0, 0,
    ]);
    attr[24..36].copy_from_slice(&raw);
    attr[40..44].fill(255);
    alias[24..28].copy_from_slice(&((alias_rp + 88) as u32).to_le_bytes());

    fs::write(root.join("case.dd"), &disk).unwrap();
    let mut options = SequentialOptions::new(disk.len() as u64);
    options.chunks_per_segment = 8;
    options.write.format = ewf_image::WriteFormat::Ewf1Physical;
    options.write.compression = ewf_image::WriteCompression::Zlib;
    let mut writer = SequentialWriter::create(root.join("case.E01"), options).unwrap();
    writer.write_all(&disk).unwrap();
    writer.finish().unwrap();
    fs::write(
        root.join("catalog.yaml"),
        r#"
SchemaVersion: 1
Artifacts:
  - Id: test.content
    Name: Content
    Category: Test
    Patterns: ['file-with-12345', 'empty-file']
    RawPaths: ['empty-file:tag', 'file-with-12345:WofCompressedData']
"#,
    )
    .unwrap();
    for (image, dest) in [("case.dd", "raw"), ("case.E01", "ewf")] {
        success(
            root,
            &[
                "collect",
                "-w",
                "--image",
                image,
                "--catalog",
                "catalog.yaml",
                "--reserve-mib",
                "0",
                "-P",
                "-o",
                dest,
            ],
        );
        let run = fs::read_dir(root.join(dest))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        success(root, &["verify", run.to_str().unwrap()]);
        let plan: Plan = serde_json::from_slice(
            &fs::read(run.join(kumade::paths::record("Plan.json"))).unwrap(),
        )
        .unwrap();
        assert!(plan.issues.is_empty());
        assert_eq!(plan.files.iter().filter(|f| f.app_exec_link).count(), 1);
        assert!(!run.join("Volume-1/empty-file").exists());
        let mut expected = vec![0; 4096];
        expected[..4].copy_from_slice(b"regf");
        assert_eq!(
            fs::read(run.join("Volume-1/file-with-12345")).unwrap(),
            expected
        );
        let rows = fs::read_to_string(run.join(kumade::paths::record("Manifest.jsonl"))).unwrap();
        let rows: Vec<_> = rows
            .lines()
            .map(|s| serde_json::from_str::<Record>(s).unwrap())
            .collect();
        assert_eq!(rows.len(), 4);
        for (name, bytes) in [
            ("tag", b"note".as_slice()),
            ("WofCompressedData", packed.as_slice()),
        ] {
            let stream = rows
                .iter()
                .find(|r| r.stream_name.as_deref() == Some(name))
                .unwrap();
            assert_eq!(stream.method, "ImageNTFS");
            assert!(
                stream
                    .relative_output_path
                    .as_ref()
                    .unwrap()
                    .starts_with("_KumadeStreams/")
            );
            assert_eq!(
                fs::read(run.join(stream.relative_output_path.as_ref().unwrap())).unwrap(),
                bytes
            );
        }
        let row = rows
            .into_iter()
            .find(|r| r.method == "ImageAppExecLink")
            .unwrap();
        let output = row.relative_output_path.unwrap();
        assert!(output.starts_with("ReparsePoints/") && output.ends_with(".appexeclink.bin"));
        assert_eq!(fs::read(run.join(output)).unwrap(), raw);
    }
}

#[cfg(target_pointer_width = "64")]
#[test]
fn image_reparse_point_is_reported_without_creating_an_empty_payload() {
    use fstool::{
        block::{BlockDevice, FileBackend},
        fs::{FileMeta, ntfs::Ntfs},
    };
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    {
        let mut dev = FileBackend::create(root.join("links.dd"), 16 << 20).unwrap();
        let mut ntfs = Ntfs::format(&mut dev, &Default::default()).unwrap();
        ntfs.create_file_from_reader(
            &mut dev,
            "/note.txt",
            &mut &b"hello"[..],
            5,
            FileMeta::default(),
        )
        .unwrap();
        ntfs.create_symlink(&mut dev, "/note-link.txt", "note.txt", FileMeta::default())
            .unwrap();
        ntfs.flush(&mut dev).unwrap();
        dev.sync().unwrap();
    }
    fs::write(root.join("catalog.yaml"), "SchemaVersion: 1\nArtifacts:\n  - Id: test.links\n    Name: Links\n    Category: Test\n    Patterns: ['*.txt']\n").unwrap();
    let result = command(
        root,
        &[
            "collect",
            "-w",
            "--image",
            "links.dd",
            "--catalog",
            "catalog.yaml",
            "--reserve-mib",
            "0",
            "-o",
            "out",
        ],
    );
    assert_eq!(
        result.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let run = fs::read_dir(root.join("out"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let plan: Plan =
        serde_json::from_slice(&fs::read(run.join(kumade::paths::record("Plan.json"))).unwrap())
            .unwrap();
    assert!(plan.issues.iter().any(|i| i.path.ends_with("note-link.txt")
        && i.status == "Unsupported"
        && i.reason.contains("reparse")));
    assert!(!run.join("Volume-1/note-link.txt").exists());
    assert_eq!(fs::read(run.join("Volume-1/note.txt")).unwrap(), b"hello");
    assert_eq!(
        fs::read_to_string(run.join(kumade::paths::record("Manifest.jsonl")))
            .unwrap()
            .lines()
            .count(),
        1
    );
}

/// Append a resident `$REPARSE_POINT` attribute to MFT record `record` of a bare NTFS volume
/// whose MFT is contiguous.
#[cfg(target_pointer_width = "64")]
fn add_reparse_point(disk: &mut [u8], record: u64, point: &[u8], missing_first_extent: bool) {
    let sector = usize::from(u16::from_le_bytes([disk[11], disk[12]]));
    let cluster = sector * usize::from(disk[13]);
    let mft = u64::from_le_bytes(disk[48..56].try_into().unwrap()) as usize * cluster;
    let size = match disk[64] as i8 {
        n if n < 0 => 1usize << -n,
        n => n as usize * cluster,
    };
    let rec = &mut disk[mft + record as usize * size..][..size];
    assert_eq!(&rec[..4], b"FILE");
    let usa = usize::from(u16::from_le_bytes([rec[4], rec[5]]));
    let count = usize::from(u16::from_le_bytes([rec[6], rec[7]]));
    let stride = size / (count - 1);
    for i in 1..count {
        let end = i * stride - 2;
        rec.copy_within(usa + 2 * i..usa + 2 * i + 2, end);
    }
    let mut end = usize::from(u16::from_le_bytes([rec[20], rec[21]]));
    let mut changed = false;
    while rec[end..end + 4] != [0xff; 4] {
        // A surviving continuation of the unnamed $DATA stream with its first extent missing.
        if missing_first_extent
            && rec[end..end + 4] == 0x80u32.to_le_bytes()
            && rec[end + 8] == 1
            && rec[end + 9] == 0
        {
            rec[end + 16..end + 24].copy_from_slice(&1u64.to_le_bytes());
            changed = true;
        }
        end += u32::from_le_bytes(rec[end + 4..end + 8].try_into().unwrap()) as usize;
    }
    assert_eq!(changed, missing_first_extent);
    let id = u16::from_le_bytes([rec[40], rec[41]]);
    let length = (24 + point.len()).next_multiple_of(8);
    let mut attr = vec![0; length];
    attr[..4].copy_from_slice(&0xc0u32.to_le_bytes());
    attr[4..8].copy_from_slice(&(length as u32).to_le_bytes());
    attr[14..16].copy_from_slice(&id.to_le_bytes());
    attr[16..20].copy_from_slice(&(point.len() as u32).to_le_bytes());
    attr[20] = 24;
    attr[24..24 + point.len()].copy_from_slice(point);
    attr.extend([0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]);
    rec[end..end + attr.len()].copy_from_slice(&attr);
    rec[24..28].copy_from_slice(&((end + attr.len()) as u32).to_le_bytes());
    rec[40..42].copy_from_slice(&(id + 1).to_le_bytes());
    let usn = [rec[usa], rec[usa + 1]];
    for i in 1..count {
        let end = i * stride - 2;
        rec.copy_within(end..end + 2, usa + 2 * i);
        rec[end..end + 2].copy_from_slice(&usn);
    }
}

#[cfg(target_pointer_width = "64")]
fn collect_onedrive(root: &Path, missing_first_extent: bool) -> (Output, std::path::PathBuf) {
    use fstool::{
        block::{BlockDevice, FileBackend},
        fs::{FileMeta, ntfs::Ntfs},
    };
    use ys_vhdx_mount::image::{Image, ROOT_RECORD};
    let path = root.join("onedrive.dd");
    {
        let mut dev = FileBackend::create(&path, 16 << 20).unwrap();
        let mut ntfs = Ntfs::format(&mut dev, &Default::default()).unwrap();
        ntfs.create_dir(&mut dev, "/OneDrive", FileMeta::default())
            .unwrap();
        let payload: &[u8] = if missing_first_extent {
            &[0x60; 8192]
        } else {
            b"downloaded"
        };
        ntfs.create_file_from_reader(
            &mut dev,
            "/OneDrive/notes.txt",
            &mut &payload[..],
            payload.len() as u64,
            FileMeta::default(),
        )
        .unwrap();
        ntfs.flush(&mut dev).unwrap();
        dev.sync().unwrap();
    }
    let (folder, file) = {
        let file = fs::File::open(&path).unwrap();
        let size = file.metadata().unwrap().len();
        let image = Image::from_disk(Box::new(file), size, 512).unwrap();
        let vol = &image.volumes[0];
        let folder = vol.lookup(ROOT_RECORD, "OneDrive").unwrap().unwrap().record;
        let file = vol.lookup(folder, "notes.txt").unwrap().unwrap().record;
        (folder, file)
    };
    // OneDrive tags its folders and files with IO_REPARSE_TAG_CLOUD_* (here CLOUD_6).
    let cloud = [0x1a, 0x60, 0, 0x90, 8, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
    let mut disk = fs::read(&path).unwrap();
    add_reparse_point(&mut disk, folder, &cloud, false);
    add_reparse_point(&mut disk, file, &cloud, missing_first_extent);
    fs::write(&path, disk).unwrap();
    fs::write(root.join("catalog.yaml"), "SchemaVersion: 1\nArtifacts:\n  - Id: test.onedrive\n    Name: OneDrive\n    Category: Test\n    Patterns: ['OneDrive/*.txt']\n").unwrap();
    let result = command(
        root,
        &[
            "collect",
            "-w",
            "--image",
            "onedrive.dd",
            "--catalog",
            "catalog.yaml",
            "--reserve-mib",
            "0",
            "-o",
            "out",
        ],
    );
    let run = fs::read_dir(root.join("out"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    (result, run)
}

#[cfg(target_pointer_width = "64")]
#[test]
fn downloaded_onedrive_files_and_folders_are_collected_from_images() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    let (result, run) = collect_onedrive(root, false);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    success(root, &["verify", run.to_str().unwrap()]);
    let plan: Plan =
        serde_json::from_slice(&fs::read(run.join(kumade::paths::record("Plan.json"))).unwrap())
            .unwrap();
    assert!(plan.issues.is_empty(), "{:?}", plan.issues);
    assert_eq!(
        fs::read(run.join("Volume-1/OneDrive/notes.txt")).unwrap(),
        b"downloaded"
    );
}

#[cfg(target_pointer_width = "64")]
#[test]
fn missing_onedrive_extent_makes_the_collection_partial_without_an_empty_payload() {
    let tmp = tempdir().unwrap();
    let (result, run) = collect_onedrive(tmp.path(), true);
    assert_eq!(
        result.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let plan: Plan =
        serde_json::from_slice(&fs::read(run.join(kumade::paths::record("Plan.json"))).unwrap())
            .unwrap();
    assert!(
        plan.issues
            .iter()
            .any(|i| i.path.ends_with("notes.txt") && i.reason.contains("VCN 0")),
        "{:?}",
        plan.issues
    );
    assert!(!run.join("Volume-1/OneDrive/notes.txt").exists());
}

#[cfg(target_pointer_width = "64")]
#[test]
fn raw_sector_probe_does_not_lose_a_second_native_4kn_volume() {
    use fstool::{
        block::{BlockDevice, FileBackend},
        fs::{
            FileMeta,
            ntfs::{Ntfs, format::FormatOpts},
        },
    };
    use std::io::{Seek, SeekFrom, Write};
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    let volume_path = root.join("volume.bin");
    let size = 8u32 << 20;
    let sector = 4096u32;
    {
        let mut dev = FileBackend::create(&volume_path, u64::from(size)).unwrap();
        let mut opts = FormatOpts::default();
        opts.bytes_per_sector = 4096;
        opts.sectors_per_cluster = 1;
        let mut fs = Ntfs::format(&mut dev, &opts).unwrap();
        fs.create_file_from_reader(
            &mut dev,
            "/marker.txt",
            &mut &b"4kn"[..],
            3,
            FileMeta::default(),
        )
        .unwrap();
        fs.flush(&mut dev).unwrap();
        dev.sync().unwrap();
    }
    let mut disk = fs::File::create(root.join("native.dd")).unwrap();
    let mut mbr = [0u8; 512];
    mbr[510..].copy_from_slice(&[0x55, 0xaa]);
    // Under a mistaken 512-byte interpretation, entry two points to volume one.
    let starts = [2u32 << 20, 16u32 << 20];
    for (i, start) in starts.iter().enumerate() {
        let entry = &mut mbr[446 + i * 16..462 + i * 16];
        entry[4] = 7;
        entry[8..12].copy_from_slice(&(start / sector).to_le_bytes());
        entry[12..16].copy_from_slice(&(size / sector).to_le_bytes());
    }
    disk.write_all(&mbr).unwrap();
    for start in starts {
        disk.seek(SeekFrom::Start(u64::from(start))).unwrap();
        std::io::copy(&mut fs::File::open(&volume_path).unwrap(), &mut disk).unwrap();
    }
    drop(disk);
    fs::write(root.join("catalog.yaml"), "SchemaVersion: 1\nArtifacts:\n  - Id: test.marker\n    Name: Marker\n    Category: Test\n    Patterns: ['marker.txt']\n").unwrap();
    let bytes = fs::read(root.join("native.dd")).unwrap();
    let mut options = SequentialOptions::new(bytes.len() as u64);
    options.write.bytes_per_sector = sector;
    options.write.format = ewf_image::WriteFormat::Ewf1Physical;
    options.write.sectors_per_chunk = 8;
    options.chunks_per_segment = 256;
    let mut writer = SequentialWriter::create(root.join("native.E01"), options).unwrap();
    writer.write_all(&bytes).unwrap();
    writer.finish().unwrap();
    for (input, output) in [("native.dd", "raw"), ("native.E01", "ewf")] {
        success(
            root,
            &[
                "collect",
                "-w",
                "--image",
                input,
                "--catalog",
                "catalog.yaml",
                "--reserve-mib",
                "0",
                "-o",
                output,
            ],
        );
        let run = fs::read_dir(root.join(output))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let plan: Plan = serde_json::from_slice(
            &fs::read(run.join(kumade::paths::record("Plan.json"))).unwrap(),
        )
        .unwrap();
        let offsets: Vec<_> = plan
            .sources
            .iter()
            .map(|s| s.image.as_ref().unwrap().offset)
            .collect();
        assert_eq!(offsets, starts.map(u64::from));
        assert!(plan.issues.is_empty(), "{:?}", plan.issues);
        for volume in ["Volume-1", "Volume-2"] {
            assert_eq!(
                fs::read(run.join(volume).join("marker.txt")).unwrap(),
                b"4kn"
            );
        }
    }
}
