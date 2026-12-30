// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5
//! Isolated native-Windows VSS proof; never snapshots a runner's system volume.
#![cfg(windows)]
use anyhow::{Context, Result, ensure};
use kumade::{
    catalog::{DEFAULT_CATALOG, Rules},
    collect, discovery,
    model::{Record, SourceDiscovery},
    platform, verify, vss,
};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

fn native_shell() -> Result<PathBuf> {
    let root = PathBuf::from(std::env::var_os("SystemRoot").context("SystemRoot missing")?);
    ["Sysnative", "System32"]
        .into_iter()
        .map(|p| root.join(p).join("WindowsPowerShell/v1.0/powershell.exe"))
        .find(|p| p.is_file())
        .context("Native PowerShell missing")
}
struct Mounted {
    image: PathBuf,
    shell: PathBuf,
}
impl Drop for Mounted {
    fn drop(&mut self) {
        let _=Command::new(&self.shell).args(["-NoProfile","-NonInteractive","-Command","Dismount-DiskImage -ImagePath $env:KUMADE_VSS_TEST_IMAGE -ErrorAction Stop | Out-Null"]).env("KUMADE_VSS_TEST_IMAGE",&self.image).output();
    }
}
#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Volumes {
    ntfs: String,
}
/// A minimal PE32 whose only section is executable and maximally random.
fn packed_pe() -> Vec<u8> {
    let mut b = vec![0u8; 4608];
    b[..2].copy_from_slice(b"MZ");
    b[60..64].copy_from_slice(&128u32.to_le_bytes());
    b[128..132].copy_from_slice(b"PE\0\0");
    b[132..134].copy_from_slice(&0x14cu16.to_le_bytes());
    b[134..136].copy_from_slice(&1u16.to_le_bytes());
    b[148..150].copy_from_slice(&224u16.to_le_bytes());
    b[150..152].copy_from_slice(&2u16.to_le_bytes());
    b[152..154].copy_from_slice(&0x10bu16.to_le_bytes());
    b[376..381].copy_from_slice(b".text");
    b[392..396].copy_from_slice(&4096u32.to_le_bytes());
    b[396..400].copy_from_slice(&512u32.to_le_bytes());
    b[412..416].copy_from_slice(&0x60000020u32.to_le_bytes());
    for (i, v) in b[512..].iter_mut().enumerate() {
        *v = (i % 256) as u8;
    }
    b
}

fn record_rows(root: &Path) -> Result<Vec<Record>> {
    fs::read_to_string(root.join(kumade::paths::record("Manifest.jsonl")))?
        .lines()
        .map(|l| Ok(serde_json::from_str(l)?))
        .collect()
}

fn assert_complete(root: &Path, summary: &kumade::model::Summary) {
    assert_eq!(
        summary.completeness,
        "CompleteWithinSelectedPrototypeScope",
        "{summary:?}\nDiscovery issues: {}\nAcquisition errors: {}",
        fs::read_to_string(root.join(kumade::paths::record("DiscoveryIssues.csv")))
            .unwrap_or_default(),
        fs::read_to_string(root.join(kumade::paths::record("Errors.csv"))).unwrap_or_default(),
    );
}

// Reuse the isolated NTFS volume so all three cases exercise the live CLI.
fn check_wizard_destinations(volume: &str, root: &Path, other_volume: &Path) -> Result<()> {
    let staging = root.join("wizard-staging");
    let output = other_volume.join("wizard-output");
    let conflicting_output = root.join("wizard-output");
    for (destination, answers, expect_wizard, expect_vss) in [
        (&conflicting_output, "", false, false),
        (&output, "y\nq\n", true, false),
        (&output, "n\nq\n", true, true),
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_kumade"))
            .args(["collect", "--volume", volume, "-o"])
            .arg(destination)
            .arg("--memory-staging-dir")
            .arg(&staging)
            // RAM is unavailable, so the first answer selects live inventory.
            .arg("--dumpit")
            .arg(other_volume.join("absent-dumpit.exe"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if !answers.is_empty() {
            child.stdin.take().unwrap().write_all(answers.as_bytes())?;
        }
        let result = child.wait_with_output()?;
        let stdout = String::from_utf8_lossy(&result.stdout);
        let stderr = String::from_utf8_lossy(&result.stderr);
        ensure!(
            stdout.contains("Collection wizard:") == expect_wizard,
            "{stdout} {stderr}"
        );
        ensure!(
            stdout.contains("Live system inventory?") == expect_wizard,
            "{stdout} {stderr}"
        );
        ensure!(
            stdout.contains("Copy from new VSS snapshot?") == expect_vss,
            "{stdout} {stderr}"
        );
        if expect_vss {
            ensure!(stderr.contains("Wizard cancelled"), "{stdout} {stderr}");
        } else {
            ensure!(
                result.status.code() == Some(2) && stderr.contains("same volume"),
                "{stdout} {stderr}"
            );
            ensure!(
                stderr.contains("--memory-staging-dir") == expect_wizard,
                "{stderr}"
            );
        }
        ensure!(!destination.exists() && !staging.exists());
    }

    let mut cached = platform::live_sources(None)?;
    let id = cached
        .sources
        .iter()
        .find(|source| {
            source.raw_device.as_ref().is_some_and(|path| {
                path.to_string_lossy()
                    .eq_ignore_ascii_case(volume.trim_end_matches('\\'))
            })
        })
        .context("Fixture is absent from automatic live sources")?
        .id
        .clone();
    let count = cached.sources.len();
    platform::exclude_staging_from_live_sources(&mut cached, &staging)?;
    ensure!(cached.sources.len() + 1 == count);
    ensure!(cached.sources.iter().all(|source| source.id != id));
    ensure!(cached.issues.iter().any(|issue| issue.source_id == id
        && issue.status == "Excluded"
        && issue.reason.starts_with("Destination volume")));
    Ok(())
}

#[test]
fn locked_file_snapshot_content_raw_ntfs_cleanup_and_cli_backends() -> Result<()> {
    #[cfg(target_arch = "x86")]
    {
        // The normal x86 Windows CI binary runs under WOW64; it must fail closed.
        if let Err(error) = vss::check_host() {
            ensure!(
                error.to_string().contains("native"),
                "Unexpected VSS rejection: {error:#}"
            );
            eprintln!("VSS creation requires a native requester; x86 WOW64 rejection verified.");
            return Ok(());
        }
    }
    vss::check_host()?;
    let temp = tempfile::tempdir()?;
    let image = temp.path().join("vss-test.vhdx");
    let script = temp.path().join("diskpart.txt");
    let shell = native_shell()?;
    // The provider’s default diff-area quota must exceed its minimum allocation.
    // A tiny NTFS volume can report VSS support yet fail with insufficient storage.
    let setup = r#"
$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
@"
create vdisk file="$env:KUMADE_VSS_TEST_IMAGE" maximum=8192 type=expandable
select vdisk file="$env:KUMADE_VSS_TEST_IMAGE"
attach vdisk
create partition primary
format fs=ntfs quick label=KumadeVssTest
assign
"@ | Set-Content -LiteralPath $env:KUMADE_VSS_TEST_SCRIPT -Encoding ascii
& diskpart.exe /s $env:KUMADE_VSS_TEST_SCRIPT | Out-Null
try {
    $volumes=@(Get-DiskImage -ImagePath $env:KUMADE_VSS_TEST_IMAGE | Get-Disk | Get-Partition | Get-Volume)
    $n=@($volumes | Where-Object FileSystem -eq NTFS)
    if ($n.Count -ne 1) { throw 'Expected one isolated NTFS volume' }
    # Only the freshly created test volume: never change runner/system quotas.
    $storage = & vssadmin.exe add shadowstorage "/for=$($n[0].UniqueId)" "/on=$($n[0].UniqueId)" /maxsize=1GB 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Cannot configure owned fixture shadow storage: $storage" }
    @{Ntfs=$n[0].UniqueId} | ConvertTo-Json -Compress
} catch {Dismount-DiskImage -ImagePath $env:KUMADE_VSS_TEST_IMAGE -ErrorAction SilentlyContinue | Out-Null; throw}
"#;
    let output = Command::new(&shell)
        .args(["-NoProfile", "-NonInteractive", "-Command", setup])
        .env("KUMADE_VSS_TEST_IMAGE", &image)
        .env("KUMADE_VSS_TEST_SCRIPT", &script)
        .output()?;
    ensure!(
        output.status.success(),
        "Fixture setup failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let _mounted = Mounted {
        image,
        shell: shell.clone(),
    };
    let text = String::from_utf8(output.stdout)?;
    let volumes: Volumes = serde_json::from_str(text.trim().trim_start_matches('﻿'))?;
    let source_root = platform::canonicalize(Path::new(&volumes.ntfs))?;
    check_wizard_destinations(&volumes.ntfs, &source_root, temp.path())?;
    let prefetch = source_root.join("Windows/Prefetch");
    fs::create_dir_all(&prefetch)?;
    // Ordinary test file, not the system swapfile. The acquisition policy
    // must refuse its reserved paging name and account for that refusal.
    fs::write(source_root.join("swapfile.sys"), b"excluded paging fixture")?;
    // A packed-looking PE outside the catalog: the entropy walk must find it on
    // the frozen snapshot root, which has no DOS or GUID name.
    fs::create_dir_all(source_root.join("Windows/System32"))?;
    fs::write(source_root.join("Windows/System32/packed.exe"), packed_pe())?;
    let path = prefetch.join("LOCKED.pf");
    let mut locked = OpenOptions::new()
        .write(true)
        .read(true)
        .create_new(true)
        .share_mode(0)
        .open(&path)?;
    locked.write_all(b"before snapshot")?;
    locked.sync_all()?;
    ensure!(
        fs::read(&path).is_err(),
        "Fixture must block ordinary live reads"
    );
    let mut source = discovery::directory_source(&source_root, "VSS-TEST", "VSS-TEST")?;
    source.live = true;
    source.raw_device = Some(PathBuf::from(volumes.ntfs.trim_end_matches('\\')));
    // These open normally, then Windows denies the first read of the locked range.
    let lock_rules = Rules::load(
        "SchemaVersion: 1\nArtifacts:\n - {Id: test.locks, Name: Locks, Category: Test, Patterns: ['byte-lock-*.dat']}",
    )?;
    let lock_output = temp.path().join("byte-lock-output");
    fs::create_dir(&lock_output)?;
    let mut locks = Vec::new();
    for (name, bytes) in [("empty", b"".as_slice()), ("resident", b"locked bytes")] {
        let file = fs::File::create(source_root.join(format!("byte-lock-{name}.dat")))?;
        (&file).write_all(bytes)?;
        file.sync_all()?;
        file.lock()?;
        locks.push(file);
    }
    let lock_plan = discovery::build_plan(vec![source.clone()], &lock_rules, &[], false)?;
    ensure!(lock_plan.files.len() == locks.len());
    for item in &lock_plan.files {
        let row = collect::acquire_one(&lock_output, &source, item, 0, &mut Default::default());
        ensure!(
            row.method == "RawNTFS" && row.verified && row.source_read_retries == 2,
            "{row:?}"
        );
        let expected = if item.relative_path == Path::new("byte-lock-empty.dat") {
            b"".as_slice()
        } else {
            b"locked bytes"
        };
        ensure!(
            fs::read(lock_output.join(row.relative_output_path.context("Missing lock output")?))?
                == expected
        );
    }
    drop(locks);
    let mut discovered = SourceDiscovery {
        sources: vec![source],
        issues: Vec::new(),
    };
    let mut owned = match vss::prepare_sources(&mut discovered, 120) {
        Ok(session) => session,
        Err(error) => {
            let diagnostics = Command::new(&shell)
                .args(["-NoProfile", "-NonInteractive", "-Command", "Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='VSS';StartTime=(Get-Date).AddMinutes(-5)} -ErrorAction SilentlyContinue | Select-Object -First 5 TimeCreated,Id,Message | Format-List | Out-String -Width 180"])
                .output()?;
            anyhow::bail!(
                "{error:#}\nVSS diagnostics: {}{}",
                String::from_utf8_lossy(&diagnostics.stdout),
                String::from_utf8_lossy(&diagnostics.stderr)
            );
        }
    };
    assert_eq!(discovered.sources.len(), 1);
    let snapshot = owned.snapshots()[0].clone();
    let snapshot_root = vss::snapshot_device_root(&snapshot.device_object)?;
    locked.seek(SeekFrom::Start(0))?;
    locked.write_all(b"after snapshot!")?;
    locked.sync_all()?;
    assert_eq!(
        fs::read(snapshot_root.join("Windows/Prefetch/LOCKED.pf"))?,
        b"before snapshot"
    );
    // Raw NTFS must use the same frozen content, never fall back to live bytes.
    let mut raw = kumade::raw::RawVolume::open(&snapshot.device_object)?;
    let mut raw_bytes = Vec::new();
    raw.copy_file_with_attributes(
        Path::new("Windows/Prefetch/LOCKED.pf"),
        None,
        &mut raw_bytes,
        |_, _| Ok(()),
    )?;
    assert_eq!(raw_bytes, b"before snapshot");
    drop(raw);
    // Exercise forensic-copy's unbuffered handle and final partition sector too.
    let device = OpenOptions::new()
        .read(true)
        .share_mode(3)
        .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_NO_BUFFERING)
        .open(&snapshot.device_object)?;
    let mut length = 0i64;
    let mut returned = 0;
    ensure!(
        // SAFETY: read-only device, correctly sized length output and output count.
        unsafe {
            windows_sys::Win32::System::IO::DeviceIoControl(
                device.as_raw_handle(),
                windows_sys::Win32::System::Ioctl::IOCTL_DISK_GET_LENGTH_INFO,
                std::ptr::null(),
                0,
                (&mut length as *mut i64).cast(),
                8,
                &mut returned,
                std::ptr::null_mut(),
            )
        } != 0,
        "Snapshot partition length query failed: {}",
        std::io::Error::last_os_error()
    );
    ensure!(
        // SAFETY: synchronous read-only device; control has no input/output payload.
        unsafe {
            windows_sys::Win32::System::IO::DeviceIoControl(
                device.as_raw_handle(),
                windows_sys::Win32::System::Ioctl::FSCTL_ALLOW_EXTENDED_DASD_IO,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            )
        } != 0,
        "Snapshot extended partition access failed: {}",
        std::io::Error::last_os_error()
    );
    let mut device = kumade::raw::DeviceReader::new(device, u64::try_from(length)?, 512)?;
    device.seek(SeekFrom::End(-512))?;
    device.read_exact(&mut [0u8; 512])?;
    drop(device);
    let rules = Rules::load(DEFAULT_CATALOG)?;
    let mut plan = discovery::build_plan(
        discovered.sources,
        &rules,
        &["windows.prefetch".into(), "windows.ntfs.mft".into()],
        false,
    )?;
    plan.issues.extend(discovered.issues);
    let options = collect::Options {
        remote: None,
        threads: 2,
        reserve_bytes: 0,
        quiet: true,
        verbose: false,
        ntfs_metadata: false,
        host_reserve: None,
        case: Default::default(),
        priority: None,
        live_info: None,
        html_summary: None,
        process_scan: None,
        early: None,
        file_scan: None,
        persistence: None,
        entropy: None,
        unsigned_pe: None,
    };
    let (root, summary) = collect::collect(&plan, &temp.path().join("direct"), &options)?;
    assert_complete(&root, &summary);
    let rows = record_rows(&root)?;
    let row = rows
        .iter()
        .find(|r| r.source_path.ends_with("LOCKED.pf"))
        .context("Locked file not collected")?;
    ensure!(
        row.status == "Acquired",
        "Snapshot file acquisition failed: {}",
        row.reason
    );
    assert_eq!(row.method, "VssNativeRead");
    assert_eq!(
        fs::read(root.join(row.relative_output_path.as_ref().unwrap()))?,
        b"before snapshot"
    );
    let mft = rows
        .iter()
        .find(|r| r.artifact_ids.contains("windows.ntfs.mft"))
        .context("MFT missing")?;
    ensure!(
        mft.status == "Acquired",
        "Snapshot MFT acquisition failed: {}",
        mft.reason
    );
    assert_eq!(mft.method, "VssRawNTFS");
    assert_eq!(
        &fs::read(root.join(mft.relative_output_path.as_ref().unwrap()))?[..4],
        b"FILE"
    );
    assert!(verify::verify(&root)?.1);
    let canonical = platform::canonicalize(&snapshot_root)?;
    assert!(
        canonical
            .to_string_lossy()
            .to_ascii_lowercase()
            .starts_with("\\\\?\\globalroot\\device\\harddiskvolumeshadowcopy"),
        "{}",
        canonical.display()
    );
    // Plan-time scan over the snapshot root (`plan --high-entropy` on a snapshot source).
    let mut scanned = plan.clone();
    kumade::entropy::augment_plan(
        &mut scanned,
        &kumade::entropy::Settings::default(),
        &temp.path().join("planned"),
        2,
        true,
    )?;
    let planned = scanned
        .entropy_scan
        .as_ref()
        .context("Entropy report missing")?;
    assert!(
        planned
            .observations
            .iter()
            .any(|o| o.relative_path == "Windows/System32/packed.exe" && o.status == "Selected"),
        "{planned:?}"
    );
    assert!(
        planned
            .observations
            .iter()
            .all(|o| !matches!(o.status.as_str(), "Error" | "EnumerationError")),
        "{planned:?}"
    );
    // Deferred scan after the selected artifacts, as `collect --high-entropy` runs it.
    let mut with_entropy = options.clone();
    with_entropy.entropy = Some(kumade::entropy::Settings::default());
    let (root, summary) = collect::collect(&plan, &temp.path().join("entropy"), &with_entropy)?;
    assert_complete(&root, &summary);
    let rows = record_rows(&root)?;
    let packed = rows
        .iter()
        .find(|r| r.source_path.ends_with("packed.exe"))
        .context("Snapshot entropy candidate was not acquired")?;
    assert_eq!(packed.status, "Acquired");
    assert!(
        packed
            .source_path
            .starts_with(&*snapshot_root.to_string_lossy()),
        "{}",
        packed.source_path
    );
    let report: Vec<serde_json::Value> =
        fs::read_to_string(root.join(kumade::paths::scan_result("HighEntropyBinaries.jsonl")))?
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()?;
    assert!(
        report
            .iter()
            .any(|r| r["RelativePath"] == "Windows/System32/packed.exe"
                && r["AnalysisStatus"] == "Selected"),
        "{report:?}"
    );
    assert!(
        report.iter().all(|r| !matches!(
            r["AnalysisStatus"].as_str(),
            Some("Error" | "EnumerationError")
        )),
        "{report:?}"
    );
    assert!(verify::verify(&root)?.1);
    // Another requester's snapshot must survive deletion of the first set.
    let other = vss::Session::create(std::slice::from_ref(&volumes.ntfs), 120)?;
    let other_root = vss::snapshot_device_root(&other.snapshots()[0].device_object)?;
    owned.close()?;
    assert_eq!(
        fs::read(other_root.join("Windows/Prefetch/LOCKED.pf"))?,
        b"after snapshot!"
    );
    drop(other); // error/unwind paths use the same owned-session RAII cleanup
    ensure!(
        !snapshot_root.exists() && !other_root.exists(),
        "Owned snapshot roots remain readable after cleanup"
    );
    drop(locked);
    // CLI integration exercises explicit volume selection and all artifact output backends.
    for mode in ["directory", "vhdx", "e01"] {
        let parent = temp.path().join(mode);
        let mut command = Command::new(env!("CARGO_BIN_EXE_kumade"));
        command.args([
            "collect",
            "--create-vss-snapshot",
            "--volume",
            &volumes.ntfs,
            "--artifact",
            "windows.prefetch",
            "--no-live-info",
            "--reserve-mib",
            "0",
            "--no-wizard",
            "-q",
        ]);
        match mode {
            "directory" => {
                command.arg("-o").arg(&parent);
            }
            "vhdx" => {
                command.arg("--vhdx").arg(parent.with_extension("vhdx"));
            }
            _ => {
                command.arg("--e01").arg(parent.with_extension("E01"));
            }
        }
        let output = command.output()?;
        ensure!(
            output.status.success(),
            "{mode} VSS CLI failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if mode == "directory" {
            let root = fs::read_dir(&parent)?
                .next()
                .context("Missing run directory")??
                .path();
            assert!(verify::verify(&root)?.1);
            let plan: serde_json::Value =
                serde_json::from_slice(&fs::read(root.join(kumade::paths::record("Plan.json")))?)?;
            assert_eq!(
                plan["Sources"][0]["Snapshot"]["Consistency"],
                "CrashConsistent"
            );
            assert_eq!(plan["Sources"][0]["Snapshot"]["WritersParticipated"], false);
            assert!(
                plan["Sources"][0]["Snapshot"]["OriginalVolume"]
                    .as_str()
                    .context("Missing original-volume provenance")?
                    .eq_ignore_ascii_case(&volumes.ntfs)
            );
            let rows = record_rows(&root)?;
            assert_eq!(
                rows.len(),
                1,
                "Explicit selection must acquire only the isolated fixture"
            );
            assert!(
                rows.iter()
                    .all(|r| r.method == "VssNativeRead" && r.status == "Acquired")
            );
            assert!(rows[0].source_path.ends_with("LOCKED.pf"));
        }
    }
    let parent = temp.path().join("paging");
    let output = Command::new(env!("CARGO_BIN_EXE_kumade"))
        .args([
            "collect",
            "--create-vss-snapshot",
            "--volume",
            &volumes.ntfs,
            "--artifact",
            "windows.paging",
            "--no-live-info",
            "--reserve-mib",
            "0",
            "--no-wizard",
            "-q",
            "-o",
        ])
        .arg(&parent)
        .output()?;
    ensure!(
        output.status.code() == Some(3),
        "Omitted paging must return Partial: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let root = fs::read_dir(parent)?
        .next()
        .context("Missing paging run")??
        .path();
    let rows = record_rows(&root)?;
    assert_eq!(rows.iter().filter(|r| r.status == "Failed").count(), 1);
    assert_eq!(rows.iter().filter(|r| r.status == "NotPresent").count(), 1);
    // The requester has exited and cleaned up its snapshot; verification must
    // still accept the sealed records and retain the partial completeness state.
    assert_eq!(verify::verify(&root)?, (0, false));
    let output = Command::new(env!("CARGO_BIN_EXE_kumade"))
        .arg("verify")
        .arg(&root)
        .output()?;
    ensure!(
        output.status.code() == Some(3),
        "Partial verification returned the wrong exit code: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("Integrity verified"));
    Ok(())
}
