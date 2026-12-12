// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5

//! Explicit, external DumpIt acquisition. Vendor executables are never redistributed.
use crate::{collect, model::*, platform};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[derive(Clone, Debug, clap::Args)]
#[group(id = "DumpItMemoryOptions")]
pub struct Args {
    /// Save RAM as a compressed DumpIt Memory.zdmp (convert it with Comae Z2Dmp before analysis)
    #[cfg_attr(target_os = "linux", arg(hide = true))]
    #[arg(long, requires = "memory")]
    pub memory_compress: bool,
    /// Do not copy active pagefiles during RAM capture (default: copy)
    #[cfg_attr(target_os = "linux", arg(hide = true))]
    #[arg(long, visible_alias = "no-pagefile", requires = "memory")]
    pub no_memory_pagefile: bool,
    /// Skip swapfile.sys during RAM capture (default: copy if present)
    #[cfg_attr(target_os = "linux", arg(hide = true))]
    #[arg(long, requires = "memory")]
    pub no_memory_swapfile: bool,
    /// DumpIt toolkit directory or executable (otherwise tools/DumpIt beside Kumade)
    #[cfg_attr(target_os = "linux", arg(hide = true))]
    #[arg(long, value_name = "FILE_OR_DIR")]
    pub dumpit: Option<PathBuf>,
    /// Trust a different DumpIt release by its independently verified SHA-256
    #[cfg_attr(target_os = "linux", arg(hide = true))]
    #[arg(long, value_name="SHA256", value_parser=parse_digest, requires="dumpit")]
    pub dumpit_sha256: Option<String>,
    /// RAM capture deadline in seconds
    #[cfg_attr(target_os = "linux", arg(hide = true))]
    #[arg(long, default_value_t=1800, value_parser=clap::value_parser!(u64).range(1..=86400))]
    pub memory_timeout: u64,
    /// Explicit RAM staging parent (required with --memory and remote delivery; prefer external storage)
    #[cfg_attr(target_os = "linux", arg(hide = true))]
    #[arg(long, value_name = "DIR")]
    pub memory_staging_dir: Option<PathBuf>,
}
impl Default for Args {
    fn default() -> Self {
        Self {
            memory_compress: false,
            no_memory_pagefile: false,
            no_memory_swapfile: false,
            dumpit: None,
            dumpit_sha256: None,
            memory_timeout: 1800,
            memory_staging_dir: None,
        }
    }
}
pub fn parse_digest(value: &str) -> std::result::Result<String, String> {
    if value.len() != 64 || !value.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("Expected 64 hexadecimal SHA-256 characters".into());
    }
    Ok(value.to_ascii_lowercase())
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Architecture {
    X86,
    X64,
    Arm64,
}
impl Architecture {
    pub fn folder(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X64 => "x64",
            Self::Arm64 => "ARM64",
        }
    }
    fn machine(self) -> u16 {
        match self {
            Self::X86 => 0x14c,
            Self::X64 => 0x8664,
            Self::Arm64 => 0xaa64,
        }
    }
    fn pinned(self) -> &'static str {
        match self {
            Self::X86 => "f4f353821178bdaf3e29b49db6e6d80c543081ac7a4312e5fdb5583b96815839",
            Self::X64 => "6a484c1db7718949c7027abde97e164c7e7e4e4214e3e29fe48ac4364c0cd23c",
            Self::Arm64 => "13bca00d0042748780b761fb93768754dfd96f48944e6cec75618cad93b3b5d5",
        }
    }
}
pub fn native_architecture() -> Result<Architecture> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, IsWow64Process2};
        let (mut process, mut native) = (0u16, 0u16);
        ensure!(
            // SAFETY: current process pseudo-handle and initialized writable machine codes.
            unsafe { IsWow64Process2(GetCurrentProcess(), &mut process, &mut native) } != 0,
            "Cannot determine native Windows architecture: {}",
            std::io::Error::last_os_error()
        );
        match native {
            0x14c => Ok(Architecture::X86),
            0x8664 => Ok(Architecture::X64),
            0xaa64 => Ok(Architecture::Arm64),
            v => bail!("Unsupported Windows architecture: {v}"),
        }
    }
    #[cfg(not(windows))]
    bail!("RAM acquisition requires live Windows")
}
pub fn physical_bytes() -> Result<u64> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
        let mut status = MEMORYSTATUSEX {
            dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        ensure!(
            // SAFETY: initialized output structure with its documented size.
            unsafe { GlobalMemoryStatusEx(&mut status) } != 0,
            "Cannot determine physical RAM size: {}",
            std::io::Error::last_os_error()
        );
        Ok(status.ullTotalPhys)
    }
    #[cfg(not(windows))]
    bail!("RAM sizing requires Windows")
}
fn tool_path(args: &Args, arch: Architecture) -> Result<PathBuf> {
    let base = match &args.dumpit {
        Some(p) => p.clone(),
        None => std::env::current_exe()?
            .parent()
            .context("Executable has no parent")?
            .join("tools/DumpIt"),
    };
    let path = if base.is_dir() {
        base.join(arch.folder()).join("DumpIt.exe")
    } else {
        base
    };
    platform::canonicalize(&path).with_context(|| {
        format!(
            "Cannot find {} DumpIt; use --dumpit <toolkit-directory>",
            arch.folder()
        )
    })
}
/// Validate the default provider exactly as capture would, without starting it.
#[cfg(windows)]
pub(crate) fn check_default_tool() -> Result<()> {
    check_tool(&Args::default())
}

/// Validate the configured provider (`--dumpit`, `--dumpit-sha256`) as capture would,
/// without starting it. The collection wizard uses this before offering RAM capture.
pub fn check_tool(args: &Args) -> Result<()> {
    #[cfg(windows)]
    return trusted_tool(args, native_architecture()?).map(|_| ());
    #[cfg(not(windows))]
    {
        let _ = args;
        bail!("RAM capture requires Windows")
    }
}

/// Keep the verified executable open with write/delete sharing denied until the child exits.
fn trusted_tool(args: &Args, arch: Architecture) -> Result<(PathBuf, fs::File, String)> {
    let path = tool_path(args, arch)?;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ);
    }
    let mut file = options.open(&path)?;
    ensure!(
        file.metadata()?.is_file(),
        "DumpIt must be a regular executable file"
    );
    let mut hasher = sha2::Sha256::new();
    use sha2::Digest;
    let mut buffer = [0u8; 65536];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }
    let digest = hex(&hasher.finalize());
    let expected = args.dumpit_sha256.as_deref().unwrap_or(arch.pinned());
    ensure!(
        digest == expected,
        "Unrecognized DumpIt SHA-256; verify the vendor binary independently before using --dumpit-sha256"
    );
    file.seek(SeekFrom::Start(0))?;
    let mut dos = [0; 64];
    file.read_exact(&mut dos)?;
    ensure!(&dos[..2] == b"MZ", "DumpIt has no DOS executable header");
    let offset = u32::from_le_bytes(dos[60..64].try_into()?) as u64;
    file.seek(SeekFrom::Start(offset))?;
    let mut pe = [0; 6];
    file.read_exact(&mut pe)?;
    ensure!(
        &pe[..4] == b"PE\0\0" && u16::from_le_bytes(pe[4..6].try_into()?) == arch.machine(),
        "DumpIt executable does not match native Windows architecture"
    );
    Ok((path, file, digest))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DumpLayout {
    pub machine: u32,
    pub dump_type: u32,
    pub runs: u32,
    pub pages: u64,
    pub expected_bytes: u64,
}
/// Full, uncompressed Microsoft crash dump only. Bound descriptor reads to the header.
/// Layout references: Volatility Foundation's crash.json/crash64.json and crash layer.
/// This checks structure/length, not the coherence of a changing live machine's pages.
pub fn validate_dump(path: &Path, arch: Architecture) -> Result<DumpLayout> {
    let mut file = platform::open_source(path)?;
    let length = file.metadata()?.len();
    let mut signature = [0; 8];
    file.read_exact(&mut signature)
        .context("Incomplete RAM dump header")?;
    let size = match &signature {
        b"PAGEDU64" => 8192,
        b"PAGEDUMP" => 4096,
        _ => bail!("Not an uncompressed Microsoft full-memory dump"),
    };
    let mut header = vec![0; size];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut header)?;
    let layout = check_header(&header, arch)?;
    ensure!(
        length == layout.expected_bytes,
        "RAM dump length mismatch: expected {}, found {length}",
        layout.expected_bytes
    );
    Ok(layout)
}

/// DumpIt's `/COMPRESS` output, as read by Comae Z2Dmp (github.com/MagnetForensics/Z2Dmp):
/// a 4 KiB header page (signature, version, decompressed size, block size, data type,
/// compression format), then `ZBLK` blocks. Each block holds its stored length and the
/// CRC-32 of the stored bytes. A block whose stored length equals the block size is
/// kept uncompressed.
const ZDMP_MAGIC: &[u8; 4] = b"ZDMP";
const ZDMP_BLOCK_MAGIC: &[u8; 4] = b"ZBLK";
const ZDMP_VERSION: u32 = 0x100;
const ZDMP_DATA_OFFSET: usize = 4096;
const ZDMP_COMPRESSED: u16 = 1;
/// `COMPRESSION_FORMAT_LZNT1`, the only format DumpIt's driver writes.
const ZDMP_LZNT1: u16 = 2;
/// DumpIt uses 64 KiB to 2 MiB blocks; anything far larger is not its output.
const ZDMP_MAX_BLOCK: u32 = 16 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Compression {
    pub format: String,
    pub algorithm: String,
    pub block_bytes: u32,
    pub blocks: u64,
    pub decompressed_bytes: u64,
    /// Matches the SHA-256 of the `.dmp` that Comae Z2Dmp writes from this file.
    #[serde(rename = "DecompressedSHA256")]
    pub decompressed_sha256: String,
}

/// Decompress every block of a DumpIt `.zdmp`, check each block's CRC-32, then apply
/// the full-dump checks to the decompressed header and length.
pub fn validate_zdmp(path: &Path, arch: Architecture) -> Result<(DumpLayout, Compression)> {
    let checked = validate_zdmp_with(path, arch, native_decompress)?;
    Ok((checked.layout, checked.compression))
}

#[derive(Debug)]
struct ValidatedZdmp {
    layout: DumpLayout,
    compression: Compression,
    stored: (u64, String),
}

fn validate_zdmp_with(
    path: &Path,
    arch: Architecture,
    mut decompress: impl FnMut(u16, &[u8], &mut [u8]) -> Result<usize>,
) -> Result<ValidatedZdmp> {
    use sha2::Digest;
    let file = platform::open_source(path)?;
    let length = file.metadata()?.len();
    let stored_reader = collect::HashedReader::new(file, length);
    let mut file = std::io::BufReader::with_capacity(1024 * 1024, stored_reader);
    // The stored digest covers the entire header, including its reserved bytes.
    let mut header = [0; ZDMP_DATA_OFFSET];
    file.read_exact(&mut header)
        .context("Incomplete compressed RAM dump header")?;
    ensure!(
        &header[..4] == ZDMP_MAGIC,
        "Not a DumpIt compressed RAM dump"
    );
    let u32_at =
        |offset: usize| u32::from_le_bytes(header[offset..offset + 4].try_into().expect("bounded"));
    let version = u32_at(4);
    ensure!(
        version == ZDMP_VERSION,
        "Unsupported compressed RAM dump version {version:#x}"
    );
    let declared = u64::from_le_bytes(header[8..16].try_into()?);
    let block = u32_at(16);
    ensure!(
        (4096..=ZDMP_MAX_BLOCK).contains(&block) && block % 4096 == 0,
        "Invalid compressed RAM dump block size {block}"
    );
    // DataType flags: 1 = compressed, 2 = encrypted. Kumade only requests compression.
    let data_type = u16::from_le_bytes(header[20..22].try_into()?);
    ensure!(
        data_type == ZDMP_COMPRESSED,
        "Unsupported compressed RAM dump data type {data_type}; only unencrypted compression is supported"
    );
    let format = u16::from_le_bytes(header[22..24].try_into()?);
    ensure!(
        format == ZDMP_LZNT1,
        "Unsupported compressed RAM dump format {format}"
    );
    let mut stored = vec![0; block as usize];
    let mut plain = vec![0; block as usize];
    let mut dump_header = Vec::with_capacity(8192);
    let mut hasher = sha2::Sha256::new();
    let (mut total, mut blocks) = (0u64, 0u64);
    loop {
        let mut tag = [0; 12];
        match read_up_to(&mut file, &mut tag)? {
            0 => break,
            12 => {}
            _ => bail!("Truncated compressed RAM dump block header"),
        }
        ensure!(
            &tag[..4] == ZDMP_BLOCK_MAGIC,
            "Invalid compressed RAM dump block {blocks}"
        );
        let size = u32::from_le_bytes(tag[4..8].try_into()?);
        let crc = u32::from_le_bytes(tag[8..12].try_into()?);
        ensure!(
            size > 0 && size <= block,
            "Invalid compressed RAM dump block {blocks} length {size}"
        );
        let data = &mut stored[..size as usize];
        file.read_exact(data)
            .with_context(|| format!("Truncated compressed RAM dump block {blocks}"))?;
        ensure!(
            crc32fast::hash(data) == crc,
            "Compressed RAM dump block {blocks} CRC-32 mismatch"
        );
        let output: &[u8] = if size == block {
            data
        } else {
            let produced = decompress(format, data, &mut plain)
                .with_context(|| format!("Cannot decompress compressed RAM dump block {blocks}"))?;
            plain
                .get(..produced)
                .context("Decompressed RAM dump block exceeds the block size")?
        };
        hasher.update(output);
        let wanted = 8192usize
            .saturating_sub(dump_header.len())
            .min(output.len());
        dump_header.extend_from_slice(&output[..wanted]);
        total = total
            .checked_add(output.len() as u64)
            .context("Decompressed RAM dump length overflow")?;
        blocks += 1;
    }
    let layout = check_header(&dump_header, arch).context("Decompressed RAM dump")?;
    ensure!(
        total == declared,
        "Compressed RAM dump header declares {declared} bytes, but its blocks decompress to {total}"
    );
    ensure!(
        total == layout.expected_bytes,
        "Decompressed RAM dump length mismatch: expected {}, found {total}",
        layout.expected_bytes
    );
    Ok(ValidatedZdmp {
        stored: file.into_inner().finish()?,
        layout,
        compression: Compression {
            format: "ZDMP".into(),
            algorithm: "LZNT1".into(),
            block_bytes: block,
            blocks,
            decompressed_bytes: total,
            decompressed_sha256: hex(&hasher.finalize()),
        },
    })
}

/// Fill `buffer` unless the input ends first; return how many bytes were read.
fn read_up_to(reader: &mut impl Read, buffer: &mut [u8]) -> Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(filled)
}

/// Decompress with ntdll, as Comae Z2Dmp does, so Kumade checks the same bytes it produces.
#[cfg(windows)]
fn native_decompress(format: u16, input: &[u8], output: &mut [u8]) -> Result<usize> {
    use windows_sys::Wdk::Storage::FileSystem::RtlDecompressBuffer;
    let mut produced = 0u32;
    // SAFETY: both buffers are valid for their stated lengths and `produced` is writable.
    let status = unsafe {
        RtlDecompressBuffer(
            format,
            output.as_mut_ptr(),
            u32::try_from(output.len())?,
            input.as_ptr(),
            u32::try_from(input.len())?,
            &mut produced,
        )
    };
    ensure!(status >= 0, "NTSTATUS {:#010x}", status as u32);
    Ok(produced as usize)
}
#[cfg(not(windows))]
fn native_decompress(_: u16, _: &[u8], _: &mut [u8]) -> Result<usize> {
    bail!("Compressed RAM dumps can only be decompressed on Windows")
}

/// Check a Microsoft full-memory dump header and return the layout it describes.
fn check_header(header: &[u8], arch: Architecture) -> Result<DumpLayout> {
    let (size, machine_offset, type_offset, runs_offset, run_start, width, run_end) =
        match header.get(..8) {
            Some(b"PAGEDU64") => (8192, 48, 3992, 136, 152, 8, 840),
            Some(b"PAGEDUMP") => (4096, 32, 3976, 100, 108, 4, 800),
            _ => bail!("Not a Microsoft full-memory dump"),
        };
    let header = header.get(..size).context("Incomplete RAM dump header")?;
    let u32_at = |offset| {
        u32::from_le_bytes(
            header[offset..offset + 4]
                .try_into()
                .expect("bounded header"),
        )
    };
    let number = |offset| {
        if width == 8 {
            u64::from_le_bytes(header[offset..offset + 8].try_into().expect("bounded run"))
        } else {
            u32_at(offset) as u64
        }
    };
    let machine = u32_at(machine_offset);
    let dump_type = u32_at(type_offset);
    let runs = u32_at(runs_offset);
    ensure!(
        machine == arch.machine() as u32,
        "RAM dump architecture differs from Windows"
    );
    ensure!(
        dump_type == 1,
        "Unsupported RAM dump type {dump_type}; full-memory type 1 required"
    );
    ensure!(
        runs > 0 && runs as usize <= (run_end - run_start) / (2 * width),
        "Invalid RAM physical-run count"
    );
    let mut pages = 0u64;
    let mut previous_end = 0;
    for i in 0..runs as usize {
        let offset = run_start + i * width * 2;
        let base = number(offset);
        let count = number(offset + width);
        ensure!(
            count > 0 && base >= previous_end,
            "Empty, unordered or overlapping RAM physical runs"
        );
        previous_end = base
            .checked_add(count)
            .context("Physical page range overflow")?;
        pages = pages
            .checked_add(count)
            .context("Physical page count overflow")?;
    }
    let declared_pages = if width == 8 {
        u64::from_le_bytes(header[runs_offset + 8..runs_offset + 16].try_into()?)
    } else {
        u32_at(runs_offset + 4) as u64
    };
    ensure!(
        pages == declared_pages,
        "RAM physical page count differs from descriptor"
    );
    ensure!(
        (width == 4) == (arch == Architecture::X86),
        "RAM dump header width differs from architecture"
    );
    let expected_bytes = pages
        .checked_mul(4096)
        .and_then(|n| n.checked_add(size as u64))
        .context("RAM dump length overflow")?;
    let required = u64::from_le_bytes(header[4000..4008].try_into()?);
    ensure!(
        required == expected_bytes,
        "RAM dump RequiredDumpSpace differs from physical runs"
    );
    Ok(DumpLayout {
        machine,
        dump_type,
        runs,
        pages,
        expected_bytes,
    })
}

fn record(computer: &str) -> Record {
    Record {
        schema_version: 1,
        observation_id: uuid::Uuid::new_v4().to_string(),
        computer: computer.into(),
        source_id: "Memory".into(),
        source_path: "Physical RAM".into(),
        stream_name: None,
        artifact_ids: "windows.memory".into(),
        relative_output_path: None,
        method: "DumpIt".into(),
        status: "Failed".into(),
        reason: String::new(),
        started_utc: utc_now(),
        finished_utc: utc_now(),
        logical_size: None,
        bytes_read: 0,
        sha256: None,
        verified: false,
        changed_during_read: false,
        source_read_retries: 0,
        created_utc: None,
        modified_utc: None,
        accessed_utc: None,
        source_file_id: None,
    }
}
pub(crate) fn unavailable(root: &Path, computer: &str, reason: &str) -> Result<Record> {
    fs::create_dir(root.join("Memory"))?;
    let mut row = record(computer);
    row.reason = reason.into();
    row.finished_utc = utc_now();
    collect::write_json_new(
        &root.join("Memory/Acquisition.json"),
        &serde_json::json!({"SchemaVersion":1,"Provider":"DumpIt","Record":row}),
    )?;
    Ok(row)
}
const LOG_LIMIT: u64 = 256 * 1024;
fn drain(mut reader: impl Read) -> Result<Vec<u8>> {
    let mut retained = Vec::new();
    let mut buf = [0; 8192];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let keep = n.min((LOG_LIMIT as usize).saturating_sub(retained.len()));
        retained.extend_from_slice(&buf[..keep]);
    }
    Ok(retained)
}
fn execute(
    mut command: Command,
    output: &Path,
    reserve: u64,
    timeout: Duration,
    quiet: bool,
    // None when the final size is unknown (compressed output).
    estimate: Option<u64>,
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>)> {
    #[cfg(windows)]
    let job = crate::live_info::QueryJob::new()?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("Cannot start DumpIt")?;
    #[cfg(windows)]
    if let Err(error) = job.assign(&child) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    let stdout = child.stdout.take().context("Missing capture stdout")?;
    let stderr = child.stderr.take().context("Missing capture stderr")?;
    let out = std::thread::spawn(move || drain(stdout));
    let err = std::thread::spawn(move || drain(stderr));
    let bar = match estimate {
        Some(bytes) => crate::ui::progress_bar(bytes.max(1), quiet),
        None => crate::ui::bytes_spinner(quiet),
    };
    let start = Instant::now();
    let mut failure = None;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) => {}
            Err(e) => {
                failure = Some(format!("Cannot monitor DumpIt: {e}"));
                break None;
            }
        }
        let written = fs::metadata(output).map_or(0, |m| m.len());
        bar.set_position(estimate.map_or(written, |bytes| written.min(bytes)));
        if start.elapsed() >= timeout {
            failure = Some("DumpIt capture timed out".into());
            break None;
        }
        match fs2::available_space(output.parent().context("Missing RAM staging parent")?) {
            Ok(n) if n >= reserve => {}
            Ok(_) => {
                failure = Some("RAM staging free-space reserve reached".into());
                break None;
            }
            Err(e) => {
                failure = Some(format!("Cannot monitor RAM staging free space: {e}"));
                break None;
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    if failure.is_some() {
        let _ = child.kill();
        let _ = child.wait();
    }
    #[cfg(windows)]
    drop(job);
    bar.finish_and_clear();
    let stdout = out
        .join()
        .map_err(|_| anyhow::anyhow!("RAM stdout reader panicked"))??;
    let stderr = err
        .join()
        .map_err(|_| anyhow::anyhow!("RAM stderr reader panicked"))??;
    // Always preserve bounded provider diagnostics, including timeout/nonzero exit.
    fs::write(
        output
            .parent()
            .context("Missing memory directory")?
            .join("DumpIt-stdout.txt"),
        &stdout,
    )?;
    fs::write(
        output
            .parent()
            .context("Missing memory directory")?
            .join("DumpIt-stderr.txt"),
        &stderr,
    )?;
    if let Some(message) = failure {
        bail!("{message}");
    }
    Ok((status.context("No capture exit status")?, stdout, stderr))
}
fn diagnostics(stdout: &[u8]) -> (Option<u64>, Option<u32>) {
    let text = String::from_utf8_lossy(stdout);
    let mut inaccessible = None;
    let mut nt_status = None;
    for line in text.lines() {
        let Some((label, value)) = line.split_once(':') else {
            continue;
        };
        let label = label.to_ascii_lowercase();
        if label.contains("inacessible pages") || label.contains("inaccessible pages") {
            inaccessible = value
                .split_whitespace()
                .next()
                .and_then(|v| v.replace(',', "").parse().ok());
        }
        if label.contains("ntstatus") {
            nt_status = value
                .trim()
                .strip_prefix("0x")
                .and_then(|v| u32::from_str_radix(v.trim(), 16).ok());
        }
    }
    (inaccessible, nt_status)
}

/// Status and reason of a capture whose provider exited successfully and whose
/// dump passed the structural checks. Pages the provider could not read make
/// the capture partial: the file is complete in layout but not in content.
fn completed(inaccessible_pages: Option<u64>, compressed: bool) -> (&'static str, String) {
    let mut reason = String::from(if compressed {
        "DumpIt exit success; compressed blocks CRC-32 checked and decompressed, full-dump physical runs/length checked and stored bytes SHA-256 verified. Live RAM is not an atomic snapshot."
    } else {
        "DumpIt exit success; full-dump physical runs/length checked and stored bytes SHA-256 verified. Live RAM is not an atomic snapshot."
    });
    match inaccessible_pages {
        Some(pages) if pages > 0 => {
            reason.push_str(&format!(" DumpIt reported {pages} inaccessible pages."));
            ("Partial", reason)
        }
        _ => ("Acquired", reason),
    }
}
/// DumpIt arguments before `/OUTPUT <file>`. Compression is always explicit:
/// without either flag, DumpIt compresses on machines with more than 32 GB of RAM.
fn dumpit_arguments(compress: bool) -> [&'static str; 6] {
    [
        "/QUIET",
        "/TYPE",
        "DMP",
        if compress { "/COMPRESS" } else { "/NOCOMPRESS" },
        "/NOLYTICS",
        "/NOJSON",
    ]
}

/// DumpIt replaces the extension of compressed output with `.zdmp`, so ask for that name.
pub fn output_name(compress: bool) -> &'static str {
    if compress {
        "Memory.zdmp"
    } else {
        "Memory.dmp"
    }
}

/// Errors become explicit failed acquisition records; any partial bytes are retained and hashed.
pub fn acquire(
    root: &Path,
    computer: &str,
    args: &Args,
    reserve: u64,
    quiet: bool,
) -> Result<Record> {
    let directory = root.join("Memory");
    fs::create_dir(&directory)?;
    let compress = args.memory_compress;
    let name = output_name(compress);
    let path = directory.join(name);
    let mut row = record(computer);
    let mut tool_hash = None;
    let mut layout = None;
    let mut compression = None;
    let mut validated_stored = None;
    let mut exit_code = None;
    let mut inaccessible_pages = None;
    let mut nt_status = None;
    let mut provider_started = None;
    let mut provider_finished = None;
    let capture_stopped = std::sync::atomic::AtomicBool::new(false);
    use crate::pagefile::Kind;
    let mut pending: Vec<_> = [
        (!args.no_memory_pagefile, Kind::Pagefile),
        (!args.no_memory_swapfile, Kind::Swapfile),
    ]
    .into_iter()
    .filter_map(|(enabled, kind)| enabled.then_some(kind))
    .collect();
    let pairing = !pending.is_empty();
    let mut pagefile_rows = Vec::new();
    let mut companion_result = Ok(());
    let outcome = (|| -> Result<()> {
        let arch = native_architecture()?;
        let (tool, _guard, digest) = trusted_tool(args, arch)?;
        tool_hash = Some(digest);
        let estimate = physical_bytes()?;
        let mut groups = Vec::new();
        pending.retain(|&kind| {
            match crate::pagefile::discover(computer, kind, &mut pagefile_rows) {
                Ok(inputs) if !inputs.is_empty() => {
                    groups.push((kind, inputs));
                    true
                }
                Ok(_) => false,
                Err(e) => {
                    pagefile_rows.push(kind.failure(computer, format!("{e:#}")));
                    false
                }
            }
        });
        let paging_bytes =
            groups
                .iter()
                .flat_map(|(_, inputs)| inputs)
                .try_fold(0u64, |sum, input| {
                    sum.checked_add(input.file.before.as_ref().map_or(0, |f| f.size))
                        .context("Pagefile size overflow")
                })?;
        ensure!(
            fs2::available_space(&directory)?
                >= estimate
                    .checked_add(paging_bytes)
                    .and_then(|n| n.checked_add(64 * 1024 * 1024))
                    .and_then(|n| n.checked_add(reserve))
                    .context("RAM size estimate overflow")?,
            "Insufficient RAM staging free space; need physical RAM, selected paging and swap files, 64 MiB header headroom and the free-space reserve"
        );
        ensure!(!path.exists(), "RAM output already exists");
        if !quiet {
            crate::ui::status(if groups.is_empty() {
                "Acquiring physical RAM with DumpIt before other evidence…"
            } else {
                "Acquiring physical RAM with DumpIt and copying selected paging or swap files…"
            });
        }
        let mut command = Command::new(&tool);
        command
            .current_dir(&directory)
            .args(dumpit_arguments(compress))
            .arg("/OUTPUT")
            .arg(&path);
        let timeout = Duration::from_secs(args.memory_timeout);
        let execution = std::thread::scope(|scope| {
            let mut workers = Vec::new();
            // Each companion starts independently as soon as DumpIt produces payload.
            for (kind, inputs) in groups {
                let dump = &path;
                let stopped = &capture_stopped;
                workers.push(scope.spawn(move || {
                    let start = Instant::now();
                    if let Err(e) = crate::pagefile::wait_for_ram(dump, stopped, timeout) {
                        return Ok(vec![kind.failure(computer, format!("{e:#}"))]);
                    }
                    crate::pagefile::acquire(
                        root,
                        computer,
                        kind,
                        inputs,
                        reserve,
                        timeout.saturating_sub(start.elapsed()),
                    )
                }));
            }
            pending.clear();
            provider_started = Some(utc_now());
            let execution = execute(
                command,
                &path,
                reserve,
                timeout,
                quiet,
                (!compress).then_some(estimate),
            );
            provider_finished = Some(utc_now());
            capture_stopped.store(true, std::sync::atomic::Ordering::Release);
            for worker in workers {
                match worker
                    .join()
                    .map_err(|_| anyhow::anyhow!("Paired acquisition worker panicked"))
                    .and_then(|r| r)
                {
                    Ok(rows) => pagefile_rows.extend(rows),
                    Err(e) => companion_result = Err(e),
                }
            }
            execution
        });
        let (status, stdout, _) = execution?;
        exit_code = status.code();
        (inaccessible_pages, nt_status) = diagnostics(&stdout);
        ensure!(
            status.success(),
            "DumpIt failed with exit status {status}; inspect Memory/DumpIt-stdout.txt and DumpIt-stderr.txt"
        );
        ensure!(
            nt_status.is_none_or(|code| code == 0),
            "DumpIt reported nonzero NtStatus: {nt_status:?}; inspect provider logs"
        );
        if compress {
            if !quiet {
                crate::ui::status("Checking the compressed RAM dump…");
            }
            let checked = validate_zdmp_with(&path, arch, native_decompress)?;
            layout = Some(checked.layout);
            compression = Some(checked.compression);
            validated_stored = Some(checked.stored);
        } else {
            layout = Some(validate_dump(&path, arch)?);
        }
        Ok(())
    })();
    companion_result.context("Paired inventory could not be sealed; staging retained")?;
    if outcome.is_err() {
        for kind in pending {
            pagefile_rows.push(kind.failure(
                computer,
                "Paired capture did not start because RAM preflight failed".into(),
            ));
        }
    }
    if pairing {
        collect::write_json_new(&root.join(crate::pagefile::INVENTORY), &pagefile_rows)?;
    }
    if outcome.is_ok() || path.try_exists()? {
        ensure!(
            path.symlink_metadata()?.is_file() && !platform::is_reparse_directory(&path),
            "Unsafe RAM output"
        );
        let (bytes, digest) = match validated_stored {
            Some(stored) => stored,
            // Includes partial provider output and compressed files that failed validation.
            None => collect::hash_file(&path)?,
        };
        row.bytes_read = bytes;
        row.logical_size = Some(bytes);
        row.sha256 = Some(digest);
        row.relative_output_path = Some(format!("Memory/{name}"));
    }
    match outcome {
        Ok(()) => {
            let (status, reason) = completed(inaccessible_pages, compress);
            row.status = status.into();
            row.reason = reason;
            // The stored bytes were hashed and the layout checked; a partial
            // capture is verified as stored, like a partial disk acquisition.
            row.verified = row.relative_output_path.is_some();
        }
        Err(e) => {
            row.reason = format!("{e:#}");
            if !quiet {
                crate::ui::diagnostic(format_args!("RAM acquisition failed: {}", row.reason));
            }
        }
    }
    row.finished_utc = utc_now();
    let mut arguments = dumpit_arguments(compress).to_vec();
    arguments.extend(["/OUTPUT", name]);
    collect::write_json_new(
        &directory.join("Acquisition.json"),
        &serde_json::json!({"SchemaVersion":1,"Provider":"DumpIt","ProviderStartedUTC":provider_started,"ProviderFinishedUTC":provider_finished,"PagefilesEnabled":!args.no_memory_pagefile,"SwapfileEnabled":!args.no_memory_swapfile,"Compressed":compress,"ToolSHA256":tool_hash,"ExitCode":exit_code,"InaccessiblePages":inaccessible_pages,"NtStatus":nt_status,"DumpLayout":layout,"Compression":compression,"Record":row,"Arguments":arguments,"LogRetentionBytesPerStream":LOG_LIMIT,"Limitations":["Live RAM is non-atomic; integrity hashes are not proof of semantic completeness","Driver load/unload changes the live host; platform security can block acquisition","DumpIt requires a staged file even for remote delivery"]}),
    )?;
    Ok(row)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn dump(root: &Path, arch: Architecture) -> PathBuf {
        let path = root.join("Memory.dmp");
        fs::write(&path, dump_pages(arch, 2)).unwrap();
        path
    }
    /// A full dump with one physical run of `pages` zero-filled pages.
    fn dump_pages(arch: Architecture, pages: u64) -> Vec<u8> {
        let (size, machine, dtype, runs, start, width) = if arch == Architecture::X86 {
            (4096, 32, 3976, 100, 108, 4)
        } else {
            (8192, 48, 3992, 136, 152, 8)
        };
        let mut h = vec![0; size + 4096 * pages as usize];
        h[..8].copy_from_slice(if arch == Architecture::X86 {
            b"PAGEDUMP"
        } else {
            b"PAGEDU64"
        });
        h[machine..machine + 4].copy_from_slice(&(arch.machine() as u32).to_le_bytes());
        h[dtype..dtype + 4].copy_from_slice(&1u32.to_le_bytes());
        h[runs..runs + 4].copy_from_slice(&1u32.to_le_bytes());
        if width == 8 {
            h[runs + 8..runs + 16].copy_from_slice(&pages.to_le_bytes());
            h[start + 8..start + 16].copy_from_slice(&pages.to_le_bytes());
        } else {
            h[runs + 4..runs + 8].copy_from_slice(&(pages as u32).to_le_bytes());
            h[start + 4..start + 8].copy_from_slice(&(pages as u32).to_le_bytes());
        }
        let len = h.len() as u64;
        h[4000..4008].copy_from_slice(&len.to_le_bytes());
        h
    }
    #[test]
    fn full_dump_architectures_and_lengths() {
        for arch in [Architecture::X86, Architecture::X64, Architecture::Arm64] {
            let t = tempfile::tempdir().unwrap();
            let p = dump(t.path(), arch);
            assert_eq!(validate_dump(&p, arch).unwrap().pages, 2);
            let f = fs::OpenOptions::new().write(true).open(&p).unwrap();
            f.set_len(f.metadata().unwrap().len() - 1).unwrap();
            assert!(
                validate_dump(&p, arch)
                    .unwrap_err()
                    .to_string()
                    .contains("length mismatch")
            );
        }
    }
    #[test]
    fn malformed_and_wrong_arch_dump_never_passes() {
        let t = tempfile::tempdir().unwrap();
        let p = dump(t.path(), Architecture::X64);
        assert!(validate_dump(&p, Architecture::Arm64).is_err());
        for (offset, value) in [(3992, 2u32), (136, u32::MAX), (144, 3), (160, 0), (4000, 1)] {
            let p = dump(t.path(), Architecture::X64);
            let mut f = fs::OpenOptions::new().write(true).open(&p).unwrap();
            f.seek(SeekFrom::Start(offset)).unwrap();
            std::io::Write::write_all(&mut f, &value.to_le_bytes()).unwrap();
            drop(f);
            assert!(
                validate_dump(&p, Architecture::X64).is_err(),
                "offset {offset}"
            );
        }
        fs::write(&p, b"not a dump").unwrap();
        assert!(validate_dump(&p, Architecture::X64).is_err());
    }
    #[test]
    fn trusted_tool_requires_hash_and_native_pe_architecture() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("tool with spaces.exe");
        let mut bytes = vec![0u8; 128];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60..64].copy_from_slice(&64u32.to_le_bytes());
        bytes[64..68].copy_from_slice(b"PE\0\0");
        bytes[68..70].copy_from_slice(&0xaa64u16.to_le_bytes());
        fs::write(&p, &bytes).unwrap();
        let mut args = Args {
            dumpit: Some(p.clone()),
            ..Default::default()
        };
        assert!(trusted_tool(&args, Architecture::Arm64).is_err());
        args.dumpit_sha256 = Some(collect::hash_file(&p).unwrap().1);
        let guard = trusted_tool(&args, Architecture::Arm64).unwrap();
        #[cfg(windows)]
        assert!(fs::write(&p, b"cannot replace a trusted tool while it is running").is_err());
        assert!(trusted_tool(&args, Architecture::X64).is_err());
        drop(guard);
        assert!(parse_digest("1234").is_err());
        assert!(parse_digest(&"z".repeat(64)).is_err());
        assert_eq!(parse_digest(&"A".repeat(64)).unwrap(), "a".repeat(64));
    }
    #[test]
    fn toolkit_directory_uses_native_arch_subdirectory() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("ARM64");
        fs::create_dir(&d).unwrap();
        fs::write(d.join("DumpIt.exe"), b"fixture").unwrap();
        let args = Args {
            dumpit: Some(t.path().into()),
            ..Default::default()
        };
        assert_eq!(
            tool_path(&args, Architecture::Arm64).unwrap(),
            platform::canonicalize(&d.join("DumpIt.exe")).unwrap()
        );
        assert!(tool_path(&args, Architecture::X86).is_err());
    }
    #[test]
    fn child_fixture() {
        if let Ok(mode) = std::env::var("KUMADE_RAM_TEST_CHILD") {
            if mode == "hang" {
                std::thread::sleep(Duration::from_secs(120));
            }
            if mode == "fail" {
                println!("provider failed");
                std::process::exit(7);
            }
            if mode == "flood" {
                for _ in 0..100 {
                    println!("{}", "x".repeat(8192));
                }
            }
        }
    }
    fn child(mode: &str) -> Command {
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.args(["--exact", "memory::tests::child_fixture", "--nocapture"])
            .env("KUMADE_RAM_TEST_CHILD", mode);
        c
    }
    #[test]
    fn provider_timeout_and_nonzero_keep_diagnostics() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("dump with spaces.dmp");
        let start = Instant::now();
        assert!(
            execute(
                child("hang"),
                &p,
                0,
                Duration::from_millis(150),
                true,
                Some(1)
            )
            .is_err()
        );
        assert!(start.elapsed() < Duration::from_secs(20));
        assert!(t.path().join("DumpIt-stderr.txt").exists());
        let (status, stdout, _) =
            execute(child("fail"), &p, 0, Duration::from_secs(20), true, Some(1)).unwrap();
        assert_eq!(status.code(), Some(7));
        assert!(String::from_utf8_lossy(&stdout).contains("provider failed"));
        // Compressed captures have no known final size.
        let (_, stdout, _) =
            execute(child("flood"), &p, 0, Duration::from_secs(20), true, None).unwrap();
        assert_eq!(stdout.len(), LOG_LIMIT as usize);
    }
    #[test]
    fn provider_inaccessible_pages_and_ntstatus_are_retained() {
        assert_eq!(
            diagnostics(
                b"Total of inacessible pages: 5\r\nNtStatus (troubleshooting): 0xC0000022\r\n"
            ),
            (Some(5), Some(0xc0000022))
        );
        assert_eq!(
            diagnostics(b"Total of inaccessible pages: 0\nNtStatus: 0x00000000"),
            (Some(0), Some(0))
        );
        assert_eq!(diagnostics(b"unknown output"), (None, None));
    }
    #[test]
    fn inaccessible_pages_make_a_structurally_valid_capture_partial() {
        for compressed in [false, true] {
            assert_eq!(completed(None, compressed).0, "Acquired");
            assert_eq!(completed(Some(0), compressed).0, "Acquired");
            let (status, reason) = completed(Some(5), compressed);
            assert_eq!(status, "Partial");
            assert!(reason.contains("5 inaccessible pages"), "{reason}");
            assert_eq!(
                reason.contains("compressed blocks CRC-32 checked"),
                compressed
            );
        }
    }
    #[test]
    fn compression_is_always_explicit_and_names_the_zdmp_output() {
        let plain = dumpit_arguments(false);
        assert!(plain.contains(&"/NOCOMPRESS") && !plain.contains(&"/COMPRESS"));
        assert_eq!(output_name(false), "Memory.dmp");
        let compressed = dumpit_arguments(true);
        assert!(compressed.contains(&"/COMPRESS") && !compressed.contains(&"/NOCOMPRESS"));
        assert_eq!(output_name(true), "Memory.zdmp");
        for arguments in [plain, compressed] {
            assert_eq!(arguments[..3], ["/QUIET", "/TYPE", "DMP"]);
            assert!(arguments.contains(&"/NOLYTICS") && arguments.contains(&"/NOJSON"));
        }
    }

    /// Build a DumpIt `.zdmp` from a plain dump. `compress` returns a block's stored
    /// form; a result that is not smaller than the block keeps the block uncompressed.
    fn zdmp_bytes(
        plain: &[u8],
        block: usize,
        mut compress: impl FnMut(&[u8]) -> Vec<u8>,
    ) -> Vec<u8> {
        let mut out = vec![0; ZDMP_DATA_OFFSET];
        out[..4].copy_from_slice(ZDMP_MAGIC);
        out[4..8].copy_from_slice(&ZDMP_VERSION.to_le_bytes());
        out[8..16].copy_from_slice(&(plain.len() as u64).to_le_bytes());
        out[16..20].copy_from_slice(&(block as u32).to_le_bytes());
        out[20..22].copy_from_slice(&ZDMP_COMPRESSED.to_le_bytes());
        out[22..24].copy_from_slice(&ZDMP_LZNT1.to_le_bytes());
        for chunk in plain.chunks(block) {
            let mut data = compress(chunk);
            if data.len() >= block {
                assert_eq!(chunk.len(), block, "a short final block must compress");
                data = chunk.to_vec();
            }
            out.extend_from_slice(ZDMP_BLOCK_MAGIC);
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&crc32fast::hash(&data).to_le_bytes());
            out.extend_from_slice(&data);
        }
        out
    }
    /// A stand-in codec for platforms without ntdll: a length, then the block
    /// without its trailing zero bytes.
    fn trim_zeros(chunk: &[u8]) -> Vec<u8> {
        let end = chunk.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
        let mut out = (chunk.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(&chunk[..end]);
        out
    }
    fn untrim_zeros(format: u16, input: &[u8], output: &mut [u8]) -> Result<usize> {
        ensure!(format == ZDMP_LZNT1, "unexpected format");
        let length = u32::from_le_bytes(input[..4].try_into()?) as usize;
        let body = &input[4..];
        ensure!(
            length <= output.len() && body.len() <= length,
            "corrupt block"
        );
        output[..body.len()].copy_from_slice(body);
        output[body.len()..length].fill(0);
        Ok(length)
    }
    fn sha256(bytes: &[u8]) -> String {
        use sha2::Digest;
        hex(&sha2::Sha256::digest(bytes))
    }
    #[test]
    fn compressed_dumps_are_decompressed_and_checked_like_full_dumps() {
        for arch in [Architecture::X86, Architecture::X64, Architecture::Arm64] {
            let t = tempfile::tempdir().unwrap();
            let plain = fs::read(dump(t.path(), arch)).unwrap();
            let path = t.path().join("Memory.zdmp");
            // Uncompressed blocks need no decompressor, so every platform runs this.
            fs::write(&path, zdmp_bytes(&plain, 4096, <[u8]>::to_vec)).unwrap();
            let (layout, compression) = validate_zdmp(&path, arch).unwrap();
            assert_eq!(layout.pages, 2);
            assert_eq!(compression.blocks, plain.len() as u64 / 4096);
            assert_eq!(compression.decompressed_bytes, plain.len() as u64);
            assert_eq!(compression.decompressed_sha256, sha256(&plain));
            if arch != Architecture::X64 {
                assert!(validate_zdmp(&path, Architecture::X64).is_err());
            }
            // Compressed blocks, including a short final block.
            for block in [4096, 8192, 65536] {
                let mut stored = zdmp_bytes(&plain, block, trim_zeros);
                stored[ZDMP_DATA_OFFSET - 1] = 0xa5;
                fs::write(&path, &stored).unwrap();
                let checked = validate_zdmp_with(&path, arch, untrim_zeros).unwrap();
                assert_eq!(checked.layout.expected_bytes, plain.len() as u64);
                assert_eq!(checked.compression.block_bytes, block as u32);
                assert_eq!(checked.compression.decompressed_sha256, sha256(&plain));
                assert_eq!(checked.stored, (stored.len() as u64, sha256(&stored)));
            }
            // An uncompressed dump is not a compressed one, and vice versa.
            assert!(validate_zdmp(&dump(t.path(), arch), arch).is_err());
            assert!(validate_dump(&path, arch).is_err());
        }
    }
    #[test]
    fn malformed_compressed_dumps_never_pass() {
        let t = tempfile::tempdir().unwrap();
        let plain = fs::read(dump(t.path(), Architecture::X64)).unwrap();
        let good = zdmp_bytes(&plain, 4096, trim_zeros);
        let path = t.path().join("Memory.zdmp");
        let check = |bytes: &[u8]| {
            fs::write(&path, bytes).unwrap();
            validate_zdmp_with(&path, Architecture::X64, untrim_zeros)
                .map(|_| ())
                .unwrap_err()
                .to_string()
        };
        let patched = |offset: usize, value: &[u8]| {
            let mut bytes = good.clone();
            bytes[offset..offset + value.len()].copy_from_slice(value);
            bytes
        };
        fs::write(&path, &good).unwrap();
        validate_zdmp_with(&path, Architecture::X64, untrim_zeros).unwrap();
        let first = ZDMP_DATA_OFFSET;
        for (bytes, expected) in [
            (
                good[..100].to_vec(),
                "Incomplete compressed RAM dump header",
            ),
            (patched(0, b"ZDMQ"), "Not a DumpIt compressed RAM dump"),
            (patched(4, &0x200u32.to_le_bytes()), "version 0x200"),
            (patched(16, &1000u32.to_le_bytes()), "block size 1000"),
            (patched(16, &(64u32 << 20).to_le_bytes()), "block size"),
            (patched(20, &3u16.to_le_bytes()), "data type 3"),
            (patched(20, &0u16.to_le_bytes()), "data type 0"),
            (patched(22, &4u16.to_le_bytes()), "format 4"),
            (
                patched(8, &(plain.len() as u64 + 4096).to_le_bytes()),
                "declares",
            ),
            (
                patched(first, b"ZBLX"),
                "Invalid compressed RAM dump block 0",
            ),
            (patched(first + 4, &0u32.to_le_bytes()), "length 0"),
            (patched(first + 4, &4097u32.to_le_bytes()), "length 4097"),
            (
                patched(first + 8, &0u32.to_le_bytes()),
                "block 0 CRC-32 mismatch",
            ),
            (
                good[..good.len() - 1].to_vec(),
                "Truncated compressed RAM dump block",
            ),
            (
                [&good[..], b"ZBLK"].concat(),
                "Truncated compressed RAM dump block header",
            ),
            (good[..first].to_vec(), "Decompressed RAM dump"),
        ] {
            let error = check(&bytes);
            assert!(error.contains(expected), "{expected}: {error}");
        }
        // A changed stored byte fails its block CRC.
        let mut flipped = good.clone();
        flipped[first + 12] ^= 1;
        assert!(check(&flipped).contains("CRC-32 mismatch"));
        // Decompressor failures name the block.
        fs::write(&path, &good).unwrap();
        let error =
            validate_zdmp_with(&path, Architecture::X64, |_, _, _| bail!("bad data")).unwrap_err();
        assert!(
            format!("{error:#}").contains("block 0: bad data"),
            "{error:#}"
        );
        // The decompressed dump must match its own header, not just the container.
        let short = &plain[..plain.len() - 4096];
        let error = check(&zdmp_bytes(short, 4096, trim_zeros));
        assert!(error.contains("length mismatch"), "{error}");
        let error = format!(
            "{:#}",
            validate_zdmp_with(&path, Architecture::Arm64, untrim_zeros).unwrap_err()
        );
        assert!(error.contains("architecture differs"), "{error}");
    }
    /// The same ntdll calls DumpIt's driver and Comae Z2Dmp use.
    #[cfg(windows)]
    #[test]
    fn windows_lznt1_blocks_from_rtlcompressbuffer_decompress_to_the_original_dump() {
        use windows_sys::Wdk::Storage::FileSystem::{
            RtlCompressBuffer, RtlGetCompressionWorkSpaceSize,
        };
        const BLOCK: usize = 65536;
        // 31 pages: a compressible block, an incompressible block and a short final block.
        let t = tempfile::tempdir().unwrap();
        let mut plain = dump_pages(Architecture::X64, 31);
        let mut state = 0x2545_f491_4f6c_dd1du64;
        for (i, byte) in plain.iter_mut().enumerate().skip(8192) {
            *byte = if (BLOCK..2 * BLOCK).contains(&i) {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            } else {
                (i % 251) as u8
            };
        }
        let (mut workspace_size, mut fragment) = (0u32, 0u32);
        // SAFETY: writable outputs for the workspace sizes.
        let status = unsafe {
            RtlGetCompressionWorkSpaceSize(ZDMP_LZNT1, &mut workspace_size, &mut fragment)
        };
        assert!(status >= 0, "{status:#x}");
        let mut workspace = vec![0u8; workspace_size as usize];
        let mut stored = 0;
        let compress = |chunk: &[u8]| {
            let mut out = vec![0u8; BLOCK];
            let mut size = 0u32;
            // SAFETY: valid buffers for their lengths; the workspace has the reported size.
            let status = unsafe {
                RtlCompressBuffer(
                    ZDMP_LZNT1,
                    chunk.as_ptr(),
                    chunk.len() as u32,
                    out.as_mut_ptr(),
                    out.len() as u32,
                    4096,
                    &mut size,
                    workspace.as_mut_ptr().cast(),
                )
            };
            if status < 0 {
                stored += 1;
                return chunk.to_vec();
            }
            out.truncate(size as usize);
            out
        };
        let path = t.path().join("Memory.zdmp");
        fs::write(&path, zdmp_bytes(&plain, BLOCK, compress)).unwrap();
        assert_eq!(stored, 1, "the random block is kept uncompressed");
        let (layout, compression) = validate_zdmp(&path, Architecture::X64).unwrap();
        assert_eq!(layout.pages, 31);
        assert_eq!(compression.blocks, 3);
        assert_eq!(compression.decompressed_sha256, sha256(&plain));
    }
    #[test]
    fn no_provider_is_never_success() {
        let t = tempfile::tempdir().unwrap();
        let args = Args {
            dumpit: Some(t.path().join("missing.exe")),
            ..Default::default()
        };
        let r = acquire(t.path(), "TEST", &args, 0, true).unwrap();
        assert_eq!(r.status, "Failed");
        assert!(r.relative_output_path.is_none());
        assert!(!r.verified);
        assert!(t.path().join("Memory/Acquisition.json").exists());
    }
}
