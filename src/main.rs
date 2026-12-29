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

mod plan_summary;

use anyhow::{Context, Result, ensure};
use clap::{Args, CommandFactory, Parser, Subcommand};
use kumade::{
    catalog::{Bundle, DEFAULT_CATALOG, Rules},
    collect::{self, Options},
    discovery, e01, html_summary,
    model::{Source, SourceDiscovery},
    paths, platform,
    priority::{self, MAX_WORKERS as MAX_THREADS},
    ui, verify, vhdx,
    yara_scan::files as file_yara,
};
use std::{
    collections::HashSet,
    io::IsTerminal,
    path::{Path, PathBuf},
    process::ExitCode,
};

#[derive(Parser)]
#[command(
    name = "kumade",
    version,
    term_width = 0,
    next_display_order = None,
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true,
    help_template = "{about}\n\n{usage-heading} {usage}\n\nCommands:\n{subcommands}\n\nRun `kumade <COMMAND> -h` for its options.",
    about = "Windows DFIR Triage Collector"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    #[command(flatten)]
    options: CollectionArgs,
}

#[derive(Subcommand)]
enum Command {
    /// Collect DFIR artifacts
    Collect(CollectionArgs),
    /// Generate a post-quantum key pair for encrypted ZIP collections
    CreateEncryptionKeys {
        /// New protected directory for encryption-key.pub and private-encryption-key
        #[arg(short, long, value_name = "DIR")]
        output: PathBuf,
    },
    /// Ask the collection questions and save a Windows shortcut that runs them
    CustomCollector(kumade::shortcut::Options),
    /// Decrypt an encrypted collection to a ZIP on the analyst computer
    Decrypt {
        /// Encrypted collection (.zip.age)
        #[arg(short, long, value_name = "FILE")]
        file: PathBuf,
        /// Path to the analyst's private key file (private-encryption-key)
        #[arg(short = 'k', long, value_name = "FILE")]
        private_key: PathBuf,
        /// New plaintext ZIP to write after authentication
        #[arg(short, long, value_name = "ZIP")]
        output: PathBuf,
    },
    /// Check platform support and acquisition prerequisites
    CheckSupport,
    /// Create a bit-for-bit image of a logical Windows partition
    #[cfg_attr(
        target_os = "linux",
        command(about = "Create a bit-for-bit image of an offline partition")
    )]
    ForensicCopy(ForensicCopyArgs),
    /// Capture live Windows response data
    #[command(hide = cfg!(target_os = "linux"))]
    LiveInfo(LiveInfoArgs),
    /// List supported DFIR artifacts
    ListArtifacts {
        /// Show the embedded acquisition catalog
        #[arg(long, conflicts_with = "catalog")]
        builtin: bool,
        /// Load an acquisition catalog from this file
        #[arg(short = 'C', long)]
        catalog: Option<PathBuf>,
    },
    /// List local Volume Shadow Copies
    #[command(hide = cfg!(target_os = "linux"))]
    ListVss(kumade::vss_history::ListOptions),
    /// Download or update a compressed YARA Forge rule package
    UpdateRules(kumade::yara_rules::UpdateOptions),
    /// Discover files and write a plan without copying evidence
    #[command(mut_args = plan_help_arg)]
    CollectTest {
        #[command(flatten)]
        options: CollectionArgs,
        /// Format of the discovery plan
        #[arg(short = 't', long, value_enum, default_value_t = collect::PlanFormat::Json, help_heading = "Local Output")]
        plan_format: collect::PlanFormat,
    },
    /// Receive evidence through a temporary upload-only SFTP account
    ReceiveSftp(kumade::sftp_receive::Options),
    /// Resume phased S3 uploads from a protected workspace without reading original sources
    ResumeS3(kumade::s3_phases::ResumeArgs),
    /// Verify an SFTP delivery locally and optionally reconstruct files
    VerifyDelivery(kumade::sftp_verify::Options),
    /// Verify an S3 collection against its delivery hash and optionally restore it
    VerifyS3(kumade::s3::VerifyArgs),
    /// Scan live Windows volumes, a directory or a file with YARA
    ScanFiles(file_yara::Options),
    /// Scan running Windows processes with YARA Forge or local YARA rules
    #[command(hide = cfg!(target_os = "linux"))]
    ScanProcesses {
        /// Run without prompts or stdout and wait for completion (errors and remote receipts go to stderr)
        #[arg(short = 'b', long)]
        background: bool,
        #[command(flatten)]
        options: kumade::yara_scan::Options,
    },
    /// Scan IIS web logs with Sigma rules, live or from offline evidence
    SigmaScan(kumade::sigma_scan::Options),
    /// Find persistence entries, rate how suspicious they are and save them as CSV
    HuntPersistence(kumade::persistence::Options),
    /// Verify the integrity of a local Kumade collection
    Verify {
        /// Collection directory containing the manifest
        directory: PathBuf,
    },
}

const IMAGE_CONFLICTS: [&str; 18] = [
    "sources",
    "profile_roots",
    "volumes",
    "include_recovery_partitions",
    "memory",
    "scan_processes",
    "create_vss_snapshot",
    "vss_snapshots",
    "vss_options",
    "scan_options",
    "scan_files",
    "file_scan_options",
    "EntropyArgs",
    "DumpItMemoryOptions",
    "vhdx",
    "e01",
    "vhdx_options",
    "e01_options",
];

// Keep these groups as siblings on CollectionArgs. In debug builds clap's
// generated argument builders can exhaust the 1 MiB Windows main stack if
// every switch is in one struct. custom-collector also builds the CLI again
// while validating the selected collection options.
#[derive(Args, Clone)]
struct ArtifactSelection {
    /// Explicit acquisition catalog; executable-directory configs are never auto-loaded
    #[arg(help_heading = "Artifact Selection", short = 'C', long)]
    catalog: Option<PathBuf>,
    /// Limit disk collection to these artifact families (repeatable). Live inventory runs unless --no-live-info is set
    #[cfg_attr(
        target_os = "linux",
        arg(help = "Limit disk collection to these artifact families (repeatable)")
    )]
    #[arg(
        help_heading = "Artifact Selection",
        short = 'a',
        long = "artifact",
        value_name = "ID"
    )]
    artifacts: Vec<String>,
    /// Add AI assistant activity and Windows Recall files (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    ai: bool,
    /// Add Windows application history, logs and settings (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    apps: bool,
    /// Add selected application content, recordings and caches (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    app_content: bool,
    /// Add communication activity including sensitive Signal settings (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    comms: bool,
    /// Add mailboxes, attachments, recordings and chat caches (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    comms_content: bool,
    /// Add browser activity, sessions, settings and extension metadata (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    browser_activity: bool,
    /// Add browser caches, site storage and extensions (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    browser_content: bool,
    /// Add full browser profiles including sensitive data and caches (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    browser_profiles: bool,
    /// Add server application logs, audit trails and diagnostic traces (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    server_logs: bool,
    /// Add selected server settings, web files and large data stores (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    server_content: bool,
    /// Add Windows installation, update, package registration and software activity records (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    software: bool,
    /// Add package caches, Cortana databases and the Windows Subsystem for Android user disk (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    software_content: bool,
    /// Add full AppX data trees, SystemApps and WindowsApps deletion folders, including private files (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    appx_packages: bool,
}

#[derive(Args, Clone)]
struct DeviceAndNetworkSelection {
    /// Add the MFT mirror, exported NTFS metadata, package hives, settings and sync records (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    storage: bool,
    /// Add signature catalogs and kernel live dumps (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    storage_content: bool,
    /// Add Windows Subsystem for Linux root filesystems and ext4.vhdx disks (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    wsl: bool,
    /// Add existing VSS catalog and difference store files without creating or mounting snapshots (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    vss_store_files: bool,
    /// Add security product logs, scan records and application control policies (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    security_logs: bool,
    /// Add security product quarantine, suspect files and selected settings (may contain malware) (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    security_content: bool,
    /// Add network and VPN logs, device records and transfer traces (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    network_logs: bool,
    /// Add selected network settings, VPN profiles and netscan.xml files (may contain secrets) (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    network_profiles: bool,
    /// Add print queue metadata and spool files (may contain complete documents) (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    print_jobs: bool,
    /// Add Apple MobileSync backups (potentially large and private) (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    mobile_backups: bool,
    /// Add remote access logs, session databases and selected event logs (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    remote_logs: bool,
    /// Add selected remote access settings and saved connections (may contain secrets) (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    remote_profiles: bool,
    /// Add remote session content, transfers and diagnostic files (large and private) (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    remote_content: bool,
    /// Add selected remote tool programs, installers and deployed scripts (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    remote_binaries: bool,
}

#[derive(Args, Clone)]
struct ActivitySelection {
    /// Add Windows diagnostic, management agent and Office logs (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    system_logs: bool,
    /// Add Windows ETW, power, performance and diagnostic traces (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    system_traces: bool,
    /// Add Windows Error Reporting attachments and dumps (may contain memory) (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    wer_content: bool,
    /// Add authentication channels and account client diagnostics (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    account_logs: bool,
    /// Add client preferences, profile names and aliases (sensitive) (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    account_profiles: bool,
    /// Add selected account command histories and output (sensitive) (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    account_history: bool,
    /// Add startup settings, scripts and Office startup files (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    startup_files: bool,
    /// Add selected program and library locations for persistence review (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    startup_binaries: bool,
    /// Add *.sys files directly in System32\drivers (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    driver_files: bool,
    /// Add numbered WMI repository backup files (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    wmi_backups: bool,
    /// Add file history, recent items and sync client metadata (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    file_activity: bool,
    /// Add transfer histories, queues, logs and selected client state (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    transfer_history: bool,
    /// Add Office recovery, screenshots and selected transfer files (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    file_content: bool,
    /// Add local synced files and caches (live Windows skips placeholder folders) (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    sync_content: bool,
    /// Add CLR, compatibility, job, shortcut and application traces (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    execution_traces: bool,
    /// Add shell histories and selected Git settings and reflogs (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    command_history: bool,
    /// Add PowerShell transcripts, job results and temporary output (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    command_output: bool,
    /// Add Windows and Clipboard Master history including images (default: off)
    #[arg(help_heading = "Artifact Selection", long)]
    clipboard: bool,
    /// Include DPAPI master keys, saved credentials, vaults and browser keys (default: off)
    #[arg(help_heading = "Artifact Selection", short = 'k', long)]
    dpapi: bool,
}

#[derive(Args, Clone)]
struct DiskMemoryArgs {
    /// Include swapfile.sys in disk collection (default: on)
    #[arg(
        help_heading = "Artifact Selection",
        long,
        conflicts_with = "no_swapfile"
    )]
    swapfile: bool,
    /// Exclude swapfile.sys from disk and RAM acquisition
    #[cfg_attr(
        target_os = "linux",
        arg(help = "Exclude swapfile.sys from disk collection")
    )]
    #[arg(help_heading = "Artifact Selection", long)]
    no_swapfile: bool,
    /// Include hiberfil.sys in disk collection (default: on)
    #[arg(
        help_heading = "Artifact Selection",
        long,
        conflicts_with = "no_hibernation"
    )]
    hibernation: bool,
    /// Exclude hiberfil.sys from disk collection
    #[arg(help_heading = "Artifact Selection", long)]
    no_hibernation: bool,
    /// Include Windows/MEMORY.DMP in disk collection (default: on)
    #[arg(
        help_heading = "Artifact Selection",
        long,
        conflicts_with = "no_crash_dump"
    )]
    crash_dump: bool,
    /// Exclude Windows/MEMORY.DMP from disk collection
    #[arg(help_heading = "Artifact Selection", long)]
    no_crash_dump: bool,
    /// Include Windows/Minidump files in disk collection (default: on)
    #[arg(
        help_heading = "Artifact Selection",
        long,
        conflicts_with = "no_minidumps"
    )]
    minidumps: bool,
    /// Exclude Windows/Minidump files from disk collection
    #[arg(help_heading = "Artifact Selection", long)]
    no_minidumps: bool,
}

// clap treats a required option as satisfied when it conflicts with an option that is present,
// so an option that requires --vhdx, --e01, --s3, --sftp, --create-vss-snapshot or --scan-processes would be
// accepted and then ignored next to one of that option's alternatives (`-o DIR --vhdx-size-gib
// 4`). Each group gives those options their parent's conflicts so that such a line fails.
#[derive(Args, Clone)]
#[command(
    group(clap::ArgGroup::new("zip_options").multiple(true)
        .args(["zip_recipient", "zip_split_mib"])
        .conflicts_with_all(["output", "sftp", "s3"])),
    group(clap::ArgGroup::new("zip_targets").multiple(true)
        .args(["zip", "vhdx", "e01"])),
    group(clap::ArgGroup::new("vhdx_options").multiple(true)
        .args(["vhdx_size_gib"])
        .conflicts_with_all(["output", "e01", "sftp", "s3"])),
    group(clap::ArgGroup::new("e01_options").multiple(true)
        .args(["e01_volume_size_gib"])
        .conflicts_with_all(["output", "vhdx", "sftp", "s3"])),
    group(clap::ArgGroup::new("s3_options").multiple(true)
        .args(["s3_direct", "s3_recovery_dir", "s3_hybrid_dir", "s3_region", "s3_endpoint",
            "s3_staging_dir", "s3_part_mib"])
        .conflicts_with_all(["output", "e01", "vhdx", "sftp", "zip"])),
    group(clap::ArgGroup::new("sftp_options").multiple(true)
        .args(["sftp_user", "sftp_host_key", "sftp_port", "sftp_directory",
            "sftp_password_stdin", "sftp_staging_dir", "sftp_timeout", "sftp_retries",
            "sftp_no_compression"])
        .conflicts_with_all(["output", "vhdx", "e01", "s3", "zip"])),
    group(clap::ArgGroup::new("unattended").multiple(true).args(["no_wizard", "background"])),
    group(clap::ArgGroup::new("sftp_stdin").args(["sftp_password_stdin"]).requires("unattended")),
    group(clap::ArgGroup::new("vss_options").multiple(true)
        .args(["vss_timeout"])
        .conflicts_with("sources")),
    group(clap::ArgGroup::new("yara_scans").multiple(true)
        .args(["scan_files","scan_processes"])),
    group(clap::ArgGroup::new("scan_options").multiple(true)
        .args(["yara_ruleset", "yara_rules", "yara_release"])
        .requires("yara_scans")),
    group(clap::ArgGroup::new("file_scan_options").multiple(true)
        .args(["yara_max_file_mib","yara_file_timeout","yara_exclude"])),
)]
struct CollectionArgs {
    /// Run at low priority without prompts or stdout (errors and remote receipts go to stderr)
    #[arg(short = 'b', long)]
    background: bool,
    /// Lower CPU and I/O priority and cap acquisition at two workers, keeping normal output
    #[arg(long)]
    low_priority: bool,
    /// Skip the wizard and use collection defaults plus any options you specify
    #[arg(short = 'w', long = "no-wizard", alias = "yes")]
    no_wizard: bool,
    /// Maximum acquisition workers (default: available logical CPUs, at most 4)
    #[arg(short = 'T', long, default_value_t = default_threads())]
    threads: usize,
    /// Suppress progress and routine console messages
    #[arg(short, long)]
    quiet: bool,
    /// List each file being copied instead of displaying a progress bar
    #[arg(short = 'v', long, conflicts_with_all = ["quiet", "background"])]
    verbose: bool,
    /// Wait for Enter before exiting, so the window of a shortcut stays open
    #[arg(long, conflicts_with = "background")]
    pause_on_exit: bool,

    /// Mounted Windows volume directory; repeat for additional volumes
    #[arg(
        help_heading = "Input",
        short = 'd',
        long = "source",
        value_name = "DIR"
    )]
    sources: Vec<PathBuf>,
    /// Read NTFS volumes directly from an E01 segment set or a raw DD image
    #[arg(help_heading = "Input", short = 'i', long, value_name = "FILE",
        conflicts_with_all = IMAGE_CONFLICTS)]
    image: Option<PathBuf>,
    /// Assign an image drive letter, e.g. D=Volume-3 (repeatable)
    #[arg(help_heading = "Input", long, value_name = "LETTER=VOLUME", requires = "image", conflicts_with_all = IMAGE_CONFLICTS)]
    map_drive: Vec<ys_vhdx_mount::drives::DriveOverride>,
    /// Select a specific live volume such as C: (repeatable)
    #[cfg_attr(target_os = "linux", arg(hide = true))]
    #[arg(
        help_heading = "Input",
        short = 'D',
        long = "volume",
        value_name = "VOLUME",
        conflicts_with = "sources"
    )]
    volumes: Vec<String>,
    /// Include Windows recovery partitions (WinRE) in automatic live volume discovery
    #[cfg_attr(target_os = "linux", arg(hide = true))]
    #[arg(help_heading = "Input", long, conflicts_with = "sources")]
    include_recovery_partitions: bool,
    /// Computer name for offline evidence
    #[arg(help_heading = "Input", short = 'c', long)]
    computer: Option<String>,
    /// Additional local profile root under a selected source
    #[arg(help_heading = "Input", long = "profile-root", value_name = "DIR")]
    profile_roots: Vec<PathBuf>,

    #[command(flatten)]
    case: kumade::case_metadata::CaseOptions,
    #[command(flatten)]
    selection: ArtifactSelection,
    #[command(flatten)]
    devices: DeviceAndNetworkSelection,
    #[command(flatten)]
    activity: ActivitySelection,
    #[command(flatten)]
    policy: kumade::selection::Options,

    /// Output parent directory (required unless --zip, --vhdx, --e01, --sftp or --s3 is given); collect-test writes its plan here
    #[cfg_attr(
        target_os = "linux",
        arg(
            help = "Output directory for a local collection or discovery plan; collect also supports --zip, --sftp or --s3"
        )
    )]
    #[arg(help_heading = "Local Output", short, long, value_name = "DIR", required_unless_present_any = ["zip", "vhdx", "e01", "sftp", "s3"])]
    output: Option<PathBuf>,
    /// Write a separate, unencrypted interactive report with paths and live data (new .html file)
    #[arg(
        help_heading = "Local Output",
        short = 'H',
        long,
        value_name = "FILENAME"
    )]
    html_summary: Option<PathBuf>,
    /// Permit collection output or staging on a selected source volume (may overwrite recoverable evidence)
    #[arg(help_heading = "Local Output", short = 'X', long)]
    allow_same_volume_output: bool,
    /// Keep this much destination space free (MiB)
    #[arg(help_heading = "Local Output", long, default_value_t = 2048)]
    reserve_mib: u64,
    /// Save a verified ZIP (default: Kumade-Results beside the executable). With --vhdx or --e01, wrap the image and give the destination once
    #[cfg_attr(
        target_os = "linux",
        arg(
            help = "Save a verified ZIP archive (directory or filename; default: Kumade-Results beside the executable)"
        )
    )]
    #[arg(help_heading = "Local Output", short = 'z', long, value_name = "FILE_OR_DIR", conflicts_with_all = ["output", "sftp", "s3"])]
    zip: Option<Option<PathBuf>>,
    /// Encrypt as .zip.age with a post-quantum age public key or key file (implies --zip for --vhdx or --e01)
    #[cfg_attr(
        target_os = "linux",
        arg(
            help = "Encrypt the ZIP as .zip.age with a post-quantum age public key or public key file"
        )
    )]
    #[arg(
        help_heading = "Local Output",
        short = 'Z',
        long,
        value_name = "KEY_OR_FILE",
        requires = "zip_targets"
    )]
    zip_recipient: Option<String>,
    /// Split the ZIP into numbered files of at most this many MiB: NAME.zip.001, NAME.zip.002, … (implies --zip for --vhdx or --e01)
    #[cfg_attr(
        target_os = "linux",
        arg(
            help = "Split the ZIP into numbered files of at most this many MiB: NAME.zip.001, NAME.zip.002, …"
        )
    )]
    #[arg(
        help_heading = "Local Output",
        long,
        value_name = "MIB",
        requires = "zip_targets",
        value_parser = clap::value_parser!(u64).range(1..=1048576)
    )]
    zip_split_mib: Option<u64>,
    /// Save to an NTFS VHDX; a directory (or no value: Kumade-Results beside the executable) names it by hostname and UTC start time
    #[cfg_attr(target_os = "linux", arg(hide = true))]
    #[arg(
        help_heading = "Local Output",
        short = 'x',
        long,
        value_name = "FILE_OR_DIR",
        conflicts_with_all = ["output", "sftp"]
    )]
    vhdx: Option<Option<PathBuf>>,
    /// Virtual capacity in GiB (default: automatic, dynamically allocated)
    #[cfg_attr(target_os = "linux", arg(hide = true))]
    #[arg(help_heading = "Local Output", long, value_name = "GIB", requires = "vhdx", value_parser = clap::value_parser!(u64).range(1..=65536))]
    vhdx_size_gib: Option<u64>,
    /// Save to compressed E01 segments; a directory (or no value: Kumade-Results beside the executable) names them by hostname and UTC start time
    #[cfg_attr(target_os = "linux", arg(hide = true))]
    #[arg(help_heading = "Local Output", short = 'E', long, value_name = "FILE_OR_DIR", conflicts_with_all = ["output", "vhdx", "sftp"])]
    e01: Option<Option<PathBuf>>,
    /// Virtual volume capacity in GiB before E01 compression (default: automatic)
    #[cfg_attr(target_os = "linux", arg(hide = true))]
    #[arg(help_heading = "Local Output", long, value_name = "GIB", requires = "e01", value_parser = clap::value_parser!(u64).range(1..=65536))]
    e01_volume_size_gib: Option<u64>,

    /// Acquire physical RAM first with a separately supplied DumpIt toolkit
    #[cfg_attr(target_os = "linux", arg(hide = true))]
    #[arg(help_heading = "RAM Acquisition", short = 'm', long)]
    memory: bool,
    #[command(flatten, next_help_heading = "RAM Acquisition")]
    memory_options: kumade::memory::Args,
    #[command(flatten)]
    disk_memory: DiskMemoryArgs,

    /// Skip the automatic live-response inventory (offline sources always skip it)
    #[cfg_attr(target_os = "linux", arg(hide = true))]
    #[arg(help_heading = "Live Response", short = 'L', long)]
    no_live_info: bool,
    /// Live-response inventory output format
    #[cfg_attr(target_os = "linux", arg(hide = true))]
    #[arg(
        help_heading = "Live Response",
        long,
        value_enum,
        default_value = "csv"
    )]
    live_info_format: kumade::live_info::Format,
    /// Per-provider live-response deadline in seconds
    #[cfg_attr(target_os = "linux", arg(hide = true))]
    #[arg(help_heading = "Live Response", long,default_value_t=90,value_parser=clap::value_parser!(u64).range(1..=3600))]
    live_info_timeout: u64,

    /// Create a temporary VSS snapshot and collect from it
    #[cfg_attr(target_os = "linux", arg(hide = true))]
    #[arg(
        help_heading = "Volume Shadow Copies",
        short = 'S',
        long,
        conflicts_with = "sources"
    )]
    create_vss_snapshot: bool,
    /// Also collect from existing VSS snapshots. Omit SELECTION for all, or specify newest, a count per volume, or a GUID
    #[cfg_attr(target_os = "linux", arg(hide = true))]
    #[arg(help_heading = "Volume Shadow Copies", short = 's', long, num_args = 0..=1, default_missing_value = "all", value_name = "SELECTION", conflicts_with = "sources")]
    vss_snapshots: Option<kumade::vss_history::Selection>,
    /// VSS snapshot creation deadline in seconds
    #[cfg_attr(target_os = "linux", arg(hide = true))]
    #[arg(help_heading = "Volume Shadow Copies", long, value_name = "SECONDS", requires = "create_vss_snapshot", value_parser = clap::value_parser!(u64).range(1..=3600))]
    vss_timeout: Option<u64>,

    /// Scan live process memory after hot disk artifacts with an optional Forge bundle (default: off)
    #[cfg_attr(target_os = "linux", arg(hide = true))]
    #[arg(
        help_heading = "YARA Process Scanning",
        short = 'p',
        long,
        num_args=0..=1, value_enum, value_name="BUNDLE",
        conflicts_with = "sources"
    )]
    scan_processes: Option<Option<kumade::yara_scan::RuleSet>>,
    /// Scan files with an optional Forge bundle and collect matching files (default: off)
    #[arg(help_heading = "YARA File Scanning", short = 'f', long,num_args=0..=1,value_enum,value_name="BUNDLE")]
    scan_files: Option<Option<kumade::yara_scan::RuleSet>>,
    /// Keep file scanning off and skip its wizard question
    #[arg(help_heading="YARA File Scanning",short='Y',long, conflicts_with_all=["scan_files","file_scan_options"])]
    no_yara_file_scan: bool,
    /// Skip and report larger files during file scanning (default: 256 MiB)
    #[arg(help_heading="YARA File Scanning",long,value_name="MIB",requires="scan_files",value_parser=file_yara::parse_mib)]
    yara_max_file_mib: Option<u64>,
    /// YARA evaluation deadline per file (default: 60 seconds)
    #[arg(help_heading="YARA File Scanning",long,value_name="SECONDS",requires="scan_files",value_parser=clap::value_parser!(u64).range(1..=3600))]
    yara_file_timeout: Option<u64>,
    /// Skip a source-relative path glob during file scanning (repeatable)
    #[arg(
        help_heading = "YARA File Scanning",
        long,
        value_name = "GLOB",
        requires = "scan_files"
    )]
    yara_exclude: Vec<String>,
    /// Shared Forge bundle for enabled scans without their own bundle (bundled selection or core)
    #[arg(
        help_heading = "YARA Rules",
        short = 'R',
        long,
        value_enum,
        conflicts_with = "yara_rules"
    )]
    yara_ruleset: Option<kumade::yara_scan::RuleSet>,
    /// Use a local Forge ZIP, YARA file or directory for file or process scans
    #[arg(help_heading = "YARA Rules", short = 'r', long, value_name = "PATH")]
    yara_rules: Option<PathBuf>,
    /// YARA Forge release tag for file or process scans (default: latest)
    #[arg(
        help_heading = "YARA Rules",
        long,
        conflicts_with = "yara_rules",
        value_parser = kumade::yara_rules::parse_release
    )]
    yara_release: Option<String>,

    /// Do not hunt persistence or collect the files that persistence entries are or start
    #[arg(help_heading = "Persistence", short = 'P', long)]
    no_persistence_files: bool,
    /// Collect the files of persistence entries at or above this severity (default: low)
    #[arg(
        help_heading = "Persistence",
        long,
        value_enum,
        value_name = "SEVERITY",
        conflicts_with = "no_persistence_files"
    )]
    persistence_min_severity: Option<kumade::persistence::Severity>,
    /// Replace the built-in persistence allow/block profile with a YAML profile
    #[arg(
        help_heading = "Persistence",
        long,
        value_name = "FILE",
        conflicts_with = "no_persistence_files"
    )]
    persistence_profile: Option<PathBuf>,

    #[command(flatten, next_help_heading = "High-Entropy File Scanning")]
    entropy: kumade::entropy::EntropyArgs,

    /// Check .exe files for missing or unverifiable signatures (off by default)
    #[arg(short = 'u', long, help_heading = "EXE Signature Scanning")]
    unsigned_pe: bool,
    /// Narrow the .exe scan with a volume-relative glob (repeatable)
    #[arg(
        long,
        requires = "unsigned_pe",
        value_name = "GLOB",
        help_heading = "EXE Signature Scanning",
        value_parser = pe_glob
    )]
    unsigned_pe_pattern: Vec<String>,

    /// Parent for private metadata-only staging (default: system temporary directory)
    #[arg(long, requires = "sftp", help_heading = "SFTP Upload")]
    sftp_staging_dir: Option<PathBuf>,

    #[command(flatten, next_help_heading = "SFTP Upload")]
    sftp: kumade::sftp::Args,

    #[command(flatten, next_help_heading = "S3 Upload")]
    s3: kumade::s3::S3Args,
}

#[derive(Args)]
#[command(group(clap::ArgGroup::new("image_destination").args(["output", "sftp"]).required(true)),
    group(clap::ArgGroup::new("image_sftp_options").multiple(true)
    .args(["sftp_user", "sftp_host_key", "sftp_port", "sftp_directory", "sftp_password_stdin",
           "sftp_timeout", "sftp_retries", "sftp_no_compression"]).conflicts_with("output")))]
struct ForensicCopyArgs {
    /// Run without prompts or stdout and wait for completion (errors and remote receipts go to stderr)
    #[arg(short = 'b', long)]
    background: bool,
    /// Suppress progress and routine console messages
    #[arg(short, long)]
    quiet: bool,

    /// Logical volume to read, for example C: or a volume GUID
    #[cfg_attr(
        target_os = "linux",
        arg(
            value_name = "PARTITION",
            help = "Unmounted partition block device, for example /dev/nvme0n1p3 or /dev/sda2"
        )
    )]
    #[arg(help_heading = "Input", short = 's', long)]
    #[cfg_attr(not(target_os = "linux"), arg(value_name = "VOLUME"))]
    source: String,

    /// Destination directory on a different external physical drive
    #[arg(
        help_heading = "Output",
        short,
        long,
        value_name = "DIR",
        required_unless_present = "sftp"
    )]
    output: Option<PathBuf>,
    /// Reread the saved local image and compare SHA-256 with the acquisition hash (automatic for SFTP)
    #[arg(help_heading = "Output", long)]
    verify_sha256: bool,
    /// Keep this much destination space free (MiB)
    #[arg(
        help_heading = "Output",
        long,
        default_value_t = 2048,
        conflicts_with = "sftp"
    )]
    reserve_mib: u64,

    #[command(flatten, next_help_heading = "SFTP Upload")]
    sftp: kumade::sftp::Args,

    /// Create a temporary VSS snapshot and image the partition from it
    #[cfg_attr(target_os = "linux", arg(hide = true))]
    #[arg(help_heading = "Volume Shadow Copies", short = 'S', long)]
    create_vss_snapshot: bool,
    /// VSS snapshot creation deadline in seconds
    #[cfg_attr(target_os = "linux", arg(hide = true))]
    #[arg(help_heading = "Volume Shadow Copies", long, requires = "create_vss_snapshot", value_parser = clap::value_parser!(u64).range(1..=3600))]
    vss_timeout: Option<u64>,
}

#[derive(Args)]
struct LiveInfoArgs {
    /// Run without prompts or stdout and wait for completion (errors and remote receipts go to stderr)
    #[arg(short = 'b', long)]
    background: bool,
    /// Concurrent PowerShell queries
    #[arg(short='T',long,default_value_t=2,value_parser=clap::value_parser!(u64).range(1..=8))]
    threads: u64,
    /// Deadline for each query in seconds
    #[arg(long,default_value_t=90,value_parser=clap::value_parser!(u64).range(1..=3600))]
    timeout: u64,
    /// Suppress progress
    #[arg(short, long)]
    quiet: bool,

    /// List the embedded inventory data sets without querying the system
    #[arg(help_heading = "Data Sets", short = 'l', long)]
    list: bool,
    /// Select a named data set; repeat (default: all)
    #[arg(
        help_heading = "Data Sets",
        short = 'd',
        long = "dataset",
        value_name = "NAME"
    )]
    datasets: Vec<String>,

    /// New output directory (existing directories are refused)
    #[arg(
        help_heading = "Output",
        short,
        long,
        value_name = "DIR",
        required_unless_present = "list"
    )]
    output: Option<PathBuf>,
    /// Output format
    #[arg(
        help_heading = "Output",
        short = 't',
        long = "format",
        value_enum,
        default_value = "csv"
    )]
    format: kumade::live_info::Format,
}

// A conservative default. Low priority applies its own cap after validating -T.
fn default_threads() -> usize {
    std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(4)
}

/// A bare `--vhdx`/`--e01` uses this default. The shell's current
/// directory is never used: an elevated prompt starts in C:\Windows\System32,
/// on the very volume being acquired.
fn default_results_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.join("Kumade-Results")))
        .unwrap_or_else(|| PathBuf::from("Kumade-Results"))
}

fn rules(path: Option<&Path>) -> Result<Rules> {
    match path {
        Some(p) => Rules::load(
            &std::fs::read_to_string(p).context("Cannot read the explicitly selected catalog")?,
        ),
        None => Rules::load(DEFAULT_CATALOG),
    }
}

impl CollectionArgs {
    fn live_input(&self) -> bool {
        self.sources.is_empty() && self.image.is_none()
    }
    /// `staging` names the option that moves a staging path the user may not have chosen.
    fn check_output_volume(
        &self,
        path: &Path,
        sources: &[Source],
        staging: Option<&str>,
    ) -> Result<()> {
        let protected_recovery = self.s3.phased() && self.live_input();
        if (!self.allow_same_volume_output || protected_recovery)
            && let Some(source) = platform::source_on_output_volume(path, sources)?
        {
            let advice = if protected_recovery {
                "Live S3 recovery requires a separate volume. Choose --s3-hybrid-dir or --s3-recovery-dir on external storage.".to_owned()
            } else if let Some(option) = staging {
                format!(
                    "Choose a directory on another volume with {option}. To accept this risk, pass -X or --allow-same-volume-output."
                )
            } else {
                "Choose a different destination volume. To accept this risk, pass -X or --allow-same-volume-output.".to_owned()
            };
            anyhow::bail!(
                "Output '{}' is on the same volume as source '{}'. Writing here can change filesystem metadata and overwrite recoverable evidence. {advice}",
                path.display(),
                source.live_root().display()
            );
        }
        Ok(())
    }
    /// The option that moves the local staging of a direct upload. Its default is
    /// the system temporary directory, on the Windows volume.
    fn upload_staging_option(&self) -> Option<&'static str> {
        if self.sftp.sftp.is_some() {
            Some("--sftp-staging-dir")
        } else if self.s3.s3.is_some() && !self.s3.phased() {
            Some("--s3-staging-dir")
        } else {
            None
        }
    }
    fn separate_staging_dir(&self, memory: bool, live_info: bool) -> Option<&Path> {
        if self.s3.phased() || !(memory || (live_info && self.live_input())) {
            return None;
        }
        self.memory_options.memory_staging_dir.as_deref()
    }

    /// Automatic live discovery leaves out a secondary volume that holds the output,
    /// local upload staging or RAM staging. The running Windows volume and volumes
    /// named with --volume stay in scope, and the same-volume check then applies to them.
    fn discovery_exclusions<'a>(
        &self,
        destination: &'a Path,
        staging: Option<&'a Path>,
    ) -> Vec<&'a Path> {
        if !self.volumes.is_empty() {
            return Vec::new();
        }
        let mut outputs = vec![destination];
        outputs.extend(staging);
        outputs
    }
    // An image remains an NTFS collection even when its final container is a ZIP.
    fn normalize_image_zip(&mut self) -> Result<()> {
        if let Some(image) = self.vhdx.as_mut().or(self.e01.as_mut()) {
            if self.zip_recipient.is_some() || self.zip_split_mib.is_some() {
                self.zip.get_or_insert(None);
            }
            if let Some(path) = self.zip.as_mut().and_then(Option::take) {
                ensure!(
                    image.is_none(),
                    "Specify the image filename or directory only once, after --vhdx, --e01 or --zip"
                );
                *image = Some(path);
            }
        }
        Ok(())
    }
    fn archive_extension(&self) -> Option<&'static str> {
        if self.vhdx.is_some() {
            Some("vhdx")
        } else if self.e01.is_some() {
            Some("E01")
        } else if self.zip.is_some() {
            Some("zip")
        } else {
            None
        }
    }
    fn process_bundle(&self) -> kumade::yara_scan::RuleSet {
        self.scan_processes
            .flatten()
            .or(self.yara_ruleset)
            .unwrap_or_default()
    }
    fn file_bundle(&self) -> kumade::yara_scan::RuleSet {
        self.scan_files
            .flatten()
            .or(self.yara_ruleset)
            .unwrap_or_default()
    }
    fn record_scan_rules(&self, policy: &mut kumade::selection::Policy) {
        let describe = |set: kumade::yara_scan::RuleSet| {
            if self.yara_rules.is_some() {
                "Local rules".to_owned()
            } else {
                set.name().to_owned()
            }
        };
        policy.file_yara_rules = self.scan_files.map(|_| describe(self.file_bundle()));
        policy.process_yara_rules = self.scan_processes.map(|_| describe(self.process_bundle()));
    }
    fn validate_scan_rules(&self) -> Result<()> {
        ensure!(
            self.yara_rules.is_none()
                || (self.scan_processes.flatten().is_none() && self.scan_files.flatten().is_none()),
            "A YARA Forge bundle cannot be used with --yara-rules. Use -f or -p without a bundle for local rules"
        );
        Ok(())
    }
    fn file_scan_settings(&self, output: &Path) -> Option<file_yara::Settings> {
        self.scan_files.map(|_| file_yara::Settings {
            rules: self.yara_rules.clone(),
            ruleset: self.file_bundle(),
            release: self.yara_release.clone().unwrap_or_else(|| "latest".into()),
            timeout: self.yara_file_timeout.unwrap_or(60),
            max_file_mib: self.yara_max_file_mib.unwrap_or(file_yara::DEFAULT_MAX_MIB),
            excludes: self.yara_exclude.clone(),
            // collect excludes its new run directory. collect-test writes its plan
            // only after scanning. Both must scan existing siblings under -o.
            outputs: if self.archive_extension().is_some() || self.remote() {
                vec![output.to_owned()]
            } else {
                Vec::new()
            },
        })
    }
    fn remote(&self) -> bool {
        self.sftp.sftp.is_some() || self.s3.s3.is_some()
    }

    // Both live collection and the shortcut preview must enforce this. No
    // access to the target machine is needed to validate the combination.
    fn check_memory_staging(&self) -> Result<()> {
        ensure!(
            !self.memory
                || !self.live_input()
                || !self.remote()
                || self.s3.phased()
                || self.memory_options.memory_staging_dir.is_some(),
            "DumpIt needs a staged RAM file for remote delivery; specify --memory-staging-dir <external-directory>"
        );
        Ok(())
    }
}

fn pe_glob(value: &str) -> Result<String, String> {
    kumade::catalog::Pattern::new(value).map_err(|e| e.to_string())?;
    Ok(value.to_owned())
}

fn collection_scope(
    options: &CollectionArgs,
    destination: &Path,
    staging: Option<&Path>,
) -> Result<SourceDiscovery> {
    let mut discovered = sources(options, destination, staging)?;
    kumade::vss::select_sources(&mut discovered, &options.volumes)?;
    // Check the selected live origins before VSS, capture or upload setup.
    // For SFTP/S3 the resolved destination is the local workspace.
    options.check_output_volume(
        destination,
        &discovered.sources,
        options.upload_staging_option(),
    )?;
    if let Some(path) = staging.filter(|path| *path != destination) {
        options.check_output_volume(path, &discovered.sources, Some("--memory-staging-dir"))?;
    }
    Ok(discovered)
}

fn report_source_space(options: &CollectionArgs, discovered: &SourceDiscovery) -> Option<u64> {
    let space = kumade::reduction::source_volume_space(&discovered.sources);
    if !options.quiet {
        let hostname = if !options.live_input() && options.computer.is_none() {
            "Unknown (offline source)"
        } else {
            discovered
                .sources
                .first()
                .map_or("Unknown", |s| s.computer.as_str())
        };
        ui::field("Hostname", hostname);
        ui::field(
            "Hard drive size",
            space.map_or_else(
                || "Unavailable (original source volume usage is unknown)".to_owned(),
                |s| s.to_string(),
            ),
        );
        ui::blank_line();
        ui::status("Discovering artifacts…");
    }
    space.map(|s| s.used())
}

fn historical_sources(
    sources: &[Source],
    selection: Option<&kumade::vss_history::Selection>,
    quiet: bool,
) -> Result<SourceDiscovery> {
    let Some(selection) = selection else {
        return Ok(SourceDiscovery::default());
    };
    let history = kumade::vss_history::prepare(sources, selection)?;
    if !quiet {
        ui::field("Existing VSS snapshots", history.sources.len());
        ui::field(
            "Historical evidence",
            "Kept separately; identical versions are not omitted",
        );
    }
    Ok(history)
}

fn sources(
    options: &CollectionArgs,
    destination: &Path,
    staging: Option<&Path>,
) -> Result<SourceDiscovery> {
    if options.live_input() {
        ensure!(
            options.computer.is_none(),
            "--computer applies to offline --source inputs"
        );
        // Naming volumes explicitly is itself an opt-in. select_sources limits
        // the result to exactly those volumes before VSS or artifact discovery.
        return platform::discover_live_sources(
            &options.discovery_exclusions(destination, staging),
            options.include_recovery_partitions || !options.volumes.is_empty(),
        );
    }
    let computer = options.computer.as_deref().unwrap_or("OfflineComputer");
    ensure!(
        !computer.is_empty() && !computer.chars().any(char::is_control),
        "Invalid computer label"
    );
    if let Some(path) = &options.image {
        return kumade::disk_image::sources_with_drives(path, computer, &options.map_drive);
    }
    let mut sources = Vec::new();
    let mut roots = HashSet::new();
    for (i, input) in options.sources.iter().enumerate() {
        let canonical = platform::canonicalize(input)?;
        ensure!(
            roots.insert(canonical.clone()),
            "Duplicate source directory"
        );
        let basename = input
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("Volume");
        let label = if basename.len() == 4
            && basename.as_bytes()[0].is_ascii_alphabetic()
            && basename[1..].eq_ignore_ascii_case("%3A")
        {
            basename[..1].to_ascii_uppercase()
        } else {
            paths::encode_component(basename)
        };
        let mut id = label.clone();
        let mut suffix = i + 1;
        // Collection folders (Kumade, ScanResults, LiveInfo, ...) sit beside the drive
        // directories, so a source directory may not take one of those names.
        while paths::is_run_root_name(&id) || sources.iter().any(|s: &Source| s.id == id) {
            id = format!("{label}-{suffix}");
            suffix += 1;
        }
        let mut source = discovery::directory_source(&canonical, &id, computer)?;
        for profile in &options.profile_roots {
            let profile = platform::canonicalize(profile)?;
            if profile.starts_with(&source.root) {
                source.profile_roots.push(profile);
            }
        }
        source.profile_roots.sort();
        source.profile_roots.dedup();
        sources.push(source);
    }
    for profile in &options.profile_roots {
        let p = platform::canonicalize(profile)?;
        ensure!(
            sources.iter().any(|s| p.starts_with(&s.root)),
            "Profile root is outside selected sources"
        );
    }
    for (i, source) in sources.iter().enumerate() {
        for other in &sources[i + 1..] {
            ensure!(
                !source.root.starts_with(&other.root) && !other.root.starts_with(&source.root),
                "Source directory trees overlap"
            );
        }
    }
    Ok(SourceDiscovery {
        sources,
        issues: Vec::new(),
    })
}

// Planning always writes a local plan. Keep shared parsing and runtime validation, but
// advertise only usable destinations and their options in every form of subcommand help.
fn plan_help_arg(arg: clap::Arg) -> clap::Arg {
    match arg.get_long() {
        Some("artifact") => arg.help("Limit the disk artifacts included in the plan (repeatable)"),
        Some("memory-compress") => {
            arg.help("Plan a compressed RAM dump (Memory.zdmp) with --memory")
        }
        Some("output") => arg
            .required_unless_present(clap::builder::Resettable::Reset)
            .required(true)
            .help("Directory for the discovery plan"),
        Some(
            "html-summary"
            | "case"
            | "case-in-name"
            | "examiner"
            | "note"
            | "zip"
            | "zip-recipient"
            | "zip-split-mib"
            | "vhdx"
            | "vhdx-size-gib"
            | "e01"
            | "e01-volume-size-gib"
            | "create-vss-snapshot"
            | "vss-timeout",
        ) => arg.hide(true),
        Some(name) if name.starts_with("sftp") || name.starts_with("s3") => arg.hide(true),
        _ => arg,
    }
}

// Parsing failed, so there is no CollectionArgs. Respect background even in
// a short option group (-wb) but don't mistake an attached value (-obackup)
// for a switch. Ask clap which options actually take values.
fn pause_after_parse_error(args: &[std::ffi::OsString]) -> bool {
    let mut options = args.iter().skip(1).take_while(|arg| *arg != "--");
    if !options.clone().any(|arg| arg == "--pause-on-exit") {
        return false;
    }
    let command = Cli::command();
    let is_switch = |c| {
        command
            .get_arguments()
            .any(|arg| arg.get_short() == Some(c) && !arg.get_action().takes_values())
    };
    !options.any(|arg| {
        arg == "--background"
            || arg
                .to_string_lossy()
                .strip_prefix('-')
                .and_then(|short| short.split_once('b'))
                .is_some_and(|(prefix, _)| prefix.chars().all(is_switch))
    })
}

/// Preserve existing combinations such as -wfp -R core or -wfo out. With
/// optional bundle values clap would otherwise interpret "p" or "o" as a
/// bundle attached to -f. Split only groups of known boolean switches, which
/// may end with one short option that takes a value.
fn expand_scan_switches(args: &mut Vec<std::ffi::OsString>) {
    let start = match args.get(1).and_then(|s| s.to_str()) {
        Some("collect" | "collect-test") => 2,
        Some(s) if s.starts_with('-') => 1,
        _ => return,
    };
    let end = args
        .iter()
        .position(|arg| arg == "--")
        .unwrap_or(args.len());
    let mut switches = None;
    for i in (start..end).rev() {
        let Some(short) = args[i].to_str().and_then(|s| s.strip_prefix('-')) else {
            continue;
        };
        if !short.is_ascii()
            || short.starts_with('-')
            || short.len() < 2
            || !short[..short.len() - 1].contains(['p', 'f'])
        {
            continue;
        }
        let (flags, valued) = switches.get_or_insert_with(|| {
            let (valued, flags): (Vec<_>, Vec<_>) = Cli::command()
                .get_arguments()
                .filter_map(|a| Some((a.get_short()?, a.get_action().takes_values())))
                .partition(|&(_, takes_values)| takes_values);
            (
                flags
                    .into_iter()
                    .map(|(short, _)| short)
                    .chain(['p', 'f'])
                    .collect::<HashSet<_>>(),
                valued
                    .into_iter()
                    .map(|(short, _)| short)
                    .filter(|short| !['p', 'f'].contains(short))
                    .collect::<HashSet<_>>(),
            )
        });
        let (head, last) = short.split_at(short.len() - 1);
        let last = last.chars().next().expect("one ASCII character");
        if head.chars().all(|ch| flags.contains(&ch))
            && (flags.contains(&last) || valued.contains(&last))
        {
            let split: Vec<_> = short
                .chars()
                .map(|ch| std::ffi::OsString::from(format!("-{ch}")))
                .collect();
            args.splice(i..=i, split);
        }
    }
}

fn run() -> Result<u8> {
    let started_utc = kumade::model::utc_now();
    let mut args: Vec<_> = std::env::args_os().collect();
    expand_scan_switches(&mut args);
    // Ignore a trailing option terminator when deciding whether a command is bare.
    let supplied = match args.as_slice() {
        [_, supplied @ .., end] if end == "--" => supplied,
        [_, supplied @ ..] => supplied,
        [] => &[],
    };
    let show_help = match supplied {
        [] => true,
        [command] if command == "check-support" || command == "custom-collector" => false,
        [command] => command
            .to_str()
            .is_some_and(|name| Cli::command().find_subcommand(name).is_some()),
        _ => false,
    };
    if show_help {
        args.truncate(1 + supplied.len());
        args.push("-h".into());
    }
    let cli = match Cli::try_parse_from(&args) {
        Ok(cli) => cli,
        Err(error) if error.kind() == clap::error::ErrorKind::DisplayHelp => {
            ui::banner();
            // Pagers and filters may exit as soon as they find the desired line.
            if let Err(err) = error.print()
                && err.kind() != std::io::ErrorKind::BrokenPipe
            {
                return Err(err.into());
            }
            return Ok(0);
        }
        Err(error) if pause_after_parse_error(&args) => {
            error.print().ok();
            ui::set_pause_on_exit(true);
            ui::pause_on_exit();
            std::process::exit(error.exit_code());
        }
        Err(error) => error.exit(),
    };
    let (options, plan_format) = match cli.command {
        Some(Command::CreateEncryptionKeys { output }) => {
            ui::banner();
            let recipient = kumade::zip_output::create_encryption_keys(&output)?;
            ui::field("Public key", output.join("encryption-key.pub").display());
            ui::field(
                "Private key",
                output.join("private-encryption-key").display(),
            );
            ui::field("ZIP encryption", recipient.description());
            ui::status("Copy only encryption-key.pub to the collection kit.");
            ui::status(
                "Protect private-encryption-key and its backup. The key file is unencrypted.",
            );
            return Ok(0);
        }
        Some(Command::Decrypt {
            file,
            private_key,
            output,
        }) => {
            ui::banner();
            let bytes = kumade::zip_output::decrypt(&file, &private_key, &output)?;
            ui::field("Decrypted ZIP", output.display());
            ui::field("Size", collect::human_bytes(bytes));
            ui::status(
                "Protect this plaintext ZIP. Extract it before opening an image or running kumade verify on a collection folder.",
            );
            return Ok(0);
        }
        Some(Command::CustomCollector(options)) => {
            ui::banner();
            let rules = rules(None)?;
            let mut prompt =
                kumade::wizard::Prompt::new(std::io::stdin().lock(), std::io::stdout().lock())
                    .colored(ui::colors_enabled())
                    .for_shortcut();
            return kumade::shortcut::run(&mut prompt, &options, &rules, check_shortcut_arguments);
        }
        Some(Command::ReceiveSftp(args)) => return kumade::sftp_receive::run(&args),
        Some(Command::ResumeS3(args)) => return kumade::s3_phases::resume(&args),
        Some(Command::VerifyS3(args)) => return kumade::s3::verify(&args),
        Some(Command::VerifyDelivery(args)) => return kumade::sftp_verify::run(&args),
        Some(Command::ScanFiles(options)) => return file_yara::run(&options),
        Some(Command::SigmaScan(options)) => return kumade::sigma_scan::run(&options),
        Some(Command::HuntPersistence(options)) => return kumade::persistence::run(&options),
        Some(Command::ScanProcesses {
            mut options,
            background,
        }) => {
            ui::set_background(background);
            options.quiet |= background;
            return kumade::yara_scan::run(&options);
        }
        Some(Command::ForensicCopy(mut args)) => {
            ui::set_background(args.background);
            args.quiet |= args.background;
            kumade::forensic_copy::run(&kumade::forensic_copy::Options {
                source: args.source,
                destination: match args.output {
                    Some(path) => kumade::forensic_copy::Destination::Local(path),
                    None => {
                        args.sftp.validate()?;
                        kumade::forensic_copy::Destination::Sftp(args.sftp)
                    }
                },
                hash: args.verify_sha256,
                reserve_mib: args.reserve_mib,
                quiet: args.quiet,
                vss: args.create_vss_snapshot,
                vss_timeout: args.vss_timeout.unwrap_or(120),
            })?;
            return Ok(0);
        }
        Some(Command::LiveInfo(mut args)) => {
            ui::set_background(args.background);
            args.quiet |= args.background;
            if args.list {
                ui::banner();
                for dataset in kumade::live_info::datasets() {
                    ui::status(&format!(
                        "{:<28} {} fields",
                        dataset.name,
                        dataset.fields.len()
                    ));
                }
                return Ok(0);
            }
            ensure!(cfg!(windows), "Live response inventory requires Windows");
            // Reject unknown names before the output directory exists.
            kumade::live_info::select(&args.datasets)?;
            let output =
                paths::resolve_future(args.output.as_deref().context("Missing output directory")?)?;
            if let Some(parent) = output.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::create_dir(&output).context("Live-info output must be a new directory")?;
            platform::protect_output_root(&output)?;
            if !args.quiet {
                ui::banner();
                ui::field("Start time", kumade::model::utc_now());
            }
            let info = kumade::live_info::collect_into(
                &output,
                &kumade::live_info::Options {
                    format: args.format,
                    threads: args.threads as usize,
                    timeout_seconds: args.timeout,
                    quiet: args.quiet,
                    selected: args.datasets,
                    ..Default::default()
                },
            )?;
            if !args.quiet {
                ui::field("Datasets", info.entries.len());
                ui::field("Failed/partial providers", info.failures());
                ui::field("Results saved", output.display());
            }
            return Ok(if info.failures() > 0 { 3 } else { 0 });
        }
        Some(Command::CheckSupport) => {
            kumade::support::print();
            return Ok(0);
        }
        Some(Command::ListArtifacts { catalog, .. }) => {
            ui::banner();
            let rules = rules(catalog.as_deref())?;
            let mut groups = kumade::wizard::ordered_categories(&rules, |_| true);
            groups.sort_by_key(|g| (g.topic, g.option.is_some(), g.label));
            let definitions: std::collections::HashMap<_, _> = rules
                .catalog
                .artifacts
                .iter()
                .map(|d| (d.id.as_str(), d))
                .collect();
            let width = definitions
                .keys()
                .map(|id| id.len())
                .max()
                .unwrap_or(0)
                .clamp(30, 48);
            let mut previous = None;
            for group in groups {
                if previous != Some(group.topic) {
                    ui::blank_line();
                    ui::heading(group.topic);
                    previous = Some(group.topic);
                }
                let policy = group.option.unwrap_or("On by default");
                let tags = kumade::collection_groups::sensitivity_tags(group.cautions)
                    .collect::<Vec<_>>()
                    .join(", ");
                ui::status(&format!("  {} [{policy} · Tags: {tags}]", group.label));
                for id in group.ids {
                    let d = definitions[id.as_str()];
                    let mut details = Vec::new();
                    let stage = format!("Stage {}", 1 + kumade::ordering::artifact_priority(&id));
                    if let Some(name) = d.selector() {
                        details.push(name);
                        details.push(&stage);
                    }
                    if let Some(os) = kumade::compatibility::requirement(&id) {
                        details.push(os);
                    }
                    let suffix = if details.is_empty() {
                        String::new()
                    } else {
                        format!(" [{}]", details.join(" · "))
                    };
                    ui::status(&format!("    {id:<width$} {}{suffix}", d.name));
                }
            }
            return Ok(0);
        }
        Some(Command::UpdateRules(options)) => return kumade::yara_rules::update(&options),
        Some(Command::ListVss(options)) => return kumade::vss_history::run(&options),
        Some(Command::Verify { directory }) => {
            ui::banner();
            let (files, complete, case) = verify::verify_with_case(&directory)?;
            ui::field(
                "Integrity verified",
                format!("{} payloads", ui::count(files as u64)),
            );
            case.display();
            let layout = paths::Layout::of(&directory);
            ui::field(
                "Acquisition completeness",
                if complete {
                    "Complete".to_owned()
                } else {
                    format!(
                        "Partial — consult {} and {}",
                        layout.record("Summary.json"),
                        layout.record("Errors.csv")
                    )
                },
            );
            return Ok(if complete { 0 } else { 3 });
        }
        Some(Command::CollectTest {
            options,
            plan_format,
        }) => (options, Some(plan_format)),
        Some(Command::Collect(options)) => (options, None),
        None => (cli.options, None),
    };
    run_collection(options, plan_format, started_utc)
}

fn lower_priority() -> priority::Adjustments {
    let adjustments = priority::Adjustments::apply();
    for warning in &adjustments.warnings {
        ui::diagnostic(format_args!(
            "Warning: {warning}. The acquisition worker limit still applies."
        ));
    }
    adjustments
}

fn run_collection(
    mut options: CollectionArgs,
    plan_format: Option<collect::PlanFormat>,
    started_utc: String,
) -> Result<u8> {
    ui::set_background(options.background);
    ui::set_pause_on_exit(options.pause_on_exit);
    options.quiet |= options.background;
    options.no_wizard |= options.background;
    options.low_priority |= options.background;
    let plan_only = plan_format.is_some();
    ensure!(
        !plan_only || (options.case.metadata.is_empty() && !options.case.case_in_name),
        "Case information requires a sealed collection. Use collect instead of collect-test"
    );
    options.case.metadata.validate()?;
    ensure!(
        !plan_only || options.html_summary.is_none(),
        "--html-summary needs completed results. Use collect instead of collect-test"
    );
    let html_path = options
        .html_summary
        .as_deref()
        .map(html_summary::output_path)
        .transpose()?;
    // Check explicit inputs before any wizard, source discovery or acquisition.
    // Network access and rule compilation stay in their respective scan stages.
    options.validate_scan_rules()?;
    if let Some(path) = &options.yara_rules {
        kumade::yara_rules::check_local(path)
            .with_context(|| format!("Cannot use --yara-rules '{}'", path.display()))?;
    }
    let yara_exclusions =
        file_yara::exclusion_set(&options.yara_exclude).context("Invalid --yara-exclude glob")?;
    options.sftp.validate()?;
    options.normalize_image_zip()?;
    let mut zip_recipient = options
        .zip_recipient
        .as_deref()
        .map(kumade::zip_output::Recipient::resolve)
        .transpose()?;
    let interactive = !plan_only && !options.no_wizard;
    ensure!(
        !interactive || !options.quiet,
        "--quiet needs --no-wizard: the wizard asks its questions on the console"
    );
    ensure!(
        !plan_only || !options.remote(),
        "Remote uploads are a collect destination; collect-test uses -o DIR"
    );
    ensure!(
        !plan_only || !options.create_vss_snapshot,
        "collect-test does not create VSS snapshots; use collect --create-vss-snapshot"
    );
    if options.create_vss_snapshot || options.vss_snapshots.is_some() {
        kumade::vss::check_host()?;
    }
    ensure!(
        options.volumes.is_empty() || cfg!(windows),
        "--volume requires Windows live acquisition"
    );
    ensure!(
        !plan_only || options.archive_extension().is_none(),
        "collect-test does not create containers; use -o DIR for a plan"
    );
    ensure!(
        options.vhdx.is_none() || cfg!(windows),
        "VHDX creation requires Windows"
    );
    ensure!(
        options.e01.is_none() || cfg!(windows),
        "E01 collection requires Windows"
    );
    if !options.quiet {
        ui::banner();
        ui::field("Start time", chrono::Utc::now().format("%Y-%m-%d %H:%M:%S"));
        ui::field("Timezone", "UTC");
    }
    ensure!(
        options.threads > 0 && options.threads <= MAX_THREADS,
        "--threads must be between 1 and {MAX_THREADS}"
    );
    // Apply explicit requests before discovery, including for collect-test.
    // Validate -T first so invalid values cannot be hidden by the worker cap.
    let mut adjustments = options.low_priority.then(lower_priority);
    options.threads = options
        .threads
        .min(priority::worker_limit(options.low_priority));
    let mut rules = rules(options.selection.catalog.as_deref())?;
    let mut policy = kumade::selection::Policy::new(&rules, &options.policy)?;
    // The destination is resolved before discovery so that live discovery can
    // leave the volume holding it out of scope.
    let destination = if options.s3.s3.is_some() {
        options
            .s3
            .staging_parent(options.memory_options.memory_staging_dir.as_deref())?
    } else if options.sftp.sftp.is_some() {
        options
            .sftp_staging_dir
            .clone()
            .unwrap_or_else(std::env::temp_dir)
    } else {
        options
            .vhdx
            .clone()
            .or_else(|| options.e01.clone())
            .or_else(|| options.zip.clone())
            .unwrap_or_else(|| options.output.clone())
            .unwrap_or_else(default_results_dir)
    };
    let destination = paths::resolve_future(&destination)?;
    // The output is fixed even when the wizard can change how it is packaged.
    // Only the separate volatile staging path depends on the live wizard answers.
    let defer_staging =
        interactive && options.live_input() && options.separate_staging_dir(true, true).is_some();
    let mut staging_path = if plan_only || defer_staging {
        None
    } else {
        options
            .separate_staging_dir(options.memory, !options.no_live_info)
            .map(paths::resolve_future)
            .transpose()?
    };
    let mut discovered = collection_scope(&options, &destination, staging_path.as_deref())?;
    if let Some(path) = &html_path {
        options.check_output_volume(path, &discovered.sources, None)?;
        ensure!(
            discovered
                .sources
                .iter()
                .all(|source| source.permits_output(path)),
            "The HTML summary must be outside the evidence source"
        );
    }
    let mut source_volume_used_bytes = if defer_staging {
        None
    } else {
        report_source_space(&options, &discovered)
    };
    let mut history = SourceDiscovery::default();
    ensure!(
        options.scan_processes.is_none() || cfg!(windows),
        "Process-memory YARA scanning requires Windows"
    );
    if options.scan_processes.is_some() {
        kumade::yara_scan::check_host()?;
    }
    // A bad persistence profile would otherwise only fail after acquisition.
    if let Some(profile) = &options.persistence_profile {
        kumade::persistence::engine::profile::Profile::load(
            Some(profile),
            kumade::persistence::engine::checks::catalogue(),
        )
        .map_err(anyhow::Error::msg)?;
    }
    let mut defaults = kumade::wizard::default_artifacts(&rules, &options.selection.artifacts);
    let bundles = [
        (options.selection.ai, Bundle::AI),
        (options.selection.apps, Bundle::APPS),
        (options.selection.app_content, Bundle::CONTENT),
        (options.selection.comms, Bundle::COMMS),
        (options.selection.comms_content, Bundle::COMMS_CONTENT),
        (options.selection.browser_activity, Bundle::BROWSER_ACTIVITY),
        (options.selection.browser_content, Bundle::BROWSER_CONTENT),
        (options.selection.browser_profiles, Bundle::BROWSER_PROFILES),
        (options.selection.server_logs, Bundle::SERVER_LOGS),
        (options.selection.server_content, Bundle::SERVER_CONTENT),
        (options.selection.software, Bundle::SOFTWARE),
        (options.selection.software_content, Bundle::SOFTWARE_CONTENT),
        (options.selection.appx_packages, Bundle::APPX_PACKAGES),
        (options.devices.storage, Bundle::STORAGE),
        (options.devices.storage_content, Bundle::STORAGE_CONTENT),
        (options.devices.wsl, Bundle::WSL),
        (options.devices.vss_store_files, Bundle::VSS_STORE_FILES),
        (options.devices.security_logs, Bundle::SECURITY_LOGS),
        (options.devices.security_content, Bundle::SECURITY_CONTENT),
        (options.devices.network_logs, Bundle::NETWORK_LOGS),
        (options.devices.network_profiles, Bundle::NETWORK_PROFILES),
        (options.devices.print_jobs, Bundle::PRINT_JOBS),
        (options.devices.mobile_backups, Bundle::MOBILE_BACKUPS),
        (options.devices.remote_logs, Bundle::REMOTE_LOGS),
        (options.devices.remote_profiles, Bundle::REMOTE_PROFILES),
        (options.devices.remote_content, Bundle::REMOTE_CONTENT),
        (options.devices.remote_binaries, Bundle::REMOTE_BINARIES),
        (options.activity.system_logs, Bundle::SYSTEM_LOGS),
        (options.activity.system_traces, Bundle::SYSTEM_TRACES),
        (options.activity.wer_content, Bundle::WER_CONTENT),
        (options.activity.account_logs, Bundle::ACCOUNT_LOGS),
        (options.activity.account_profiles, Bundle::ACCOUNT_PROFILES),
        (options.activity.account_history, Bundle::ACCOUNT_HISTORY),
        (options.activity.startup_files, Bundle::STARTUP_FILES),
        (options.activity.startup_binaries, Bundle::STARTUP_BINARIES),
        (options.activity.driver_files, Bundle::DRIVER_FILES),
        (options.activity.wmi_backups, Bundle::WMI_BACKUPS),
        (options.activity.file_activity, Bundle::FILE_ACTIVITY),
        (options.activity.transfer_history, Bundle::TRANSFER_HISTORY),
        (options.activity.file_content, Bundle::FILE_CONTENT),
        (options.activity.sync_content, Bundle::SYNC_CONTENT),
        (options.activity.execution_traces, Bundle::EXECUTION_TRACES),
        (options.activity.command_history, Bundle::COMMAND_HISTORY),
        (options.activity.command_output, Bundle::COMMAND_OUTPUT),
        (options.activity.clipboard, Bundle::CLIPBOARD),
    ];
    for (enabled, group) in bundles {
        if enabled {
            ensure!(
                rules.has_family(group.id) || !rules.bundle_members(group.id).is_empty(),
                "{} requires {} definitions in the selected catalog",
                group.flag,
                group.description
            );
            defaults.push(group.id.into());
        }
    }
    if bundles.iter().any(|(enabled, _)| *enabled) {
        defaults = rules.expand_selection(&defaults);
    }
    if options.activity.dpapi {
        let id = kumade::wizard::DPAPI;
        ensure!(
            rules.has_family(id),
            "--dpapi requires the {id} family in the selected catalog"
        );
        if !defaults.iter().any(|key| key == id) {
            defaults.push(id.to_owned());
        }
    }
    let disk_choices = [
        (
            "windows.swapfile",
            options.disk_memory.swapfile,
            options.disk_memory.no_swapfile,
            "--swapfile",
            "swapfile.sys",
        ),
        (
            "windows.hibernation",
            options.disk_memory.hibernation,
            options.disk_memory.no_hibernation,
            "--hibernation",
            "hiberfil.sys",
        ),
        (
            "windows.crashdump",
            options.disk_memory.crash_dump,
            options.disk_memory.no_crash_dump,
            "--crash-dump",
            "Windows/MEMORY.DMP",
        ),
        (
            "windows.minidumps",
            options.disk_memory.minidumps,
            options.disk_memory.no_minidumps,
            "--minidumps",
            "Windows/Minidump/**",
        ),
    ];
    let mut excluded_artifacts = Vec::new();
    policy.resolve(&rules, &mut defaults, &mut excluded_artifacts);
    let mut pe_excludes = Vec::new();
    for (id, enable, disable, flag, path) in disk_choices {
        if enable && !policy.blocked(id) {
            ensure!(
                rules.has_family(id),
                "{flag} requires the {id} family in the selected catalog"
            );
            if !defaults.iter().any(|key| key == id) {
                defaults.push(id.to_owned());
            }
        }
        if disable {
            // A custom catalog can match the same path through another family.
            rules.exclude_disk_path(path)?;
            options.entropy.entropy_exclude.push(path.to_owned());
            pe_excludes.push(path.to_owned());
            options.yara_exclude.push(path.to_owned());
            defaults.retain(|key| key != id);
            excluded_artifacts.push(id.to_owned());
        }
    }
    // Both late scans honor the same pagefile boundary as catalog discovery.
    options.yara_exclude.push("pagefile.sys".into());
    options.entropy.entropy_exclude.push("pagefile.sys".into());
    options.memory_options.no_memory_swapfile |=
        options.disk_memory.no_swapfile || policy.blocked("windows.swapfile");
    let mut selected = defaults.clone();
    let mut preview_bytes = 0u64;
    if interactive {
        let live_windows = cfg!(windows) && options.live_input();
        let mut choices = kumade::wizard::Choices {
            case: std::mem::take(&mut options.case),
            memory: options.memory,
            memory_compress: options.memory_options.memory_compress,
            memory_bytes: kumade::memory::physical_bytes().ok(),
            artifacts: defaults,
            restrict_artifacts: !options.selection.artifacts.is_empty(),
            excluded_artifacts: excluded_artifacts.clone(),
            live_info: !options.no_live_info,
            vss: options.create_vss_snapshot,
            vss_snapshots: options.vss_snapshots.clone(),
            entropy: options.entropy.high_entropy,
            unsigned_pe: options.unsigned_pe,
            yara: options.scan_processes.is_some(),
            file_yara: options.scan_files.is_some(),
            persistence: !options.no_persistence_files,
            local_yara: options.yara_rules.is_some(),
            // Only live Windows collections ask about RAM, VSS and process scans.
            memory_unavailable: live_windows
                .then(|| kumade::memory::check_tool(&options.memory_options).err())
                .flatten()
                .map(|e| kumade::wizard::unavailable_reason(&e)),
            vss_unavailable: live_windows
                .then(|| kumade::vss::check_host().err())
                .flatten()
                .map(|e| kumade::wizard::unavailable_reason(&e)),
            yara_unavailable: live_windows
                .then(|| kumade::yara_scan::check_host().err())
                .flatten()
                .map(|e| kumade::wizard::unavailable_reason(&e)),
            yara_ruleset: options.process_bundle(),
            file_ruleset: options.file_bundle(),
            no_yara_file_scan: options.no_yara_file_scan,
            output: if options.s3.s3.is_some() {
                kumade::wizard::Output::S3
            } else if options.sftp.sftp.is_some() {
                kumade::wizard::Output::Sftp
            } else if options.e01.is_some() {
                kumade::wizard::Output::E01
            } else if options.vhdx.is_some() {
                kumade::wizard::Output::Vhdx
            } else if options.zip.is_some() {
                kumade::wizard::Output::Zip
            } else {
                kumade::wizard::Output::Directory
            },
            zip_image: options.zip.is_some() && (options.vhdx.is_some() || options.e01.is_some()),
            zip_recipient,
            output_explicit: options.remote() || options.archive_extension().is_some(),
            low_priority: options.low_priority,
            threads: options.threads,
        };
        let live = options.live_input();
        let mut prompt =
            kumade::wizard::Prompt::new(std::io::stdin().lock(), std::io::stdout().lock())
                .colored(kumade::ui::colors_enabled());
        kumade::wizard::ask_volatile_options(&mut prompt, &mut choices, live_windows)?;
        if defer_staging {
            staging_path = options
                .separate_staging_dir(choices.memory, choices.live_info)
                .map(paths::resolve_future)
                .transpose()?;
            if let Some(stage) = staging_path.as_deref().filter(|p| *p != destination) {
                #[cfg(windows)]
                if options.volumes.is_empty() {
                    platform::exclude_staging_from_live_sources(&mut discovered, stage)?;
                }
                options.check_output_volume(
                    stage,
                    &discovered.sources,
                    Some("--memory-staging-dir"),
                )?;
            }
            source_volume_used_bytes = report_source_space(&options, &discovered);
        }
        let (choices, preview) = kumade::wizard::finish_with_preview(
            &mut prompt,
            |choices| {
                // Include historical files in the size estimate and fix their snapshot IDs
                // before acquisition can create a new snapshot.
                history = historical_sources(
                    &discovered.sources,
                    choices.vss_snapshots.as_ref(),
                    options.quiet,
                )?;
                ui::status("Estimating transfer sizes from file and NTFS metadata…");
                let ids = if choices.restrict_artifacts {
                    choices.artifacts.clone()
                } else {
                    rules
                        .catalog
                        .artifacts
                        .iter()
                        .filter(|d| !choices.excluded_artifacts.contains(&d.id))
                        .map(|d| d.id.clone())
                        .collect()
                };
                discovery::build_plan_scoped(
                    discovered
                        .sources
                        .iter()
                        .chain(&history.sources)
                        .cloned()
                        .collect(),
                    &rules,
                    &ids,
                    choices.memory,
                    Some(policy.clone()),
                )
            },
            &rules,
            choices,
            cfg!(windows),
            live,
        )?;
        // With redirected I/O, Enter isn't echoed to the output after the prompt.
        if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
            ui::blank_line();
        }
        ui::blank_line();
        // An uncompressed destination (including E01's NTFS staging disk) needs
        // room for the selected files. A ZIP or streaming transfer may fit in less.
        if matches!(
            choices.output,
            kumade::wizard::Output::Directory
                | kumade::wizard::Output::Vhdx
                | kumade::wizard::Output::E01
        ) || options.s3.s3_recovery_dir.is_some()
        {
            let ids: HashSet<_> = choices.artifacts.iter().collect();
            preview_bytes = preview
                .files
                .iter()
                .filter(|file| file.artifacts.iter().any(|id| ids.contains(id)))
                // A new VSS view omits these files even when the live preview found them.
                .filter(|file| {
                    !choices.vss || !kumade::vss::omitted_paging_file(&file.relative_path)
                })
                .filter_map(|file| file.before.as_ref())
                .try_fold(0u64, |sum, f| sum.checked_add(f.size))
                .context("Destination space estimate overflow")?;
            if live_windows && choices.memory {
                preview_bytes = preview_bytes
                    .checked_add(choices.memory_bytes.unwrap_or(0))
                    .context("Destination space estimate overflow")?;
            }
        }
        options.case = choices.case;
        zip_recipient = choices.zip_recipient;
        options.memory = choices.memory;
        options.memory_options.memory_compress = choices.memory && choices.memory_compress;
        selected = choices.artifacts;
        options.no_live_info = !choices.live_info;
        options.create_vss_snapshot = choices.vss;
        options.vss_snapshots = choices.vss_snapshots;
        options.entropy.high_entropy = choices.entropy;
        options.unsigned_pe = choices.unsigned_pe;
        options.scan_processes = choices
            .yara
            .then_some((!choices.local_yara).then_some(choices.yara_ruleset));
        options.scan_files = choices
            .file_yara
            .then_some((!choices.local_yara).then_some(choices.file_ruleset));
        options.no_persistence_files = !choices.persistence;
        options.threads = choices.threads;
        options.low_priority = choices.low_priority;
        if options.low_priority {
            adjustments.get_or_insert_with(lower_priority);
        }
        if !options.remote() && options.archive_extension().is_none() {
            match choices.output {
                kumade::wizard::Output::Directory
                | kumade::wizard::Output::Sftp
                | kumade::wizard::Output::S3 => {}
                kumade::wizard::Output::Zip => {
                    options.output = None;
                    options.zip = Some(Some(destination.clone()));
                }
                kumade::wizard::Output::Vhdx => {
                    options.output = None;
                    options.vhdx = Some(Some(destination.clone()));
                }
                kumade::wizard::Output::E01 => {
                    options.output = None;
                    options.e01 = Some(Some(destination.clone()));
                }
            }
        }
        if choices.zip_image {
            options.zip = Some(None);
        }
    } else {
        history = historical_sources(
            &discovered.sources,
            options.vss_snapshots.as_ref(),
            options.quiet,
        )?;
    }
    let history_empty = history.sources.is_empty() && history.issues.is_empty();
    discovered.issues.append(&mut history.issues);
    ensure!(
        plan_only
            || !selected.is_empty()
            || options.entropy.high_entropy
            || options.unsigned_pe
            || options.scan_processes.is_some()
            || options.scan_files.is_some()
            || options.memory
            || (options.live_input() && !options.no_live_info),
        "Nothing selected for collection. Select evidence with -a or --artifact, or use --hibernation."
    );
    if !plan_only {
        options.check_memory_staging()?;
        #[cfg(windows)]
        if options.vhdx.is_some() || options.e01.is_some() {
            platform::check_image_output(&destination)?;
        }
    }
    let reserve_bytes = options
        .reserve_mib
        .checked_mul(1024 * 1024)
        .context("Reserve value overflow")?;
    let computer = discovered
        .sources
        .first()
        .map(|s| s.computer.as_str())
        .unwrap_or("UnknownComputer");
    let run = options.case.run_name(computer, &started_utc)?;
    let image_output = options
        .archive_extension()
        .map(|ext| {
            if ext == "zip" && zip_recipient.is_some() {
                kumade::zip_output::encrypted_destination(&destination, &run)
            } else {
                paths::image_destination(&destination, &run, ext)
            }
        })
        .transpose()?;
    if let Some(key) = &zip_recipient {
        ensure!(options.zip.is_some(), "ZIP encryption requires --zip");
        if !options.quiet && !interactive {
            ui::field("ZIP encryption", key.description());
        }
    }
    let zip_split = options.zip_split_mib.map(|mib| mib * 1024 * 1024);
    if let Some(mib) = options.zip_split_mib
        && !options.quiet
        && !interactive
    {
        ui::field("ZIP volumes", format!("{mib} MiB each (.001, .002, …)"));
    }
    let encrypted_zip = zip_recipient.is_some();
    let image_zip = if options.zip.is_some() && (options.vhdx.is_some() || options.e01.is_some()) {
        Some(kumade::zip_output::image::Package::new(
            image_output.as_deref().context("Missing image path")?,
            zip_recipient.take(),
            zip_split,
        )?)
    } else {
        None
    };
    let image_output = image_zip
        .as_ref()
        .map(|package| package.output().to_owned())
        .or(image_output);
    if options.scan_files.is_some()
        && !options.quiet
        && image_output.is_none()
        && !options.remote()
        && let Some(previous) =
            file_yara::previous_collection(&discovered.sources, &destination, &yara_exclusions)
    {
        ui::diagnostic_field(
            "Warning",
            &format!(
                "Possible previous Kumade collection at '{}'. Files there can match again. Use --yara-exclude with the source-relative folder to skip it.",
                previous.display()
            ),
        );
    }
    if !plan_only {
        let parent = image_output
            .as_deref()
            .and_then(Path::parent)
            .unwrap_or(&destination);
        collect::check_destination_space(parent, preview_bytes, reserve_bytes)?;
    }
    if let Some(path) = &html_path {
        // Never add an unsealed file to a run, overwrite a container or create
        // a directory where the caller requested a report file.
        let target = image_output.as_ref().unwrap_or(&destination);
        ensure!(
            !target.starts_with(path)
                && !path.starts_with(destination.join(&run))
                && !image_output
                    .as_ref()
                    .is_some_and(|image| path.starts_with(image)),
            "Choose a separate HTML summary path outside the collection"
        );
        collect::check_destination_space(
            path.parent().context("Missing report directory")?,
            0,
            reserve_bytes,
        )?;
        if !options.quiet && (encrypted_zip || options.remote()) {
            ui::diagnostic_field(
                "Notice",
                "The separate HTML summary is local and unencrypted. It can contain sensitive live response data.",
            );
        }
    }
    // Authenticate and verify the upload-only policy before collecting evidence.
    let mut phases = if options.s3.phased() {
        Some(kumade::s3_phases::Run::start(
            &options.s3,
            &destination,
            &discovered.sources,
            &started_utc,
        )?)
    } else {
        None
    };
    let mut s3_delivery = None;
    let remote = if phases.is_some() {
        None
    } else if options.s3.s3.is_some() {
        let computer = discovered
            .sources
            .first()
            .map(|s| s.computer.as_str())
            .unwrap_or("UnknownComputer");
        let (target, uri) = kumade::s3::connect(&options.s3, computer, &started_utc)?;
        ui::receipt_field("S3 delivery URI", &uri)?;
        s3_delivery = Some(uri);
        Some(target)
    } else if options.sftp.sftp.is_some() {
        let password = options.sftp.password()?;
        if !options.quiet {
            ui::status("Verifying the pinned SFTP server and upload-only protections…");
        }
        Some(kumade::sftp::Target::connect(&options.sftp, password)?)
    } else {
        None
    };
    let mut staging = if remote.is_some() {
        Some(kumade::sftp::Staging::new(&destination)?)
    } else {
        None
    };
    let destination = phases
        .as_ref()
        .map_or(destination, |p| p.workspace().to_owned());
    let destination = staging
        .as_ref()
        .map_or(destination, |s| s.path().to_owned());
    if remote.is_some() && !options.quiet {
        ui::field(
            "Delivery",
            if s3_delivery.is_some() {
                "S3 direct streaming; independent readback required"
            } else {
                "SFTP direct streaming; trusted server readback required"
            },
        );
        ui::field("Metadata staging", destination.display());
        ui::field(
            "Notice",
            "Local metadata writes and source reads affect a live system. Use external or RAM-backed metadata staging where practical.",
        );
    }
    let live_options = if options.live_input() && !options.no_live_info {
        Some(kumade::live_info::Options {
            format: options.live_info_format,
            timeout_seconds: options.live_info_timeout,
            threads: options.threads.min(2),
            reserve_bytes,
            quiet: options.quiet,
            ..Default::default()
        })
    } else {
        None
    };
    // Wizard sizing is metadata-only preflight. Actual acquisition begins here:
    // RAM request first, then volatile live state, before VSS and full file planning.
    let early_output = image_output.unwrap_or_else(|| destination.clone());
    // A sibling image may share the source's parent. Validate the actual output,
    // rather than rejecting its parent: fresh UUID staging remains a sibling.
    let early_parent = if phases.is_some() {
        early_output.clone()
    } else if let Some(parent) = &staging_path {
        parent.clone()
    } else if options.archive_extension().is_some() {
        early_output
            .parent()
            .context("Image output has no parent")?
            .to_owned()
    } else {
        early_output.clone()
    };
    for source in &discovered.sources {
        ensure!(
            source.live || !early_parent.starts_with(&source.root),
            "Volatile staging must not be inside an offline evidence source"
        );
        ensure!(
            source.permits_output(&early_output),
            "Source and output directory trees must not overlap"
        );
    }
    if options.zip.is_some() {
        kumade::zip_output::check_output(&early_output, zip_split)?;
    }
    let image_zip = image_zip
        .map(kumade::zip_output::image::Package::stage)
        .transpose()?;
    // Fail before RAM or live capture on Windows 7, where Windows cannot create VHDX files.
    #[cfg(windows)]
    if !plan_only && (options.vhdx.is_some() || options.e01.is_some()) {
        kumade::vhdx::require_native()?;
    }
    let early = if plan_only {
        None
    } else {
        if staging_path.is_some() {
            collect::check_destination_space(&early_parent, 0, reserve_bytes)?;
        }
        kumade::early::prepare_configured(
            &early_parent,
            computer,
            options.memory,
            live_options.as_ref(),
            Some(kumade::early::MemoryConfig {
                live: options.live_input(),
                args: &options.memory_options,
                reserve_bytes,
                quiet: options.quiet,
            }),
        )?
    };
    if let (Some(phases), Some(capture)) = (&phases, &early) {
        phases.volatile(capture)?;
    }
    if let (Some(target), Some(capture)) = (&remote, &early) {
        target.upload_early(capture)?;
    }
    // Revalidate choices before creating a snapshot or output container.
    if options.create_vss_snapshot {
        kumade::vss::check_host()?;
    }
    let mut snapshots = if options.create_vss_snapshot {
        if !options.quiet {
            ui::status("Creating crash-consistent VSS snapshots…");
        }
        Some(kumade::vss::prepare_sources(
            &mut discovered,
            options.vss_timeout.unwrap_or(120),
        )?)
    } else {
        None
    };
    discovered.sources.extend(history.sources);
    let sources = discovered.sources;
    let output = early_output;
    for source in &sources {
        ensure!(
            source.permits_output(&output),
            "Source and output directory trees must not overlap"
        );
    }
    if !options.quiet
        && sources
            .iter()
            .any(|s| s.live && output.starts_with(s.live_root()))
    {
        ui::field(
            "Notice",
            "The destination is on a live source volume. Output writes will change that volume; acquisition uses a frozen pre-write plan.",
        );
    }
    options.record_scan_rules(&mut policy);
    let mut plan =
        discovery::build_plan_scoped(sources, &rules, &selected, options.memory, Some(policy))?;
    plan.source_volume_used_bytes = source_volume_used_bytes;
    plan.live_acquisition = Some(kumade::model::LiveAcquisition {
        live_source: options.live_input(),
        memory_output_file: options.memory.then(|| {
            kumade::memory::output_name(options.memory_options.memory_compress).to_owned()
        }),
        paired_pagefiles: options.memory && !options.memory_options.no_memory_pagefile,
        paired_swapfile: options.memory && !options.memory_options.no_memory_swapfile,
        live_info: live_options.is_some(),
        process_yara: options.scan_processes.is_some(),
    });
    if let Some(capture) = &early {
        kumade::pagefile::deduplicate_plan(&mut plan, &capture.pagefiles()?);
    }
    plan.created_utc = started_utc;
    if !options.quiet {
        for issue in &discovered.issues {
            let detail = format!("{} ({})", issue.path, issue.reason);
            if issue.status == "Excluded" {
                ui::diagnostic_field("Source excluded", &detail);
            } else {
                ui::diagnostic(format_args!("Source unavailable: {detail}"));
            }
        }
    }
    plan.issues.extend(discovered.issues);
    #[cfg(windows)]
    let scan_streams =
        options.image.is_none() && (options.remote() || options.archive_extension().is_some());
    #[cfg(windows)]
    if scan_streams {
        if options.archive_extension() == Some("zip") {
            kumade::metadata::enable_inventory_privileges()?;
        } else {
            kumade::metadata::enable_privileges()?;
        }
        kumade::metadata::augment_streams(&mut plan)?;
    }
    kumade::selection::apply(&mut plan, 0)?;
    #[cfg(windows)]
    let initial_count = plan.files.len();
    let file_scan = options.file_scan_settings(&output);
    if plan_only && options.entropy.high_entropy {
        kumade::entropy::augment_plan(
            &mut plan,
            &options.entropy.settings(),
            &output,
            options.threads,
            options.quiet,
        )?;
    }
    let unsigned_pe = options.unsigned_pe.then(|| kumade::unsigned_pe::Settings {
        patterns: options.unsigned_pe_pattern.clone(),
        excludes: pe_excludes,
        outputs: if options.archive_extension().is_some() || options.remote() {
            vec![output.clone()]
        } else {
            Vec::new()
        },
    });
    if plan_only && let Some(settings) = &unsigned_pe {
        kumade::unsigned_pe::augment_plan(&mut plan, settings, options.threads, options.quiet)?;
    }
    if plan_only && let Some(settings) = &file_scan {
        file_yara::augment_plan(&mut plan, settings, options.threads, options.quiet)?;
    }
    #[cfg(windows)]
    if plan_only && scan_streams && plan.files.len() > initial_count {
        kumade::metadata::augment_new_streams(&mut plan, initial_count)?;
    }
    if !options.quiet {
        if plan_only {
            plan_summary::print_lists(
                &plan,
                &rules.catalog,
                &excluded_artifacts,
                !options.no_persistence_files,
            )?;
        } else {
            if !interactive {
                plan_summary::print_collection_settings(
                    &plan,
                    &rules,
                    &selected,
                    &options,
                    history_empty,
                );
            }
            ui::field("Sources", ui::count(plan.sources.len() as u64));
            ui::field("Artifacts", ui::count(rules.catalog.artifacts.len() as u64));
        }
        if let Some(policy) = &plan.policy {
            for (id, target) in &policy.targets {
                ui::field("Target OS", format!("{id} — {}", target.description()));
            }
            if let Some(rules) = &policy.file_yara_rules {
                ui::field("File YARA rules", rules);
            }
            if let Some(rules) = &policy.process_yara_rules {
                ui::field("Process YARA rules", rules);
            }
            if policy.omitted > 0 {
                ui::field("Omitted by policy", ui::count(policy.omitted));
            }
            for (name, limit) in &policy.limits {
                ui::field(
                    "Size budget",
                    format!(
                        "{} ({} / {})",
                        name,
                        collect::human_bytes(limit.reserved_bytes),
                        collect::human_bytes(limit.max_bytes)
                    ),
                );
            }
        }
        ui::field("Planned files/streams", ui::count(plan.files.len() as u64));
        ui::field("Known bytes", collect::human_bytes(plan.known_bytes));
        ui::field("Unknown sizes", ui::count(plan.unknown_sizes));
        if plan_only {
            ui::field("Discovery issues", plan_summary::issue_counts(&plan));
        } else {
            ui::field("Discovery issues", ui::count(plan.issues.len() as u64));
        }
        ui::field("Threads", ui::count(options.threads as u64));
    }
    if let Some(format) = plan_format {
        collect::save_discovery_plan_as(&output, &plan, format)?;
        ui::field("Plan saved", output.join(format.primary_file()).display());
        if plan.file_scan.is_some() {
            ui::field("File YARA reports saved", output.display());
        }
        if plan.unsigned_pe.is_some() {
            ui::field("EXE signature reports saved", output.display());
        }
        if plan.entropy_scan.is_some() {
            ui::field("Entropy reports saved", output.display());
        }
        return Ok(
            if plan
                .issues
                .iter()
                .any(|i| i.status == "Failed" || i.status == "Unsupported")
            {
                3
            } else {
                0
            },
        );
    }
    let report = html_path
        .as_ref()
        .map(|_| std::sync::Arc::new(html_summary::Report::new(options.threads)));
    let collect_options = Options {
        case: options.case.clone(),
        priority: adjustments,
        html_summary: report.clone(),
        remote: remote.clone(),
        threads: options.threads,
        reserve_bytes,
        quiet: options.quiet,
        verbose: options.verbose,
        ntfs_metadata: false,
        host_reserve: None,
        file_scan,
        unsigned_pe,
        // A plan preview does not stage hives; persistence runs during collection.
        persistence: (!plan_only && !options.no_persistence_files).then(|| {
            kumade::persistence::CollectSettings {
                min_severity: options
                    .persistence_min_severity
                    .unwrap_or(kumade::persistence::Severity::Low),
                profile: options.persistence_profile.clone(),
                wmi_query: true,
            }
        }),
        process_scan: if options.scan_processes.is_some() {
            Some(kumade::yara_scan::Options {
                output: PathBuf::new(),
                ruleset: options.process_bundle(),
                rules_release: options
                    .yara_release
                    .clone()
                    .unwrap_or_else(|| "latest".into()),
                rules: options.yara_rules.clone(),
                format: kumade::yara_scan::Format::Csv,
                pids: vec![],
                threads: options.threads.min(2) as u64,
                timeout: 60,
                chunk_mib: 16,
                quiet: options.quiet,
            })
        } else {
            None
        },
        live_info: live_options,
        early: early.clone(),
        entropy: options
            .entropy
            .high_entropy
            .then(|| options.entropy.settings()),
    };
    let mut remote_root = None;
    let result = if let Some(package) = image_zip {
        package.collect(
            &plan,
            options.vhdx_size_gib.or(options.e01_volume_size_gib),
            &collect_options,
        )
    } else if options.zip.is_some() {
        kumade::zip_output::collect_split(
            &plan,
            &output,
            &collect_options,
            zip_recipient,
            zip_split,
        )
    } else if options.e01.is_some() {
        e01::collect(
            &plan,
            &output,
            options.e01_volume_size_gib,
            &collect_options,
        )
    } else if options.vhdx.is_some() {
        vhdx::collect(&plan, &output, options.vhdx_size_gib, &collect_options)
    } else if let Some(phases) = &phases {
        collect::collect_phased(&plan, &output, &collect_options, phases).map(|(root, summary)| {
            remote_root = Some(root);
            summary
        })
    } else {
        collect::collect(&plan, &output, &collect_options).map(|(root, summary)| {
            remote_root = Some(root);
            summary
        })
    };
    let cleanup = snapshots.as_mut().map(|s| s.close()).transpose();
    let summary = match (result, cleanup) {
        (Ok(summary), Ok(_)) => summary,
        (Err(error), Ok(_)) => return Err(error),
        (Ok(_), Err(error)) => {
            return Err(error).context(
                "Evidence was saved, but VSS cleanup failed; consult snapshot IDs in Kumade/Plan.json",
            );
        }
        (Err(error), Err(cleanup)) => {
            anyhow::bail!("Acquisition failed: {error:#}; VSS cleanup also failed: {cleanup:#}")
        }
    };
    if options.create_vss_snapshot && !options.quiet {
        ui::field("VSS cleanup", "Owned snapshot set released");
    }
    let finish_collection = || -> Result<u8> {
        let status = if summary.completeness == "Partial" {
            3
        } else {
            0
        };
        if let (Some(report), Some(path)) = (&report, &html_path) {
            let settings = plan_summary::report_settings(&plan, &options, history_empty);
            let written =
                report.publish(path, reserve_bytes, &summary, &rules, &selected, &settings);
            report_result(path, written, report.omissions(), options.quiet)?;
        }
        Ok(status)
    };
    if let Some(phases) = phases.take() {
        let (uri, bytes) = phases.complete_with_size(
            remote_root
                .as_deref()
                .context("Missing staged collection")?,
            &summary,
        )?;
        if !options.quiet {
            kumade::reduction::report_delivery(&uri, bytes, source_volume_used_bytes);
        }
        if let Some(report) = &report {
            report.saved(&uri, None, bytes);
        }
        // Volatile capture and disk evidence remain available until trusted readback.
        return finish_collection();
    }
    let mut receipt = Ok(());
    if let Some(target) = &remote {
        let (name, digest, bytes) = target.publish_with_size(
            remote_root.as_deref().context("Missing metadata root")?,
            &summary,
        )?;
        // Print the receipt even in quiet mode: it is the operator's trust anchor.
        let destination = s3_delivery.as_deref().unwrap_or(&name);
        if let Some(report) = &report {
            report.saved(destination, None, bytes);
        }
        receipt = (|| {
            ui::receipt_field("Remote delivery", destination)?;
            ui::receipt_field("Delivery SHA256", &digest)?;
            if !options.quiet {
                kumade::reduction::report_delivery(destination, bytes, source_volume_used_bytes);
            }
            ui::receipt_field(
                "Integrity",
                if s3_delivery.is_some() {
                    "PENDING — run verify-s3 with separate read credentials and the printed SHA-256"
                } else {
                    "PENDING — revoke the account, then run the trusted server verifier"
                },
            )
        })();
    }
    // A remote publication failure retains the original RAM stage, not just metadata.
    // Once delivery is confirmed, a receipt that no stream accepts doesn't keep local copies.
    if let Some(capture) = early {
        capture.cleanup()?;
    }
    if let Some(staging) = staging.as_mut() {
        staging.cleanup()?;
    }
    receipt
        .context("Delivery completed, but its receipt could not be written to stdout or stderr")?;
    finish_collection()
}

// Called only after local storage or remote publication succeeds. A sidecar
// write error must not trigger a second acquisition of volatile evidence.
fn report_result(
    path: &Path,
    written: Result<()>,
    omissions: &[html_summary::Omission],
    quiet: bool,
) -> Result<()> {
    match written {
        Ok(()) if !quiet => ui::field("HTML summary", path.display()),
        Ok(()) => {}
        Err(error) => ui::diagnostic_field(
            "Warning",
            &format!(
                "Evidence saved, but could not write the HTML summary to '{}': {error:#}",
                path.display()
            ),
        ),
    }
    for item in omissions {
        ui::diagnostic_field(
            if item.unverified {
                "Integrity warning"
            } else {
                "Warning"
            },
            &format!(
                "Omitted {} from the HTML summary. {}",
                item.file, item.reason
            ),
        );
    }
    ensure!(
        !omissions.iter().any(|item| item.unverified),
        "Evidence saved, but one or more report inputs failed verification. Verify the collection before relying on it."
    );
    Ok(())
}

/// Parse a shortcut's collect arguments the way the shortcut will pass them.
fn check_shortcut_arguments(args: &[String]) -> Result<()> {
    let cli = Cli::try_parse_from(std::iter::once("kumade").chain(args.iter().map(String::as_str)))
        .map_err(|error| anyhow::anyhow!("The shortcut command does not parse: {error}"))?;
    match cli.command {
        Some(Command::Collect(options)) => {
            options.sftp.validate()?;
            options.check_memory_staging()?;
            ensure!(
                options.sftp.sftp.is_none()
                    || options.sftp_staging_dir.is_some()
                    || options.allow_same_volume_output,
                "SFTP shortcuts need a staging folder or explicit same-volume consent"
            );
            Ok(())
        }
        _ => anyhow::bail!("The shortcut command is not a collection"),
    }
}

fn main() -> ExitCode {
    #[cfg(windows)]
    if std::env::args_os()
        .skip(1)
        .eq([kumade::persistence::WORKER_ARG])
    {
        return match kumade::persistence::run_worker() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e:#}");
                ExitCode::FAILURE
            }
        };
    }
    let code = match run() {
        Ok(code) => {
            ui::finish();
            ExitCode::from(code)
        }
        Err(error) => {
            if error.is::<kumade::wizard::Cancelled>() {
                ui::red_message(error);
            } else {
                ui::runtime_error(format_args!("{error:#}"));
            }
            ExitCode::from(2)
        }
    };
    ui::pause_on_exit();
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_integrity_error_survives_a_report_write_failure() {
        let path = Path::new("report.html");
        let failure = || Err(anyhow::anyhow!("report volume full"));
        let mut omitted = html_summary::Omission {
            file: "LiveInfo/Processes.json".into(),
            reason: "SHA-256 mismatch".into(),
            unverified: true,
        };
        for written in [Ok(()), failure()] {
            let error =
                report_result(path, written, std::slice::from_ref(&omitted), true).unwrap_err();
            assert!(error.to_string().contains("failed verification"));
        }
        omitted.unverified = false;
        omitted.reason = "Unsupported table format".into();
        report_result(path, failure(), &[omitted], true).unwrap();
    }

    /// Parse a command line, adding the output directory that every collection requires unless
    /// the line already names a destination, so each case still tests its own condition.
    fn parse_args<'a>(args: impl IntoIterator<Item = &'a str>) -> Result<Cli, clap::Error> {
        let mut args: Vec<&str> = args.into_iter().collect();
        let destinations = [
            "-o", "--output", "--zip", "--vhdx", "--e01", "--sftp", "--s3",
        ];
        if !args.iter().any(|a| destinations.contains(a)) {
            args.extend(["-o", "results"]);
        }
        Cli::try_parse_from(args)
    }

    #[test]
    fn shortcut_argument_errors_never_pause_background_commands() {
        let pause = |args: &[&str]| {
            let args = args
                .iter()
                .map(std::ffi::OsString::from)
                .collect::<Vec<_>>();
            pause_after_parse_error(&args)
        };
        for background in ["--background", "-b", "-wb", "-bw", "-qwb", "-bT2"] {
            assert!(
                !pause(&["kumade", "collect", "--pause-on-exit", background]),
                "{background}"
            );
        }
        for value in ["-obackup", "-wobackup", "--output=backup", "--bad"] {
            assert!(
                pause(&["kumade", "collect", "--pause-on-exit", value]),
                "{value}"
            );
        }
        assert!(!pause(&["kumade", "collect", "--", "--pause-on-exit"]));
        assert!(!pause(&["kumade", "collect", "--invalid"]));
    }

    #[test]
    fn shortcut_validation_catches_missing_sftp_staging_before_saving() {
        let mut command = [
            "collect",
            "--no-wizard",
            "--pause-on-exit",
            "--sftp",
            "collector.example",
            "--sftp-user",
            "upload",
            "--sftp-host-key",
        ]
        .map(String::from)
        .to_vec();
        command.push(format!("SHA256:{}", "A".repeat(43)));
        let err = check_shortcut_arguments(&command).unwrap_err();
        assert!(err.to_string().contains("same-volume consent"));
        command.push("--allow-same-volume-output".into());
        check_shortcut_arguments(&command).unwrap();
        command.push("--memory".into());
        let err = check_shortcut_arguments(&command).unwrap_err();
        assert!(err.to_string().contains("--memory-staging-dir"));
        command.extend(["--memory-staging-dir".into(), r"E:\Staging".into()]);
        check_shortcut_arguments(&command).unwrap();
    }

    #[test]
    fn shortcut_commands_parse_as_unattended_collections() {
        use kumade::shortcut::{Destination, Settings, collect_arguments};
        let rules = rules(None).unwrap();
        let answers = b"\n".repeat(80);
        let mut prompt = kumade::wizard::Prompt::new(std::io::Cursor::new(answers), Vec::new());
        let mut choices = kumade::wizard::shortcut_choices(&mut prompt, &rules).unwrap();
        choices.memory = true;
        choices.file_yara = true;
        choices.artifacts.truncate(3);
        let key = format!("SHA256:{}", "A".repeat(43));
        for destination in [
            Destination::Zip(None),
            Destination::Vhdx(Some(r"E:\Evidence".into())),
            Destination::E01(None),
            Destination::Directory(r"\\server\share\Evidence".into()),
            Destination::Sftp {
                host: "receiver".into(),
                user: "upload".into(),
                host_key: key.clone(),
                port: Some(2222),
                directory: Some("/evidence".into()),
                staging_dir: Some(r"E:\Local stage".into()),
            },
        ] {
            let settings = Settings {
                choices: choices.clone(),
                destination,
                allow_same_volume: true,
                threads: Some(3),
            };
            let args = collect_arguments(&rules, &settings).unwrap();
            check_shortcut_arguments(&args).unwrap();
            let cli = Cli::try_parse_from(
                std::iter::once("kumade").chain(args.iter().map(String::as_str)),
            )
            .unwrap();
            let Some(Command::Collect(options)) = cli.command else {
                panic!("not a collection: {args:?}");
            };
            assert!(options.no_wizard && options.pause_on_exit && options.memory);
            assert!(options.scan_files.is_some() && options.allow_same_volume_output);
            assert_eq!(options.selection.artifacts.len(), 3);
            assert_eq!(options.threads, 3);
            if options.sftp.sftp.is_some() {
                let parent = Some(Path::new(r"E:\Local stage"));
                assert_eq!(options.sftp_staging_dir.as_deref(), parent);
                assert_eq!(options.memory_options.memory_staging_dir.as_deref(), parent);
            }
        }
        assert!(parse_args(["kumade", "collect", "--pause-on-exit", "--background"]).is_err());
    }

    #[test]
    fn old_grouped_scan_switches_still_work_without_changing_paths_or_bundle_values() {
        for (input, expected) in [
            (
                "collect -wfp -R extended -o out",
                "collect -w -f -p -R extended -o out",
            ),
            (
                "collect-test -Apf -R full -o out",
                "collect-test -A -p -f -R full -o out",
            ),
            ("-fp -o out", "-f -p -o out"),
            ("collect -wfo out", "collect -w -f -o out"),
            ("collect-test -fo out", "collect-test -f -o out"),
            ("collect -fR core -o out", "collect -f -R core -o out"),
            (
                "collect -wpR extended -o out",
                "collect -w -p -R extended -o out",
            ),
            ("collect -fcore -pfull -ofp", "collect -fcore -pfull -ofp"),
            ("collect -o out -- -pf", "collect -o out -- -pf"),
            ("scan-processes -pf", "scan-processes -pf"),
        ] {
            let mut args: Vec<_> = std::iter::once("kumade")
                .chain(input.split_whitespace())
                .map(std::ffi::OsString::from)
                .collect();
            expand_scan_switches(&mut args);
            assert_eq!(
                args[1..],
                expected.split_whitespace().collect::<Vec<_>>(),
                "{input}"
            );
        }
    }

    #[test]
    fn yara_bundles_are_independent_and_all_artifacts_never_starts_scans() {
        use kumade::yara_scan::RuleSet::{Core, Extended, Full};
        for command in ["collect", "collect-test"] {
            let parse = |args: &[&str]| {
                let parsed =
                    parse_args(["kumade", command].into_iter().chain(args.iter().copied()))
                        .unwrap();
                match parsed.command.unwrap() {
                    Command::Collect(options) | Command::CollectTest { options, .. } => options,
                    _ => unreachable!(),
                }
            };
            for flags in [
                &["-A"][..],
                &["--all-artifacts", "-Y"],
                &["--include-sensitivity", "PotentiallyMalicious"],
                &["--include-category", "SuspiciousFiles"],
            ] {
                let c = parse(flags);
                assert!(
                    c.scan_processes.is_none()
                        && c.file_scan_settings(Path::new("results")).is_none()
                );
                assert!(!c.entropy.high_entropy && !c.unsigned_pe && !c.memory);
            }
            let c = parse(&["-A", "-f", "core", "-p", "extended"]);
            assert!(c.policy.all_artifacts);
            assert_eq!(
                c.file_scan_settings(Path::new("results")).unwrap().ruleset,
                Core
            );
            assert_eq!(c.process_bundle(), Extended);
            let mut plan_policy = kumade::selection::Policy::default();
            c.record_scan_rules(&mut plan_policy);
            assert_eq!(plan_policy.file_yara_rules.as_deref(), Some("core"));
            assert_eq!(plan_policy.process_yara_rules.as_deref(), Some("extended"));
            let c = parse(&["--scan-files=full", "-p", "-R", "core"]);
            assert_eq!((c.file_bundle(), c.process_bundle()), (Full, Core));
            let c = parse(&["-f", "-p", "-R", "extended"]);
            assert_eq!((c.file_bundle(), c.process_bundle()), (Extended, Extended));
            let c = parse(&["-Y", "-p", "core"]);
            assert!(c.no_yara_file_scan && c.scan_files.is_none());
            assert!(
                parse(&["-f", "-p", "-r", "local.yar"])
                    .validate_scan_rules()
                    .is_ok()
            );
            assert!(
                parse(&["-f", "core", "-r", "local.yar"])
                    .validate_scan_rules()
                    .is_err()
            );
            assert!(
                parse(&["-p", "full", "-r", "local.yar"])
                    .validate_scan_rules()
                    .is_err()
            );
            for flags in [
                &["-f", "-Y"][..],
                &["-A", "-a", "windows.iis"],
                &["-A", "-R", "full"],
                &["-f", "unknown"],
                &["-p", "unknown"],
            ] {
                assert!(
                    parse_args(["kumade", command].into_iter().chain(flags.iter().copied()))
                        .is_err(),
                    "{command} {flags:?}"
                );
            }
        }
    }

    #[test]
    fn file_scan_previews_and_directory_runs_keep_the_output_parent_in_scope() {
        for command in ["collect", "collect-test"] {
            let cli = parse_args(["kumade", command, "--scan-files", "-o", "Desktop"]).unwrap();
            let options = match cli.command.unwrap() {
                Command::Collect(args) | Command::CollectTest { options: args, .. } => args,
                _ => unreachable!(),
            };
            let settings = options.file_scan_settings(Path::new("Desktop")).unwrap();
            assert!(
                settings.outputs.is_empty(),
                "{command} would prune the entire Desktop"
            );
        }
        let cli = parse_args(["kumade", "collect", "--scan-files", "--zip", "case.zip"]).unwrap();
        let Some(Command::Collect(options)) = cli.command else {
            panic!("expected collect");
        };
        let archive = Path::new("case.zip");
        assert_eq!(
            options.file_scan_settings(archive).unwrap().outputs,
            [archive]
        );
    }

    #[test]
    fn forensic_copy_hashing_requires_explicit_opt_in_even_with_vss() {
        for snapshot in [false, true] {
            for hash in [false, true] {
                let mut args = vec!["kumade", "forensic-copy", "-s", "D:"];
                if snapshot {
                    args.push("--create-vss-snapshot");
                }
                if hash {
                    args.push("--verify-sha256");
                }
                let Some(Command::ForensicCopy(copy)) = parse_args(args).unwrap().command else {
                    panic!("expected forensic-copy");
                };
                assert_eq!(copy.verify_sha256, hash);
                assert_eq!(copy.create_vss_snapshot, snapshot);
            }
        }
    }

    #[test]
    fn vss_snapshot_flags_select_creation_and_history_independently() {
        use kumade::vss_history::Selection;

        let bare = parse_args(["kumade", "--vss-snapshots"]).unwrap().options;
        assert_eq!(bare.vss_snapshots, Some(Selection::All));
        assert!(!bare.create_vss_snapshot);

        let cli =
            parse_args(["kumade", "collect", "-S", "-s", "3", "--vss-timeout", "30"]).unwrap();
        let Some(Command::Collect(options)) = cli.command else {
            panic!("expected collect")
        };
        assert!(options.create_vss_snapshot);
        assert_eq!(options.vss_snapshots, Some(Selection::Newest(3)));
        assert_eq!(options.vss_timeout, Some(30));

        let cli = parse_args([
            "kumade",
            "forensic-copy",
            "-s",
            "C:",
            "--create-vss-snapshot",
            "--vss-timeout",
            "30",
        ])
        .unwrap();
        let Some(Command::ForensicCopy(options)) = cli.command else {
            panic!("expected forensic-copy")
        };
        assert!(options.create_vss_snapshot);
        assert_eq!(options.vss_timeout, Some(30));
    }

    #[test]
    fn former_vss_flags_are_unknown_arguments() {
        for command in [
            None,
            Some("collect"),
            Some("collect-test"),
            Some("forensic-copy"),
        ] {
            for flag in ["--vss", "--vss-existing"] {
                let args = ["kumade"].into_iter().chain(command).chain([flag]);
                let error = parse_args(args).err().expect("former spelling accepted");
                assert_eq!(
                    error.kind(),
                    clap::error::ErrorKind::UnknownArgument,
                    "{error}"
                );
            }
        }
    }

    #[test]
    fn options_that_require_another_fail_next_to_its_alternatives() {
        // clap accepts a missing required option when it conflicts with one that is present, so
        // every `requires` relation is checked against each alternative of the required option.
        let mut cmd = Cli::command();
        cmd.build();
        let collect = cmd.find_subcommand("collect").unwrap();
        let args: Vec<&clap::Arg> = collect.get_arguments().collect();
        let find = |id: &str| *args.iter().find(|a| a.get_id() == id).unwrap();
        let conflicts = |id: &str| -> Vec<String> {
            let mut ids: Vec<String> = collect
                .get_arg_conflicts_with(find(id))
                .iter()
                .map(|a| a.get_id().to_string())
                .collect();
            for other in &args {
                if collect
                    .get_arg_conflicts_with(other)
                    .iter()
                    .any(|a| a.get_id() == id)
                {
                    ids.push(other.get_id().to_string());
                }
            }
            ids.sort();
            ids.dedup();
            ids
        };
        // clap has no getter for `requires`; its Debug output lists them as quoted IDs.
        let requires = |arg: &clap::Arg| -> Vec<String> {
            let debug = format!("{arg:?}");
            let list = debug.split("requires: [").nth(1).unwrap();
            let list = &list[..list.find(']').unwrap()];
            list.split('"')
                .skip(1)
                .step_by(2)
                .map(str::to_owned)
                .collect()
        };
        let outputs = ["output", "zip", "vhdx", "e01", "s3", "sftp"];
        let select = |id: &str| -> Vec<String> {
            let mut tokens: Vec<String> = match id {
                "output" => vec!["-o".into(), "results".into()],
                "image" => vec!["--image".into(), "case.dd".into()],
                "dumpit" => vec!["--dumpit".into(), "DumpIt.exe".into()],
                "sources" => vec!["-d".into(), "source".into()],
                "s3" => vec!["--s3".into(), "s3://bucket/case".into()],
                "sftp" => vec!["--sftp".into(), "host".into()],
                flag => {
                    let arg = find(flag);
                    let mut selected = vec![format!("--{}", arg.get_long().unwrap())];
                    if arg.get_action().takes_values() {
                        selected.push(match flag {
                            "dumpit_sha256" => "ab".repeat(32),
                            "map_drive" => "D=Volume-3".into(),
                            "yara_ruleset" | "scan_files" | "scan_processes" => "core".into(),
                            "yara_release" => "latest".into(),
                            "entropy_scope" => "file".into(),
                            "entropy_coverage" => "standard".into(),
                            "vss_snapshots" => "all".into(),
                            _ => "8".into(),
                        });
                    }
                    selected
                }
            };
            if !outputs.contains(&id) {
                tokens.extend(["-o".into(), "results".into()]);
            }
            tokens
        };
        let line = |parts: &[&[String]]| -> Vec<String> {
            let mut all = vec!["kumade".to_owned(), "collect".into(), "--no-wizard".into()];
            all.extend(parts.iter().flat_map(|p| p.iter().cloned()));
            all
        };
        let mut checked = 0;
        for dependent in &args {
            for parent in requires(dependent) {
                // A recipient or volume size accepts any of the three local archive outputs.
                let parent = if parent == "zip_targets" {
                    "zip".to_owned()
                } else {
                    parent
                };
                let alternatives = conflicts(&parent);
                if alternatives.is_empty() {
                    continue;
                }
                let long = format!("--{}", dependent.get_long().unwrap());
                let given = [vec![long.clone()]]
                    .into_iter()
                    .chain(
                        [
                            "8",
                            "core",
                            "D=Volume-3",
                            "x",
                            "https://example.com",
                            "standard",
                            "file",
                            &"ab".repeat(32),
                        ]
                        .map(|v| vec![long.clone(), v.into()]),
                    )
                    .find(|tokens| Cli::try_parse_from(line(&[&select(&parent), tokens])).is_ok())
                    .unwrap_or_else(|| panic!("{long} does not parse with its parent {parent}"));
                for alternative in alternatives {
                    let error = Cli::try_parse_from(line(&[&select(&alternative), &given]))
                        .err()
                        .unwrap_or_else(|| panic!("{long} was accepted next to {alternative}"));
                    assert_eq!(
                        error.kind(),
                        clap::error::ErrorKind::ArgumentConflict,
                        "{long} {alternative}"
                    );
                    checked += 1;
                }
            }
        }
        // Check the existing output conflicts, the mounted-source conflict and
        // the 20 options incompatible with both --image and --map-drive.
        // --map-drive also inherits every conflict of its required --image.
        assert_eq!(
            checked,
            (7 + 9) * outputs.len() // each remote flag also conflicts with --case-in-name
                + 2 * 3
                + 2 * 4
                + 1
                + 2 * 20
                + conflicts("image").len()
                + 3 // file scan options vs. -Y
        );
    }

    #[test]
    fn image_zip_preserves_ntfs_output_and_accepts_one_destination_in_either_order() {
        for (flag, ext, size) in [
            ("-x", "vhdx", "--vhdx-size-gib"),
            ("-E", "E01", "--e01-volume-size-gib"),
        ] {
            for extra in [
                vec![flag, "out", "-z", size, "1"],
                vec![flag, "-z", "out", "-Z", "key"],
                vec!["--zip", flag, "out", "-Z", "key"],
                vec!["-Z", "key", flag, "out"],
                vec![flag, "out", "--zip-split-mib", "1024"],
            ] {
                let cli =
                    Cli::try_parse_from(["kumade", "collect"].into_iter().chain(extra)).unwrap();
                let Some(Command::Collect(mut options)) = cli.command else {
                    unreachable!()
                };
                options.normalize_image_zip().unwrap();
                assert_eq!(options.archive_extension(), Some(ext));
                assert_eq!(options.zip, Some(None));
                assert_eq!(
                    options.vhdx.or(options.e01),
                    Some(Some(PathBuf::from("out")))
                );
            }
            let cli =
                Cli::try_parse_from(["kumade", "collect", flag, "out", "--zip", "other"]).unwrap();
            let Some(Command::Collect(mut options)) = cli.command else {
                unreachable!()
            };
            assert!(options.normalize_image_zip().is_err());
            for other in [
                ["--image", "source.dd"],
                ["-o", "another"],
                ["--sftp", "host"],
                ["--s3", "s3://bucket/folder"],
            ] {
                assert!(
                    Cli::try_parse_from(["kumade", "collect", flag, "-z", other[0], other[1]])
                        .is_err()
                );
            }
        }
        assert!(Cli::try_parse_from(["kumade", "collect", "-x", "-E", "-z"]).is_err());
    }

    #[test]
    fn mapping_is_only_for_an_image_and_can_repeat() {
        for command in ["collect", "collect-test", "sigma-scan", "hunt-persistence"] {
            let base = ["kumade", command, "-o", "out", "--map-drive", "D=Volume-2"];
            for wrong in [vec![], vec!["-d", "source"], vec!["--volume", "C:"]] {
                assert!(
                    Cli::try_parse_from(base.into_iter().chain(wrong)).is_err(),
                    "{command}"
                );
            }
            let args = ["--image", "case.dd", "--map-drive", "c=volume-1"];
            Cli::try_parse_from(base.into_iter().chain(args)).unwrap_or_else(|e| panic!("{e}"));
        }
        // Options that conflict with --image must not satisfy its requirement.
        let base = [
            "kumade",
            "hunt-persistence",
            "-o",
            "out",
            "--map-drive",
            "D=Volume-2",
        ];
        for live in ["--no-wmi-query", "-X"] {
            assert!(
                Cli::try_parse_from(base.into_iter().chain([live])).is_err(),
                "{live}"
            );
        }
    }

    #[test]
    fn collections_need_a_destination_and_run_the_wizard_unless_no_wizard_is_given() {
        for args in [
            vec!["kumade", "collect", "--no-wizard"],
            vec!["kumade", "--no-wizard"],
            vec!["kumade", "collect-test", "--artifact", "windows.prefetch"],
            vec!["kumade", "collect", "-o", "results", "--wizard"],
            vec![
                "kumade",
                "collect",
                "--sftp",
                "host",
                "--sftp-host-key",
                "SHA256:x",
                "--sftp-password-stdin",
            ],
        ] {
            assert!(Cli::try_parse_from(args).is_err());
        }
        for args in [
            vec!["kumade", "collect", "-o", "results"],
            vec!["kumade", "-o", "results"],
            vec!["kumade", "collect", "--vhdx"],
            vec!["kumade", "collect", "--zip"],
            vec!["kumade", "collect", "--e01", "out"],
            vec!["kumade", "collect", "--sftp", "host"],
            vec![
                "kumade",
                "collect",
                "--sftp",
                "host",
                "--sftp-password-stdin",
                "--no-wizard",
            ],
            vec!["kumade", "check-support"],
            vec!["kumade", "list-artifacts", "--builtin"],
        ] {
            assert!(Cli::try_parse_from(args).is_ok());
        }
        let cli = Cli::try_parse_from(["kumade", "collect", "-o", "results"]).unwrap();
        let Some(Command::Collect(options)) = cli.command else {
            panic!("collect")
        };
        assert!(!options.no_wizard);
        // --yes stays as a hidden alias for scripts written before --no-wizard
        assert!(
            Cli::try_parse_from(["kumade", "-o", "results", "--yes"])
                .unwrap()
                .options
                .no_wizard
        );
    }

    #[test]
    fn collection_short_flags_work_with_or_without_an_explicit_command() {
        for command in [None, Some("collect"), Some("collect-test")] {
            let args = ["kumade"].into_iter().chain(command).chain([
                "-XLP",
                "-a",
                "windows.prefetch",
                "-a",
                "windows.iis",
            ]);
            let cli = parse_args(args).unwrap();
            let options = match cli.command {
                None => cli.options,
                Some(Command::Collect(args) | Command::CollectTest { options: args, .. }) => args,
                _ => unreachable!(),
            };
            assert!(options.allow_same_volume_output);
            assert!(options.vhdx.is_none());
            assert!(options.no_live_info && options.no_persistence_files);
            assert!(options.scan_processes.is_none());
            assert_eq!(
                options.selection.artifacts,
                ["windows.prefetch", "windows.iis"]
            );
        }
    }

    #[test]
    fn common_short_flags_select_the_same_arguments_across_commands() {
        let cli = Cli::command();
        for command in std::iter::once(&cli).chain(cli.get_subcommands()) {
            for arg in command.get_arguments() {
                let Some(long) = arg.get_long() else { continue };
                let expected = match long {
                    "artifact" => 'a',
                    "dpapi" => 'k',
                    "allow-same-volume-output" => 'X',
                    "no-live-info" => 'L',
                    "no-persistence-files" => 'P',
                    "image" => 'i',
                    "volume" => 'D',
                    "computer" => 'c',
                    "catalog" => 'C',
                    "zip" => 'z',
                    "zip-recipient" => 'Z',
                    "vhdx" => 'x',
                    "e01" => 'E',
                    "sftp" => 'F',
                    "s3" => 'B',
                    "create-vss-snapshot" => 'S',
                    "vss-snapshots" => 's',
                    "html-summary" => 'H',
                    "memory-compress" => 'M',
                    "scan-files" => 'f',
                    "rules" | "yara-rules" => 'r',
                    "ruleset" | "yara-ruleset" => 'R',
                    "format" | "plan-format" => 't',
                    "listen" | "logs" | "list" => 'l',
                    "pid" => 'p',
                    "dataset" => 'd',
                    _ => continue,
                };
                assert_eq!(
                    arg.get_short(),
                    Some(expected),
                    "{} --{long}",
                    command.get_name()
                );
            }
        }
    }

    #[test]
    fn short_flags_keep_existing_conflicts() {
        for command in ["scan-files", "hunt-persistence"] {
            let cli = parse_args(["kumade", command, "-X"]).unwrap();
            match cli.command.unwrap() {
                Command::ScanFiles(args) => assert!(args.allow_same_volume_output),
                Command::HuntPersistence(args) => assert!(args.allow_same_volume_output),
                _ => unreachable!(),
            }
            let error = parse_args(["kumade", command, "-X", "-d", "offline"])
                .err()
                .unwrap();
            assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
        }
        for command in ["collect", "collect-test"] {
            let error = parse_args([
                "kumade",
                command,
                "-P",
                "--persistence-profile",
                "profile.yml",
            ])
            .err()
            .unwrap();
            assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
        }
    }

    #[test]
    fn skipping_the_wizard_preserves_explicit_collection_features() {
        let cli = parse_args([
            "kumade",
            "collect",
            "-w",
            "--memory",
            "--hibernation",
            "--create-vss-snapshot",
            "--vss-snapshots",
            "newest",
            "-p",
            "-e",
        ])
        .unwrap();
        let Some(Command::Collect(options)) = cli.command else {
            panic!("expected collect")
        };
        assert!(options.no_wizard);
        assert!(options.memory && options.disk_memory.hibernation);
        assert!(options.create_vss_snapshot && options.vss_snapshots.is_some());
        assert!(options.scan_processes.is_some() && options.entropy.high_entropy);
        assert!(!options.no_live_info);
    }

    #[test]
    fn automatic_discovery_leaves_out_the_output_or_upload_staging_volume() {
        let destination = Path::new("E:/Metadata");
        let ram = Path::new("F:/RAM");
        let s3 = "s3://example-ir-evidence/cases/IR-042/";
        for (args, excluded) in [
            (vec!["-o", "E:/Metadata"], vec![destination]),
            (
                vec!["--sftp", "host", "--sftp-staging-dir", "E:/Metadata"],
                vec![destination],
            ),
            (
                vec!["--s3", s3, "--s3-direct", "--s3-staging-dir", "E:/Metadata"],
                vec![destination],
            ),
            (
                vec!["--s3", s3, "--s3-hybrid-dir", "E:/Metadata"],
                vec![destination],
            ),
            (
                vec![
                    "--sftp",
                    "host",
                    "--sftp-staging-dir",
                    "E:/Metadata",
                    "--memory-staging-dir",
                    "F:/RAM",
                ],
                vec![destination, ram],
            ),
            (
                vec![
                    "-o",
                    "E:/Metadata",
                    "--no-live-info",
                    "--memory-staging-dir",
                    "F:/RAM",
                ],
                vec![destination],
            ),
            (
                vec![
                    "-o",
                    "E:/Metadata",
                    "--no-live-info",
                    "-m",
                    "--memory-staging-dir",
                    "F:/RAM",
                ],
                vec![destination, ram],
            ),
            (
                vec!["--s3", s3, "--memory-staging-dir", "E:/Metadata"],
                vec![destination],
            ),
            // A named volume is checked against the destination instead.
            (vec!["-o", "E:/Metadata", "--volume", "E:"], vec![]),
            (
                vec![
                    "--sftp",
                    "host",
                    "--sftp-staging-dir",
                    "E:/Metadata",
                    "--volume",
                    "E:",
                ],
                vec![],
            ),
        ] {
            let mut argv = vec!["kumade", "collect"];
            argv.extend(&args);
            let Some(Command::Collect(options)) = Cli::try_parse_from(&argv).unwrap().command
            else {
                panic!("expected collect")
            };
            assert_eq!(
                options.discovery_exclusions(
                    destination,
                    options.separate_staging_dir(options.memory, !options.no_live_info)
                ),
                excluded,
                "{args:?}"
            );
        }
    }

    #[test]
    fn hybrid_requires_s3_and_a_single_staging_destination() {
        let error = Cli::try_parse_from(["kumade", "collect", "--s3-hybrid-dir", "stage"]);
        assert!(error.err().unwrap().to_string().contains("--s3 <S3>"));
        for other in [
            "--s3-recovery-dir",
            "--s3-staging-dir",
            "--memory-staging-dir",
            "-o",
        ] {
            assert!(
                parse_args([
                    "kumade",
                    "collect",
                    "--s3",
                    "s3://evidence-test/case/",
                    "--s3-hybrid-dir",
                    "stage",
                    other,
                    "second"
                ])
                .is_err()
            );
        }
    }
    #[test]
    fn s3_defaults_to_hybrid_and_direct_requires_explicit_selection() {
        let parse = |extra: &[&str]| {
            let cli = parse_args(
                ["kumade", "--s3", "s3://test/case"]
                    .into_iter()
                    .chain(extra.iter().copied()),
            )
            .unwrap();
            cli.options
        };
        let default = parse(&[]);
        assert!(default.s3.phased());
        assert!(default.s3.s3_recovery_dir.is_none());
        assert_eq!(
            default.s3.staging_parent(None).unwrap(),
            std::env::current_exe().unwrap().parent().unwrap()
        );
        let dir = Path::new("stage");
        assert_eq!(default.s3.staging_parent(Some(dir)).unwrap(), dir);
        let staged = parse(&["--s3-staging-dir", "stage"]);
        assert!(staged.s3.phased());
        assert_eq!(staged.s3.staging_parent(None).unwrap(), dir);
        assert!(staged.s3.staging_parent(Some(dir)).is_err());
        let direct = parse(&["--s3-direct", "--s3-staging-dir", "stage"]);
        assert!(!direct.s3.phased());
        assert_eq!(
            direct.s3.staging_parent(Some(Path::new("ram"))).unwrap(),
            dir
        );
        let error = Cli::try_parse_from(["kumade", "--s3-direct"]);
        assert!(error.err().unwrap().to_string().contains("--s3 <S3>"));
        for flag in ["--s3-hybrid-dir", "--s3-recovery-dir"] {
            assert!(
                parse_args([
                    "kumade",
                    "--s3",
                    "s3://test/case",
                    "--s3-direct",
                    flag,
                    "stage"
                ])
                .is_err()
            );
        }
    }
    #[test]
    fn sftp_options_require_explicit_pin_and_refuse_ambiguous_outputs() {
        for args in [
            vec!["kumade", "collect", "--sftp", "host", "-o", "results"],
            vec!["kumade", "collect", "--sftp", "host", "--vhdx"],
            vec!["kumade", "collect", "--sftp", "host", "--e01"],
            vec!["kumade", "collect", "--sftp-password-stdin"],
            // the wizard and a piped password would both read stdin
            vec![
                "kumade",
                "collect",
                "--sftp",
                "host",
                "--sftp-password-stdin",
            ],
        ] {
            assert!(parse_args(args).is_err());
        }
        let cli = parse_args(["kumade", "collect", "--sftp", "host"]).unwrap();
        let Some(Command::Collect(options)) = cli.command else {
            panic!("collect")
        };
        assert!(options.sftp.validate().is_err());
    }

    #[test]
    fn default_workers_follow_available_cpus_and_explicit_workers_override_them() {
        let cli = parse_args(["kumade", "-o", "results"]).unwrap();
        assert_eq!(cli.options.threads, default_threads());
        assert!(cli.options.threads > 0 && cli.options.threads <= 4);
        let cli = parse_args(["kumade", "collect", "-T", "2"]).unwrap();
        let Some(Command::Collect(options)) = cli.command else {
            panic!("expected collect");
        };
        assert_eq!(options.threads, 2);
    }

    #[test]
    fn entropy_flags_are_opt_in_and_validate_thresholds_and_limits() {
        let cli = parse_args(["kumade", "collect"]).unwrap();
        let Some(Command::Collect(options)) = cli.command else {
            panic!("collect");
        };
        assert!(!options.entropy.high_entropy);
        assert!(options.entropy.settings().max_file_mib.is_none());
        for args in [
            vec!["kumade", "--entropy-threshold", "7.2"],
            vec!["kumade", "--high-entropy", "--entropy-threshold", "NaN"],
            vec!["kumade", "--high-entropy", "--entropy-threshold", "8.1"],
            vec!["kumade", "--high-entropy", "--entropy-threshold", "0"],
            vec!["kumade", "--high-entropy", "--entropy-min-bytes", "0"],
            vec!["kumade", "--high-entropy", "--entropy-max-candidates", "0"],
            vec![
                "kumade",
                "--high-entropy",
                "--entropy-max-file-mib",
                "18446744073709551615",
            ],
            vec!["kumade", "--entropy-exclude", "Windows/**"],
            vec!["kumade", "--entropy-extension", "toc"],
            vec!["kumade", "--entropy-all-files"],
            vec!["kumade", "--entropy-coverage", "broad"],
            vec![
                "kumade",
                "--high-entropy",
                "--entropy-coverage",
                "everything",
            ],
        ] {
            assert!(parse_args(args).is_err());
        }
        let cli = parse_args([
            "kumade",
            "--high-entropy",
            "--entropy-extension",
            ".Toc",
            "--entropy-extension",
            "mibc",
        ])
        .unwrap();
        let settings = cli.options.entropy.settings();
        assert_eq!(settings.extensions, ["toc", "mibc"]);
        assert!(!settings.all_files);
        assert_eq!(settings.coverage, kumade::entropy::ExtensionSet::Standard);
        for (flag, level) in [
            ("broad", kumade::entropy::ExtensionSet::Broad),
            (
                "comprehensive",
                kumade::entropy::ExtensionSet::Comprehensive,
            ),
        ] {
            let cli = parse_args(["kumade", "--high-entropy", "--entropy-coverage", flag]).unwrap();
            assert_eq!(cli.options.entropy.settings().coverage, level);
        }
        assert!(
            parse_args(["kumade", "--high-entropy", "--entropy-all-files"])
                .unwrap()
                .options
                .entropy
                .settings()
                .all_files
        );
        for args in [
            vec!["kumade", "--high-entropy", "--entropy-threshold", "8"],
            vec![
                "kumade",
                "collect-test",
                "--high-entropy",
                "--entropy-scope",
                "either",
            ],
            vec!["kumade", "collect", "--high-entropy", "--vhdx"],
            vec![
                "kumade",
                "--e01",
                "--high-entropy",
                "--entropy-max-collect-mib",
                "100",
            ],
        ] {
            assert!(parse_args(args).is_ok());
        }
    }

    #[test]
    fn memory_pagefiles_are_default_on_but_ram_stays_opt_in() {
        let cli = parse_args(["kumade", "collect"]).unwrap();
        let Some(Command::Collect(options)) = cli.command else {
            panic!("collect")
        };
        assert!(!options.memory);
        for (flags, skip_page, skip_swap) in [
            (vec![], false, false),
            (vec!["--no-memory-pagefile"], true, false),
            (vec!["--no-memory-swapfile"], false, true),
            (
                vec!["--no-memory-pagefile", "--no-memory-swapfile"],
                true,
                true,
            ),
        ] {
            let args = ["kumade", "-m"].into_iter().chain(flags);
            let selected = parse_args(args).unwrap().options.memory_options;
            assert_eq!(selected.no_memory_pagefile, skip_page);
            assert_eq!(selected.no_memory_swapfile, skip_swap);
        }
        assert!(
            !parse_args(["kumade", "-m"])
                .unwrap()
                .options
                .memory_options
                .memory_compress
        );
        let compressed = parse_args(["kumade", "-m", "--memory-compress"]).unwrap();
        assert!(compressed.options.memory_options.memory_compress);
        for option in [
            "--no-memory-pagefile",
            "--no-memory-swapfile",
            "--memory-compress",
        ] {
            assert!(parse_args(["kumade", option]).is_err());
        }
    }
    #[test]
    fn containers_accept_automatic_names_and_destination_directories() {
        // A bare flag carries no path; run() substitutes the exe-relative default.
        let cli = parse_args(["kumade", "--vhdx"]).unwrap();
        assert_eq!(cli.options.vhdx, Some(None));
        assert!(default_results_dir().ends_with("Kumade-Results"));
        assert!(default_results_dir().is_absolute() || std::env::current_exe().is_err());
        let cli = Cli::try_parse_from(["kumade", "-x", "-v"]).unwrap();
        assert_eq!(cli.options.vhdx, Some(None));
        assert!(!cli.options.allow_same_volume_output);
        assert!(cli.options.verbose);
        let cli = parse_args(["kumade", "--e01", "output"]).unwrap();
        assert_eq!(cli.options.e01, Some(Some(PathBuf::from("output"))));
        let cli = parse_args(["kumade", "--vhdx", "--vhdx-size-gib", "4"]).unwrap();
        assert_eq!(cli.options.vhdx_size_gib, Some(4));
    }
}
