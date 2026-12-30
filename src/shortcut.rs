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

//! `custom-collector`: ask the collection wizard's questions and save a Windows shortcut (.lnk)
//! that runs the same collection without questions, from the folder that holds kumade.exe.

use crate::{
    catalog::{Bundle, Rules},
    paths::is_windows_device_name,
    ui::{GREEN, ORANGE, WHITE},
    wizard::{self, Choices, Prompt},
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::HashSet,
    io::{BufRead, ErrorKind, Write},
    path::{Path, PathBuf},
};

#[derive(clap::Args)]
pub struct Options {
    /// Save the shortcut to this .lnk file instead of asking where to save it
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,
}

mod help {
    pub const OUTPUT: &str = "Where the shortcut saves the collection:
1 ZIP: one compressed archive that Kumade reads back to check (--zip)
2 VHDX: an NTFS virtual disk on a local drive (--vhdx)
3 E01: compressed, segmented evidence files on a local drive (--e01)
4 Directory: plain files in a folder you name (--output)
5 SFTP: stream to an SFTP receiver with local staging and a password prompt (--sftp)
S3 is not offered because it needs temporary AWS credentials in environment variables.";
    pub const RESULTS_FOLDER: &str =
        "Press Enter to save in the Kumade-Results folder beside kumade.exe, for example
on the drive you run it from. Or enter an absolute Windows path such as E:\\Evidence
or \\\\server\\share\\Evidence. A relative path is not accepted: an elevated program
starts in C:\\Windows\\System32, on the volume being collected.";
    pub const IMAGE_FOLDER: &str =
        "VHDX and E01 require a local drive. Enter a full path such as E:\\Evidence.
Press Enter to use Kumade-Results beside the program only if the program will
run from a local drive. For a network share, choose ZIP or Directory.";
    pub const OUTPUT_FOLDER: &str =
        "Enter an absolute Windows path such as E:\\Evidence or \\\\server\\share\\Evidence.
Kumade creates a folder for each collection inside it. A relative path is not
accepted: an elevated program starts in C:\\Windows\\System32, on the volume being
collected.";
    pub const SFTP_HOST: &str =
        "The host name or IP address of the Kumade SFTP receiver (receive-sftp) or another
SFTP server, without a user name or URL.";
    pub const SFTP_USER: &str =
        "The temporary upload-only account. The password is not stored in the shortcut.
Kumade asks for it in a hidden prompt when the shortcut runs.";
    pub const SFTP_KEY: &str =
        "The server's SSH host-key fingerprint, SHA256:... as printed by receive-sftp or
given by the server administrator. Kumade refuses to connect to a server whose key
does not match.";
    pub const SFTP_PORT: &str = "The TCP port of the SFTP server. The default is 22.";
    pub const SFTP_DIRECTORY: &str =
        "The upload directory inside the server's chroot. receive-sftp uses /incoming.";
    pub const SFTP_STAGING: &str =
        "Enter an existing folder on a protected drive on the computer being collected,
such as E:\\Staging on an external NTFS drive. Kumade needs this for private
upload metadata. RAM capture also stages the dump there before upload.
Without RAM, Windows TEMP is available with explicit same-volume consent.";
    pub const STAGING_VOLUME: &str =
        "Staging can overwrite recoverable evidence on a source volume. Prefer an
external NTFS drive. Answer Yes only to allow these writes on a source volume
(--allow-same-volume-output).";
    pub const SAME_VOLUME: &str =
        "Kumade refuses to write to a volume it is collecting from, because new files can
overwrite deleted evidence. Answer Yes only if the results must go on such a volume,
for example when kumade.exe runs from C:. This adds --allow-same-volume-output.";
    pub const WORKERS: &str =
        "How many files Kumade copies at the same time (1-128). Press Enter for automatic:
the number of logical CPUs of the computer that runs the shortcut, up to 4.
Low priority limits both the default and the maximum to 2.";
    pub const RUN_AS: &str =
        "Mark the shortcut so Windows asks for administrator rights (UAC) when it is
opened. Live collection, RAM capture, VSS and raw NTFS reads need an elevated
process. With No, right-click the shortcut and choose Run as administrator.";
    pub const EXECUTABLE: &str = concat!(
        "The file name of the Kumade program in the same folder as the shortcut, for example
kumade.exe or kumade-",
        env!("CARGO_PKG_VERSION"),
        "-win-x64.exe. Use the Windows build that matches the
computers you will collect from (x64, x86 or ARM64)."
    );
    pub const CREATE: &str =
        "Write a read-only Windows shortcut (.lnk) that runs the command above.
Keep it beside the trusted Kumade program. Keep the shortcut read-only so
Windows cannot save a machine-specific program path. It stores no password.";
    pub const SAVE_AS: &str =
        "Where to write the .lnk file. Save it in the folder that holds the Kumade program,
for example on the collection drive. An existing file is replaced only after you
confirm.";
    pub const REPLACE: &str = "The file already exists. Yes overwrites it with the new shortcut.";
}

/// Where the shortcut's collection goes. `None` saves to Kumade-Results beside the executable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Destination {
    Zip(Option<String>),
    Vhdx(Option<String>),
    E01(Option<String>),
    Directory(String),
    Sftp {
        host: String,
        user: String,
        host_key: String,
        port: Option<u16>,
        directory: Option<String>,
        /// Existing parent for private metadata and, if selected, the RAM dump.
        /// None uses the target's TEMP folder with explicit same-volume consent.
        staging_dir: Option<String>,
    },
}

pub struct Settings {
    pub choices: Choices,
    pub destination: Destination,
    pub allow_same_volume: bool,
    /// `None` keeps the default for the computer that runs the shortcut.
    pub threads: Option<usize>,
}

/// The disk-memory families that the default selection includes and that have their own opt-outs.
const DISK_MEMORY: [(&str, &str); 4] = [
    ("windows.swapfile", "--no-swapfile"),
    ("windows.hibernation", "--no-hibernation"),
    ("windows.crashdump", "--no-crash-dump"),
    ("windows.minidumps", "--no-minidumps"),
];

/// The `collect` arguments that reproduce the wizard's answers without the wizard.
pub fn collect_arguments(rules: &Rules, settings: &Settings) -> Result<Vec<String>> {
    let choices = &settings.choices;
    let mut args: Vec<String> = vec![
        "collect".into(),
        "--no-wizard".into(),
        "--pause-on-exit".into(),
    ];
    let mut flag = |names: &[&str]| args.extend(names.iter().map(|s| (*s).to_owned()));
    if choices.memory {
        flag(&["--memory"]);
        if choices.memory_compress {
            flag(&["--memory-compress"]);
        }
    }
    if !choices.live_info {
        flag(&["--no-live-info"]);
    }
    if choices.vss {
        flag(&["--create-vss-snapshot"]);
    }
    if choices.vss_snapshots.is_some() {
        flag(&["--vss-snapshots", "all"]);
    }
    let selected: HashSet<&str> = choices.artifacts.iter().map(String::as_str).collect();
    ensure!(
        !selected.is_empty(),
        "A shortcut needs at least one artifact category. Use live-info for a live inventory alone."
    );
    let defaults = wizard::default_artifacts(rules, &[]);
    let disk_memory = |id: &str| DISK_MEMORY.iter().any(|(family, _)| *family == id);
    let everything_else = defaults
        .iter()
        .filter(|id| !disk_memory(id))
        .all(|id| selected.contains(id.as_str()));
    // Abbreviate complete groups even when using an explicit artifact list.
    // Expanding a partial selection would silently enable additional products.
    let mut grouped = HashSet::new();
    let mut bundles = Vec::new();
    for group in Bundle::ALL {
        let members = rules.bundle_members(group.id);
        if !members.is_empty() && members.iter().all(|member| selected.contains(member)) {
            bundles.push(group);
            grouped.extend(members);
        }
    }
    let extra = selected.iter().any(|id| {
        *id != wizard::DPAPI
            && !grouped.contains(id)
            && !defaults.iter().any(|default| default == id)
    });
    // The disk question controls only the disk pass. --no-swapfile would also
    // disable the paired RAM copy, so spell out the disk selection in that case.
    let pair_swap = choices.memory && !selected.contains("windows.swapfile");
    if !everything_else || extra || pair_swap {
        for group in bundles {
            flag(&["--artifact", group.id]);
        }
        for artifact in &rules.catalog.artifacts {
            if selected.contains(artifact.id.as_str()) && !grouped.contains(artifact.id.as_str()) {
                flag(&["--artifact", &artifact.id]);
            }
        }
    } else {
        for group in bundles {
            flag(&[group.flag]);
        }
        if selected.contains(wizard::DPAPI) {
            flag(&["--dpapi"]);
        }
    }
    // Keep the same exclusions for later file scans regardless of whether
    // another category caused us to emit an explicit --artifact list.
    for (family, opt_out) in DISK_MEMORY {
        if defaults.iter().any(|id| id == family)
            && !selected.contains(family)
            && !(pair_swap && family == "windows.swapfile")
        {
            flag(&[opt_out]);
        }
    }
    if choices.yara && choices.file_yara && choices.yara_ruleset != choices.file_ruleset {
        flag(&["--scan-processes", choices.yara_ruleset.name()]);
        flag(&["--scan-files", choices.file_ruleset.name()]);
    } else if choices.yara || choices.file_yara {
        if choices.yara {
            flag(&["--scan-processes"]);
        }
        if choices.file_yara {
            flag(&["--scan-files"]);
        }
        let bundle = if choices.yara {
            choices.yara_ruleset
        } else {
            choices.file_ruleset
        };
        flag(&["--yara-ruleset", bundle.name()]);
    }
    if choices.entropy {
        flag(&["--high-entropy"]);
    }
    if choices.unsigned_pe {
        flag(&["--unsigned-pe"]);
    }
    if !choices.persistence {
        flag(&["--no-persistence-files"]);
    }
    if choices.low_priority {
        flag(&["--low-priority"]);
    }
    if let Some(threads) = settings.threads {
        flag(&["--threads", &threads.to_string()]);
    }
    if settings.allow_same_volume {
        flag(&["--allow-same-volume-output"]);
    }
    for arg in case_arguments(&choices.case)? {
        flag(&[&arg]);
    }
    ensure!(
        !choices.case.case_in_name || !matches!(settings.destination, Destination::Sftp { .. }),
        "SFTP keeps its collection names, so a shortcut cannot add the case ID to them"
    );
    if choices.zip_image {
        ensure!(
            matches!(
                settings.destination,
                Destination::Vhdx(_) | Destination::E01(_)
            ),
            "Image ZIP output requires a VHDX or E01 destination"
        );
        flag(&["--zip"]);
    }
    if let Some(key) = &choices.zip_recipient {
        ensure!(
            choices.zip_image || matches!(settings.destination, Destination::Zip(_)),
            "ZIP encryption requires a ZIP destination"
        );
        flag(&["--zip-recipient", &key.public_key()]);
    }
    // The destination comes last: a bare --zip, --vhdx or --e01 then takes no value.
    match &settings.destination {
        Destination::Zip(folder) | Destination::Vhdx(folder) | Destination::E01(folder) => {
            flag(&[match settings.destination {
                Destination::Zip(_) => "--zip",
                Destination::Vhdx(_) => "--vhdx",
                _ => "--e01",
            }]);
            if let Some(folder) = folder {
                ensure!(
                    if matches!(settings.destination, Destination::Zip(_)) {
                        is_absolute_windows_path(folder)
                    } else {
                        drive_path(folder)
                    },
                    "Use an absolute Windows output path. VHDX and E01 require a local drive."
                );
                flag(&[folder]);
            }
        }
        Destination::Directory(folder) => {
            ensure!(
                is_absolute_windows_path(folder),
                "Enter a full Windows output path"
            );
            flag(&["--output", folder]);
        }
        Destination::Sftp {
            host,
            user,
            host_key,
            port,
            directory,
            staging_dir,
        } => {
            if let Some(parent) = staging_dir {
                ensure!(
                    drive_path(parent),
                    "SFTP staging needs a full local Windows path"
                );
                flag(&["--sftp-staging-dir", parent]);
                if choices.memory {
                    flag(&["--memory-staging-dir", parent]);
                }
            } else {
                ensure!(
                    !choices.memory,
                    "RAM capture with SFTP needs a staging folder"
                );
                ensure!(
                    settings.allow_same_volume,
                    "Choose an SFTP staging folder or explicitly allow staging on the source volume"
                );
            }
            flag(&[
                "--sftp",
                host,
                "--sftp-user",
                user,
                "--sftp-host-key",
                host_key,
            ]);
            if let Some(port) = port {
                flag(&["--sftp-port", &port.to_string()]);
            }
            if let Some(directory) = directory {
                flag(&["--sftp-directory", directory]);
            }
        }
    }
    Ok(args)
}

/// The case arguments for a shortcut. Each value goes in one `--name=value`
/// argument, so a note that starts with a hyphen is never read as an option.
pub fn case_arguments(case: &crate::case_metadata::CaseOptions) -> Result<Vec<String>> {
    let details = &case.metadata;
    details.validate()?;
    let values = details
        .case_id
        .iter()
        .map(|id| ("case", id))
        .chain(details.examiner.iter().map(|name| ("examiner", name)))
        .chain(details.notes.iter().map(|note| ("note", note)));
    let mut args = Vec::new();
    for (name, value) in values {
        ensure!(!value.contains('%'), wizard::SHORTCUT_PERCENT);
        args.push(format!("--{name}={value}"));
    }
    if case.case_in_name {
        ensure!(
            details.case_id.is_some(),
            "Adding the case ID to generated names requires a case ID"
        );
        args.push("--case-in-name".into());
    }
    Ok(args)
}

/// Quote one argument the way the Microsoft C runtime and Rust split a Windows command line.
pub fn quote(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\u{b}', '"']) {
        return arg.to_owned();
    }
    let mut out = String::from('"');
    let mut backslashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.push_str(&"\\".repeat(backslashes * 2));
    out.push('"');
    out
}

pub fn command_line(args: &[String]) -> String {
    args.iter()
        .map(|arg| quote(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

fn valid_component(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ');
    !name.is_empty()
        && !name.ends_with([' ', '.'])
        && name.encode_utf16().count() <= 255
        && !is_windows_device_name(stem)
        && !name
            .chars()
            .any(|c| c.is_control() || r#"\/:*?"<>|"#.contains(c))
}

/// Check target paths lexically, even when preparing a kit on macOS or Linux.
/// A drive letter may still be mapped to a network share on the target.
fn drive_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
        && path[3..]
            .split(['\\', '/'])
            .filter(|s| !s.is_empty())
            .all(valid_component)
}

/// A drive path such as E:\Evidence or a UNC path such as \\server\share.
pub fn is_absolute_windows_path(path: &str) -> bool {
    if drive_path(path) {
        return true;
    }
    let Some(unc) = path.strip_prefix(r"\\") else {
        return false;
    };
    let mut parts = unc.split(['\\', '/']);
    parts.next().is_some_and(valid_component)
        && parts.next().is_some_and(valid_component)
        && parts.filter(|s| !s.is_empty()).all(valid_component)
}

const LINK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];
const HAS_LINK_TARGET_ID_LIST: u32 = 0x1;
const HAS_NAME: u32 = 0x4;
const HAS_RELATIVE_PATH: u32 = 0x8;
const HAS_ARGUMENTS: u32 = 0x20;
const IS_UNICODE: u32 = 0x80;
const FORCE_NO_LINK_INFO: u32 = 0x100;
const RUN_AS_USER: u32 = 0x2000;
const FORCE_NO_LINK_TRACK: u32 = 0x0004_0000;
const DISABLE_LINK_PATH_TRACKING: u32 = 0x0010_0000;
const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x20;
const SW_SHOWNORMAL: u32 = 1;
/// The shell item for This PC (My Computer).
const MY_COMPUTER: [u8; 18] = [
    0x1f, 0x50, 0xe0, 0x4f, 0xd0, 0x20, 0xea, 0x3a, 0x69, 0x10, 0xa2, 0xd8, 0x08, 0x00, 0x2b, 0x30,
    0x30, 0x9d,
];
/// Explorer requires a target ID list and tries it before the relative path.
/// Use a different, uncreated directory for every link and omit tracking data
/// so a known directory on the target PC cannot take priority over the kit.
const PLACEHOLDER_PREFIX: &str = "Kumade-";
/// CreateProcess accepts 32,767 characters, including the program path.
const MAX_ARGUMENTS: usize = 30_000;

pub fn is_valid_executable(name: &str) -> bool {
    name.len() > 4
        && name.is_ascii()
        && valid_component(name)
        && name
            .get(name.len() - 4..)
            .is_some_and(|ext| ext.eq_ignore_ascii_case(".exe"))
        && !name.starts_with(' ')
}

fn shell_item(out: &mut Vec<u8>, data: &[u8]) {
    // Our largest item is a validated, 255-byte ASCII file name plus its header.
    out.extend(
        u16::try_from(data.len() + 2)
            .expect("bounded shell item")
            .to_le_bytes(),
    );
    out.extend(data);
}

/// A file-system shell item: no size, time or extension block, which Windows accepts.
fn file_item(name: &str, directory: bool) -> Vec<u8> {
    let mut data = vec![if directory { 0x31 } else { 0x32 }, 0];
    data.extend(0u32.to_le_bytes()); // file size
    data.extend(0u32.to_le_bytes()); // DOS date and time
    data.extend(if directory { 0x10u16 } else { 0x20u16 }.to_le_bytes());
    data.extend(name.as_bytes());
    data.push(0);
    if data.len() % 2 == 1 {
        data.push(0);
    }
    data
}

fn string_data(out: &mut Vec<u8>, text: &str) -> Result<()> {
    let units: Vec<u16> = text.encode_utf16().collect();
    out.extend(
        u16::try_from(units.len())
            .context("Shortcut text is too long")?
            .to_le_bytes(),
    );
    out.extend(units.iter().flat_map(|unit| unit.to_le_bytes()));
    Ok(())
}

/// A Windows shell link (MS-SHLLINK) that runs `executable` from the shortcut's own folder.
pub fn shell_link(
    executable: &str,
    arguments: &str,
    description: &str,
    run_as_admin: bool,
) -> Result<Vec<u8>> {
    ensure!(
        is_valid_executable(executable),
        "The program name must be a plain .exe file name"
    );
    ensure!(
        arguments.encode_utf16().count() <= MAX_ARGUMENTS,
        "The command is longer than Windows accepts ({MAX_ARGUMENTS} characters)"
    );
    let mut flags = HAS_LINK_TARGET_ID_LIST
        | HAS_NAME
        | HAS_RELATIVE_PATH
        | HAS_ARGUMENTS
        | IS_UNICODE
        | FORCE_NO_LINK_INFO
        | FORCE_NO_LINK_TRACK
        | DISABLE_LINK_PATH_TRACKING;
    if run_as_admin {
        flags |= RUN_AS_USER;
    }
    let mut link = Vec::with_capacity(512 + arguments.len() * 2);
    link.extend(0x4cu32.to_le_bytes());
    link.extend(LINK_CLSID);
    link.extend(flags.to_le_bytes());
    link.extend(FILE_ATTRIBUTE_ARCHIVE.to_le_bytes());
    link.extend([0; 24]); // creation, access and write times
    link.extend(0u32.to_le_bytes()); // file size
    link.extend(0i32.to_le_bytes()); // icon index
    link.extend(SW_SHOWNORMAL.to_le_bytes());
    link.extend([0; 12]); // hot key and three reserved fields
    debug_assert_eq!(link.len(), 0x4c);
    let mut items = Vec::new();
    shell_item(&mut items, &MY_COMPUTER);
    let mut drive = b"\x2fC:\\".to_vec();
    drive.resize(23, 0);
    shell_item(&mut items, &drive);
    let placeholder = format!("{PLACEHOLDER_PREFIX}{}", uuid::Uuid::new_v4().simple());
    shell_item(&mut items, &file_item(&placeholder, true));
    shell_item(&mut items, &file_item(executable, false));
    items.extend([0, 0]);
    link.extend(u16::try_from(items.len())?.to_le_bytes());
    link.extend(items);
    string_data(&mut link, description)?;
    string_data(&mut link, &format!(".\\{executable}"))?;
    string_data(&mut link, arguments)?;
    link.extend(0u32.to_le_bytes()); // terminal extra-data block
    Ok(link)
}

const BESIDE: &str = "beside the Kumade program";

#[derive(Clone, Copy)]
enum Folder {
    Zip,
    LocalImage,
    Directory,
}

fn ask_folder<R: BufRead, W: Write>(
    prompt: &mut Prompt<R, W>,
    kind: Folder,
) -> Result<Option<String>> {
    let (label, default, help) = match kind {
        Folder::Zip => ("Results folder", Some(BESIDE), help::RESULTS_FOLDER),
        Folder::LocalImage => ("Local results folder", Some(BESIDE), help::IMAGE_FOLDER),
        Folder::Directory => ("Output folder", None, help::OUTPUT_FOLDER),
    };
    loop {
        let answer = prompt.text(label, default, help)?;
        if default == Some(answer.as_str()) {
            return Ok(None);
        }
        if matches!(kind, Folder::LocalImage) && !drive_path(&answer) {
            prompt.error(r"VHDX and E01 require a local drive such as E:\Evidence. Use ZIP or Directory for a network share.")?;
            continue;
        }
        if is_absolute_windows_path(&answer) {
            return Ok(Some(answer));
        }
        prompt.error(
            r"Enter an absolute Windows path such as E:\Evidence or \\server\share\Evidence.",
        )?;
    }
}

fn ask_staging<R: BufRead, W: Write>(
    prompt: &mut Prompt<R, W>,
    memory: bool,
) -> Result<Option<String>> {
    let (label, default) = if memory {
        ("Existing local staging folder for SFTP and RAM", None)
    } else {
        ("Existing local SFTP staging folder", Some("Windows TEMP"))
    };
    loop {
        let answer = prompt.text(label, default, help::SFTP_STAGING)?;
        if default == Some(answer.as_str()) {
            prompt.say(
                "Windows TEMP usually writes to the source volume and can overwrite recoverable evidence.",
                ORANGE,
            )?;
            if prompt.yes(
                "Allow staging on the source volume",
                false,
                help::STAGING_VOLUME,
            )? {
                return Ok(None);
            }
        } else if drive_path(&answer) {
            return Ok(Some(answer));
        }
        prompt.error(r"Enter an existing folder on a protected local drive such as E:\Staging.")?;
    }
}

fn ask_sftp<R: BufRead, W: Write>(prompt: &mut Prompt<R, W>, memory: bool) -> Result<Destination> {
    loop {
        let host = prompt.text("SFTP server", None, help::SFTP_HOST)?;
        let user = prompt.text("SFTP user", None, help::SFTP_USER)?;
        let host_key = prompt.text("SSH host-key fingerprint", None, help::SFTP_KEY)?;
        let port = prompt.number("SFTP port", 22, 65535, help::SFTP_PORT)?;
        let directory = prompt.text("Upload directory", Some("/incoming"), help::SFTP_DIRECTORY)?;
        let args = crate::sftp::Args {
            sftp: Some(host.clone()),
            sftp_user: Some(user.clone()),
            sftp_host_key: Some(host_key.clone()),
            sftp_port: Some(u16::try_from(port)?),
            sftp_directory: Some(directory.clone()),
            sftp_password_stdin: false,
            sftp_timeout: None,
            sftp_retries: None,
            sftp_no_compression: false,
        };
        match args.validate() {
            Ok(()) => {
                return Ok(Destination::Sftp {
                    host,
                    user,
                    host_key,
                    port: (port != 22).then(|| u16::try_from(port)).transpose()?,
                    directory: (directory != "/incoming").then_some(directory),
                    staging_dir: ask_staging(prompt, memory)?,
                });
            }
            Err(error) => prompt.error(&format!("{error:#}. Enter the SFTP details again."))?,
        }
    }
}

fn ask_destination<R: BufRead, W: Write>(
    prompt: &mut Prompt<R, W>,
    memory: bool,
) -> Result<Destination> {
    Ok(
        match prompt.number(
            "Output (1 ZIP, 2 VHDX, 3 E01, 4 Directory, 5 SFTP)",
            1,
            5,
            help::OUTPUT,
        )? {
            1 => Destination::Zip(ask_folder(prompt, Folder::Zip)?),
            2 => Destination::Vhdx(ask_folder(prompt, Folder::LocalImage)?),
            3 => Destination::E01(ask_folder(prompt, Folder::LocalImage)?),
            4 => Destination::Directory(
                ask_folder(prompt, Folder::Directory)?.context("Missing folder")?,
            ),
            _ => ask_sftp(prompt, memory)?,
        },
    )
}

fn ask_threads<R: BufRead, W: Write>(
    prompt: &mut Prompt<R, W>,
    low_priority: bool,
) -> Result<Option<usize>> {
    let limit = crate::priority::worker_limit(low_priority);
    loop {
        let answer = prompt.text("Acquisition workers", Some("automatic"), help::WORKERS)?;
        if answer == "automatic" {
            return Ok(None);
        }
        match answer.parse::<usize>() {
            Ok(n) if (1..=limit).contains(&n) => return Ok(Some(n)),
            _ => prompt.error(&format!(
                "Enter a number from 1 through {limit}, or press Enter for automatic."
            ))?,
        }
    }
}

fn ask_executable<R: BufRead, W: Write>(prompt: &mut Prompt<R, W>) -> Result<String> {
    // On Windows this is the program that is running; elsewhere, the usual name.
    let current = std::env::current_exe()
        .ok()
        .and_then(|path| path.file_name()?.to_str().map(str::to_owned))
        .filter(|name| is_valid_executable(name))
        .unwrap_or_else(|| "kumade.exe".into());
    loop {
        let name = prompt.text(
            "Kumade program beside the shortcut",
            Some(&current),
            help::EXECUTABLE,
        )?;
        if is_valid_executable(&name) {
            return Ok(name);
        }
        prompt.error(
            "Enter a valid Windows .exe name without a folder (ASCII, up to 255 characters).",
        )?;
    }
}

fn default_shortcut_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf))
        .unwrap_or_default()
        .join("Kumade-Collect.lnk")
}

// MoveFileExW cannot replace a read-only shortcut. Rename the new file by
// handle instead of clearing attributes on the old file or any of its links.
#[cfg(windows)]
fn replace_readonly(parent: &Path, path: &Path, link: &[u8]) -> std::io::Result<std::fs::File> {
    use std::os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::{
        Wdk::Storage::FileSystem::{
            FILE_RENAME_IGNORE_READONLY_ATTRIBUTE, FILE_RENAME_REPLACE_IF_EXISTS,
        },
        Win32::Storage::FileSystem::{
            DELETE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_RENAME_INFO, FileRenameInfoEx,
            SetFileInformationByHandle,
        },
    };

    let name: Vec<u16> = std::path::absolute(path)?
        .as_os_str()
        .encode_wide()
        .collect();
    if name.len() >= 32_767 || name.contains(&0) {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut temp = tempfile::Builder::new().make_in(parent, |name| {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE)
            .open(name)
    })?;
    temp.write_all(link)?;
    temp.as_file().sync_all()?;

    let name_bytes = size_of_val(name.as_slice());
    let bytes = std::mem::offset_of!(FILE_RENAME_INFO, FileName) + name_bytes + size_of::<u16>();
    let mut info = vec![0usize; bytes.div_ceil(size_of::<usize>())];
    let ptr = info.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: the aligned, zeroed allocation covers the header, the entire
    // UTF-16 path and a terminator. The handle and buffer live through the call.
    let ok = unsafe {
        (*ptr).Anonymous.Flags =
            FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_IGNORE_READONLY_ATTRIBUTE;
        (*ptr).FileNameLength = name_bytes as u32;
        std::ptr::copy_nonoverlapping(
            name.as_ptr(),
            std::ptr::addr_of_mut!((*ptr).FileName).cast::<u16>(),
            name.len(),
        );
        SetFileInformationByHandle(
            temp.as_file().as_raw_handle(),
            FileRenameInfoEx,
            ptr.cast(),
            bytes as u32,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    temp.disable_cleanup(true);
    Ok(temp.into_file())
}

fn publish_link(
    parent: &Path,
    path: &Path,
    link: &[u8],
    existing: Option<std::fs::Metadata>,
) -> std::io::Result<std::fs::File> {
    #[cfg(windows)]
    if existing
        .as_ref()
        .is_some_and(|m| m.permissions().readonly())
    {
        return replace_readonly(parent, path, link);
    }
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(link)?;
    temp.as_file().sync_all()?;
    // No overwrite if a file appeared after the check.
    if existing.is_some() {
        temp.persist(path)
    } else {
        temp.persist_noclobber(path)
    }
    .map_err(|e| e.error)
}

/// Publish a complete shortcut without writing through a link to another file.
/// Keep it read-only so Explorer cannot cache the first kit's absolute path.
pub fn save_link<R: BufRead, W: Write>(
    prompt: &mut Prompt<R, W>,
    path: &Path,
    link: &[u8],
) -> Result<()> {
    ensure!(
        path.extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("lnk")),
        "The shortcut file name must end in .lnk"
    );
    let existing = match path.symlink_metadata() {
        Ok(meta) => {
            ensure!(
                !meta.is_dir(),
                "Cannot replace a folder: {}",
                path.display()
            );
            ensure!(
                prompt.yes(&format!("Replace {}", path.display()), false, help::REPLACE)?,
                wizard::Cancelled::SHORTCUT
            );
            Some(meta)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("Cannot check {}", path.display())),
    };
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let file = publish_link(parent, path, link, existing)
        .with_context(|| format!("Cannot save {}. Try another shortcut name.", path.display()))?;
    // tempfile resets attributes during Windows publication. Use the handle
    // returned by the rename, never reopen a potentially replaced path.
    let mut permissions = file.metadata()?.permissions();
    permissions.set_readonly(true);
    file.set_permissions(permissions)
        .with_context(|| format!("Saved {}, but could not mark it read-only", path.display()))?;
    ensure!(
        file.metadata()?.permissions().readonly(),
        "Saved {}, but this filesystem did not preserve the read-only flag",
        path.display()
    );
    Ok(())
}

/// Ask the wizard's questions, then the shortcut's, and save the .lnk file. `check` parses the
/// collect arguments the same way the command line does.
pub fn run<R: BufRead, W: Write>(
    prompt: &mut Prompt<R, W>,
    options: &Options,
    rules: &Rules,
    check: impl Fn(&[String]) -> Result<()>,
) -> Result<u8> {
    prompt.say("\nCustom collector wizard:", GREEN)?;
    prompt.say(
        "Answer for the computers the shortcut will collect from. Enter ? for an explanation, or q to cancel.",
        WHITE,
    )?;
    let mut choices = wizard::shortcut_choices(prompt, rules)?;
    let destination = ask_destination(prompt, choices.memory)?;
    match destination {
        Destination::Vhdx(_) | Destination::E01(_) => wizard::ask_image_zip(prompt, &mut choices)?,
        Destination::Zip(_) => wizard::ask_zip_recipient(prompt, &mut choices)?,
        _ => {}
    }
    let allow_same_volume = match &destination {
        // TEMP is offered only after the operator explicitly accepts the risk.
        Destination::Sftp {
            staging_dir: None, ..
        } => true,
        Destination::Sftp { .. } => prompt.yes(
            "Allow staging on a volume being collected",
            false,
            help::STAGING_VOLUME,
        )?,
        _ => prompt.yes(
            "Allow output on a volume being collected",
            false,
            help::SAME_VOLUME,
        )?,
    };
    choices.low_priority = wizard::ask_low_priority(prompt)?;
    let threads = ask_threads(prompt, choices.low_priority)?;
    // As in the collection wizard, after the workers. SFTP keeps its names.
    let local = !matches!(destination, Destination::Sftp { .. });
    wizard::ask_case(prompt, &mut choices.case, local)?;
    let run_as_admin = prompt.yes("Run as administrator", true, help::RUN_AS)?;
    let settings = Settings {
        choices,
        destination,
        allow_same_volume,
        threads,
    };
    let args = collect_arguments(rules, &settings)?;
    check(&args)?;
    let executable = ask_executable(prompt)?;
    let line = command_line(&args);
    prompt.say("Shortcut command:", GREEN)?;
    prompt.say(&format!("{} {line}", quote(&executable)), WHITE)?;
    if !prompt.yes("Create shortcut", true, help::CREATE)? {
        prompt.say("No shortcut was created.", ORANGE)?;
        return Ok(0);
    }
    let description = format!(
        "Kumade {} collection (created by custom-collector)",
        env!("CARGO_PKG_VERSION")
    );
    let link = shell_link(&executable, &line, &description, run_as_admin)?;
    let path = match &options.output {
        Some(path) => path.clone(),
        None => PathBuf::from(prompt.text(
            "Save shortcut as",
            Some(&default_shortcut_path().display().to_string()),
            help::SAVE_AS,
        )?),
    };
    save_link(prompt, &path, &link)?;
    prompt.say(&format!("Shortcut saved: {}", path.display()), GREEN)?;
    prompt.say(
        "Keep the shortcut read-only so Windows cannot save a machine-specific path.",
        WHITE,
    )?;
    let folder = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !folder.join(&executable).is_file() {
        prompt.say(
            &format!(
                "Copy {executable} into {} before you use the shortcut.",
                folder.display()
            ),
            ORANGE,
        )?;
    }
    if settings.choices.memory {
        prompt.say(
            r"RAM capture also needs the DumpIt toolkit in tools\DumpIt beside the program.",
            WHITE,
        )?;
    }
    let elevate = if run_as_admin {
        "Open the shortcut on the computer to collect from and allow the administrator prompt."
    } else {
        "On the computer to collect from, right-click the shortcut and choose Run as administrator."
    };
    prompt.say(elevate, WHITE)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting_round_trips_through_the_windows_rules() {
        assert_eq!(quote("collect"), "collect");
        assert_eq!(quote(""), "\"\"");
        assert_eq!(quote(r"E:\My Evidence"), r#""E:\My Evidence""#);
        assert_eq!(quote(r"E:\My Evidence\"), r#""E:\My Evidence\\""#);
        assert_eq!(quote(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(quote(r"\\server\share"), r"\\server\share");
    }

    #[test]
    fn windows_paths_must_be_absolute() {
        for path in [
            r"E:\Evidence",
            "e:/Evidence",
            r"\\server\share",
            r"\\server\share\x",
        ] {
            assert!(is_absolute_windows_path(path), "{path}");
        }
        for path in [
            "Evidence",
            r".\Evidence",
            r"\Evidence",
            "E:",
            r"\\server",
            r"\\server\",
            "E:\\a\"b",
            r"\\.\pipe\name",
            r"E:\CON\folder",
            r"E:\Folder\..\Other",
            r"E:\Folder\bad*name",
            r"E:\file:stream",
        ] {
            assert!(!is_absolute_windows_path(path), "{path}");
        }
    }

    #[test]
    fn executable_names_are_plain_exe_files() {
        assert!(is_valid_executable("kumade.exe"));
        let name = format!("kumade-{}-win-x64.EXE", env!("CARGO_PKG_VERSION"));
        assert!(is_valid_executable(&name));
        assert!(help::EXECUTABLE.contains(&name.to_ascii_lowercase()));
        assert!(is_valid_executable(&format!("{}.exe", "a".repeat(251))));
        assert!(!is_valid_executable(&format!("{}.exe", "a".repeat(252))));
        assert!(is_valid_executable("console.exe"));
        assert!(is_valid_executable("COM10.exe"));
        for name in [
            ".exe",
            "kumade",
            r"tools\kumade.exe",
            "kumade.exe ",
            "クマデ.exe",
            "NUL.exe",
            "pRn.EXE",
            "con .exe",
            "Com1.test.exe",
            "LPT9.exe",
            "aux.exe",
            "conout$.exe",
        ] {
            assert!(!is_valid_executable(name), "{name}");
        }
    }

    fn rules() -> Rules {
        Rules::load(crate::catalog::DEFAULT_CATALOG).unwrap()
    }

    fn settings(rules: &Rules, destination: Destination) -> Settings {
        let mut prompt = Prompt::new(std::io::Cursor::new(b"\n".repeat(80)), Vec::new());
        Settings {
            choices: wizard::shortcut_choices(&mut prompt, rules).unwrap(),
            destination,
            allow_same_volume: false,
            threads: None,
        }
    }

    #[test]
    fn default_answers_need_no_collection_flags() {
        let rules = rules();
        let args = collect_arguments(&rules, &settings(&rules, Destination::Zip(None))).unwrap();
        assert_eq!(args, ["collect", "--no-wizard", "--pause-on-exit", "--zip"]);
    }

    #[test]
    fn a_low_priority_shortcut_keeps_its_progress_window() {
        let rules = rules();
        let mut s = settings(&rules, Destination::Zip(None));
        let mut output = Vec::new();
        let mut prompt = Prompt::new(std::io::Cursor::new(b"y\n3\n1\n"), &mut output);
        s.choices.low_priority = wizard::ask_low_priority(&mut prompt).unwrap();
        s.threads = ask_threads(&mut prompt, s.choices.low_priority).unwrap();
        let args = collect_arguments(&rules, &s).unwrap();
        assert!(args.iter().any(|arg| arg == "--low-priority"));
        assert!(args.iter().any(|arg| arg == "--pause-on-exit"));
        assert!(!args.iter().any(|arg| arg == "--background"));
        assert!(args.windows(2).any(|w| w == ["--threads", "1"]));
    }

    #[test]
    fn case_answers_become_single_arguments_before_the_destination() {
        let rules = rules();
        let mut s = settings(&rules, Destination::Zip(Some(r"E:\Evidence".into())));
        let mut output = Vec::new();
        // The note with % is refused and asked again. The naming question follows the notes.
        let answers =
            "y\nIR-042\nA. \"Sam\" Sato\n-before restart\n50% full\nC:\\Users\\ \"x\" \\\n\ny\n";
        let mut prompt = Prompt::new(std::io::Cursor::new(answers), &mut output).for_shortcut();
        wizard::ask_case(&mut prompt, &mut s.choices.case, true).unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains(wizard::SHORTCUT_PERCENT), "{text}");
        let args = collect_arguments(&rules, &s).unwrap();
        let expected = [
            "--case=IR-042",
            r#"--examiner=A. "Sam" Sato"#,
            "--note=-before restart",
            r#"--note=C:\Users\ "x" \"#,
            "--case-in-name",
            "--zip",
            r"E:\Evidence",
        ]
        .map(String::from);
        assert!(args.ends_with(&expected), "{args:?}");
        assert!(command_line(&args).contains(r#" "--examiner=A. \"Sam\" Sato" "#));
        assert!(command_line(&args).contains(r#" "--note=C:\Users\ \"x\" \\" "#));
    }

    #[test]
    fn shortcut_case_details_keep_sftp_names_and_refuse_percent() {
        let rules = rules();
        let mut output = Vec::new();
        let mut prompt =
            Prompt::new(std::io::Cursor::new("y\nIR-042\n\n\n"), &mut output).for_shortcut();
        let mut case = crate::case_metadata::CaseOptions::default();
        wizard::ask_case(&mut prompt, &mut case, false).unwrap();
        assert_eq!(case.metadata.case_id.as_deref(), Some("IR-042"));
        assert!(!case.case_in_name);
        assert!(
            !String::from_utf8(output)
                .unwrap()
                .contains("generated names")
        );

        let mut s = settings(&rules, Destination::Zip(None));
        s.choices.case.metadata.notes = vec!["%USERNAME%".into()];
        let error = collect_arguments(&rules, &s).unwrap_err().to_string();
        assert!(error.contains("cannot store %"), "{error}");
        s.choices.case.metadata.notes = vec!["line\nbreak".into()];
        assert!(collect_arguments(&rules, &s).is_err());
        s.choices.case.metadata.notes.clear();
        s.choices.case.case_in_name = true;
        assert!(collect_arguments(&rules, &s).is_err());
        s.choices.case.metadata.case_id = Some("IR-042".into());
        s.destination = Destination::Sftp {
            host: "receiver".into(),
            user: "upload".into(),
            host_key: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            port: None,
            directory: None,
            staging_dir: Some(r"E:\Staging".into()),
        };
        let error = collect_arguments(&rules, &s).unwrap_err().to_string();
        assert!(error.contains("SFTP keeps its collection names"), "{error}");
    }

    #[test]
    fn ai_shortcuts_reproduce_only_the_products_selected() {
        let rules = rules();
        let mut s = settings(&rules, Destination::Zip(None));
        s.choices
            .artifacts
            .extend(crate::catalog::AI_FAMILIES.map(str::to_string));
        s.choices.artifacts.push(wizard::DPAPI.into());
        let args = collect_arguments(&rules, &s).unwrap();
        assert!(args.iter().any(|a| a == "--ai"));
        assert!(args.iter().any(|a| a == "--dpapi"));
        assert!(!args.iter().any(|a| a == "--artifact"));
        s.choices.artifacts.retain(|id| id != "windows.ai.recall");
        let args = collect_arguments(&rules, &s).unwrap();
        assert!(!args.iter().any(|a| a == "--ai" || a == "windows.ai.recall"));
        assert!(
            args.windows(2)
                .any(|w| w == ["--artifact", "windows.ai.codex"])
        );
    }

    #[test]
    fn shortcuts_preserve_independent_app_groups_and_exact_product_lists() {
        let rules = rules();
        let mut s = settings(&rules, Destination::Zip(None));
        for (group, option) in [
            ("windows.apps", "--apps"),
            ("windows.app-content", "--app-content"),
            ("windows.comms", "--comms"),
            ("windows.comms-content", "--comms-content"),
            ("windows.browser-activity", "--browser-activity"),
            ("windows.browser-content", "--browser-content"),
            ("windows.browser-profiles", "--browser-profiles"),
            ("windows.server-logs", "--server-logs"),
            ("windows.server-content", "--server-content"),
            ("windows.software", "--software"),
            ("windows.software-content", "--software-content"),
            ("windows.appx-packages", "--appx-packages"),
            ("windows.storage", "--storage"),
            ("windows.storage-content", "--storage-content"),
            ("windows.wsl", "--wsl"),
            ("windows.vss-store-files", "--vss-store-files"),
            ("windows.security-logs", "--security-logs"),
            ("windows.security-content", "--security-content"),
            ("windows.network-logs", "--network-logs"),
            ("windows.network-profiles", "--network-profiles"),
            ("windows.print-jobs", "--print-jobs"),
            ("windows.mobile-backups", "--mobile-backups"),
            ("windows.remote-logs", "--remote-logs"),
            ("windows.remote-profiles", "--remote-profiles"),
            ("windows.remote-content", "--remote-content"),
            ("windows.remote-binaries", "--remote-binaries"),
            ("windows.system-logs", "--system-logs"),
            ("windows.system-traces", "--system-traces"),
            ("windows.wer-content", "--wer-content"),
            ("windows.account-logs", "--account-logs"),
            ("windows.account-profiles", "--account-profiles"),
            ("windows.account-history", "--account-history"),
            ("windows.startup-files", "--startup-files"),
            ("windows.startup-binaries", "--startup-binaries"),
            ("windows.driver-files", "--driver-files"),
            ("windows.wmi-backups", "--wmi-backups"),
            ("windows.file-activity", "--file-activity"),
            ("windows.transfer-history", "--transfer-history"),
            ("windows.file-content", "--file-content"),
            ("windows.sync-content", "--sync-content"),
            ("windows.execution-traces", "--execution-traces"),
            ("windows.command-history", "--command-history"),
            ("windows.command-output", "--command-output"),
            ("windows.clipboard", "--clipboard"),
        ] {
            s.choices
                .artifacts
                .extend(rules.expand_selection(&[group.into()]));
            let args = collect_arguments(&rules, &s).unwrap();
            assert!(args.iter().any(|arg| arg == option));
            assert!(!args.iter().any(|arg| arg == "--artifact"));
            if group == "windows.apps" {
                assert!(!args.iter().any(|arg| arg == "--app-content"));
            }
            if group == "windows.security-logs" {
                assert!(!args.iter().any(|arg| arg == "--security-content"));
            }
            if group == "windows.server-logs" {
                assert!(!args.iter().any(|arg| arg == "--server-content"));
            }
            if group == "windows.software" {
                assert!(
                    !args.iter().any(|arg| matches!(
                        arg.as_str(),
                        "--software-content" | "--appx-packages"
                    ))
                );
            }
            if group == "windows.software-content" {
                assert!(!args.iter().any(|arg| arg == "--appx-packages"));
            }
            if group == "windows.comms" {
                assert!(!args.iter().any(|arg| arg == "--comms-content"));
            }
        }
        s.choices.artifacts =
            rules.expand_selection(&["windows.apps".into(), "windows.app-content.vlc".into()]);
        let args = collect_arguments(&rules, &s).unwrap();
        let selected = args
            .windows(2)
            .filter(|w| w[0] == "--artifact")
            .map(|w| w[1].clone())
            .collect::<Vec<_>>();
        assert_eq!(selected, ["windows.apps", "windows.app-content.vlc"]);
        assert_eq!(rules.expand_selection(&selected), s.choices.artifacts);
        assert!(
            !args
                .iter()
                .any(|arg| arg == "--app-content" || arg == "--apps")
        );
        s.choices.artifacts = vec!["windows.apps.teracopy".into(), "windows.comms.teams".into()];
        let args = collect_arguments(&rules, &s).unwrap();
        assert!(
            args.windows(2)
                .any(|w| w == ["--artifact", "windows.comms.teams"])
        );
        assert!(!args.iter().any(|arg| arg.starts_with("--comms")));
        assert!(
            args.windows(2)
                .any(|w| w == ["--artifact", "windows.apps.teracopy"])
        );
        assert!(
            !args
                .iter()
                .any(|arg| arg == "--app-content" || arg == "--apps")
        );
    }

    #[test]
    fn encrypted_shortcut_carries_the_validated_public_key_and_never_a_file_reference() {
        let rules = rules();
        let mut s = settings(&rules, Destination::Zip(None));
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("analyst public.txt");
        let key = age::pq::Identity::generate().to_public().to_string();
        std::fs::write(&path, &key).unwrap();
        // An invalid answer prompts again. Only a valid public key can succeed.
        let answers = format!("y\ninvalid-key\n{}\n", path.display());
        let mut prompt = Prompt::new(std::io::Cursor::new(answers), Vec::new());
        wizard::ask_zip_recipient(&mut prompt, &mut s.choices).unwrap();
        drop(temp);
        // Supplying an explicit key skips the question entirely.
        wizard::ask_zip_recipient(&mut prompt, &mut s.choices).unwrap();
        let args = collect_arguments(&rules, &s).unwrap();
        assert_eq!(
            args,
            [
                "collect",
                "--no-wizard",
                "--pause-on-exit",
                "--zip-recipient",
                &key,
                "--zip"
            ]
        );
        s.destination = Destination::Vhdx(None);
        assert!(collect_arguments(&rules, &s).is_err());
    }

    #[test]
    fn shortcut_packages_images_only_on_request_and_embeds_the_recipient() {
        let rules = rules();
        let key = age::pq::Identity::generate().to_public().to_string();
        for (destination, flag) in [
            (Destination::Vhdx(None), "--vhdx"),
            (Destination::E01(None), "--e01"),
        ] {
            let mut s = settings(&rules, destination);
            for (input, enabled, encrypted) in [
                ("\n".to_owned(), false, false),
                ("y\nn\n".to_owned(), true, false),
                (format!("y\ny\n{key}\n"), true, true),
            ] {
                s.choices.zip_image = false;
                let mut prompt = Prompt::new(std::io::Cursor::new(input), Vec::new());
                wizard::ask_image_zip(&mut prompt, &mut s.choices).unwrap();
                let args = collect_arguments(&rules, &s).unwrap();
                assert_eq!(args.last().unwrap(), flag);
                assert_eq!(args.iter().any(|s| s == "--zip"), enabled);
                assert_eq!(args.iter().any(|s| s == "--zip-recipient"), encrypted);
                assert_eq!(args.contains(&key), encrypted);
            }
            // A preset recipient selects encryption even if the application
            // didn't set the separate ZIP toggle. No downgrade prompt.
            s.choices.zip_image = false;
            let mut prompt = Prompt::new(std::io::empty(), Vec::new());
            wizard::ask_image_zip(&mut prompt, &mut s.choices).unwrap();
            let args = collect_arguments(&rules, &s).unwrap();
            assert!(args.contains(&key));
            assert!(args.iter().any(|s| s == "--zip"));
        }
    }

    #[test]
    fn shortcut_preserves_separate_yara_bundles() {
        let rules = rules();
        let mut s = settings(&rules, Destination::Zip(None));
        s.choices.yara = true;
        s.choices.file_yara = true;
        s.choices.yara_ruleset = crate::yara_scan::RuleSet::Core;
        s.choices.file_ruleset = crate::yara_scan::RuleSet::Extended;
        let args = collect_arguments(&rules, &s).unwrap();
        assert!(args.windows(2).any(|w| w == ["--scan-processes", "core"]));
        assert!(args.windows(2).any(|w| w == ["--scan-files", "extended"]));
        assert!(!args.iter().any(|v| v == "--yara-ruleset"));
    }

    #[test]
    fn answers_become_flags_and_the_destination_comes_last() {
        let rules = rules();
        let mut s = settings(&rules, Destination::Vhdx(Some(r"E:\My Evidence".into())));
        let c = &mut s.choices;
        c.memory = true;
        c.memory_compress = true;
        c.live_info = false;
        c.vss = true;
        c.vss_snapshots = Some(crate::vss_history::Selection::All);
        c.yara = true;
        c.yara_ruleset = crate::yara_scan::RuleSet::Full;
        c.entropy = true;
        c.unsigned_pe = true;
        c.persistence = false;
        c.artifacts.retain(|id| id != "windows.hibernation");
        s.threads = Some(2);
        s.allow_same_volume = true;
        let args = collect_arguments(&rules, &s).unwrap();
        for expected in [
            &["--memory", "--memory-compress"][..],
            &[
                "--no-live-info",
                "--create-vss-snapshot",
                "--vss-snapshots",
                "all",
            ],
            &[
                "--no-hibernation",
                "--scan-processes",
                "--yara-ruleset",
                "full",
            ],
            &[
                "--high-entropy",
                "--unsigned-pe",
                "--no-persistence-files",
                "--threads",
                "2",
            ],
            &["--allow-same-volume-output", "--vhdx", r"E:\My Evidence"],
        ] {
            assert!(
                args.windows(expected.len()).any(|w| w == expected),
                "{expected:?} in {args:?}"
            );
        }
        assert!(!args.iter().any(|a| a == "--artifact"));
        assert_eq!(args.last().unwrap(), r"E:\My Evidence");
        assert!(command_line(&args).ends_with(r#"--vhdx "E:\My Evidence""#));
    }

    #[test]
    fn full_thunderbird_profiles_require_an_explicit_shortcut_selection() {
        let rules = rules();
        let mut s = settings(&rules, Destination::Zip(None));
        assert!(
            !s.choices
                .artifacts
                .iter()
                .any(|id| id == wizard::THUNDERBIRD)
        );
        s.choices.artifacts.push(wizard::THUNDERBIRD.into());
        let args = collect_arguments(&rules, &s).unwrap();
        for id in ["windows.outlook", wizard::THUNDERBIRD] {
            assert!(args.windows(2).any(|w| w == ["--artifact", id]));
        }
        assert!(!args.iter().any(|a| a == "--dpapi" || a == "--comms"));
    }

    #[test]
    fn a_narrower_selection_lists_every_family_including_disk_memory() {
        let rules = rules();
        let mut s = settings(&rules, Destination::Directory(r"\\server\share".into()));
        s.choices.artifacts = vec!["windows.prefetch".into(), "windows.swapfile".into()];
        let args = collect_arguments(&rules, &s).unwrap();
        let tail: Vec<&str> = args[3..].iter().map(String::as_str).collect();
        assert_eq!(
            tail,
            [
                "--artifact",
                "windows.prefetch",
                "--artifact",
                "windows.swapfile",
                "--no-hibernation",
                "--no-crash-dump",
                "--no-minidumps",
                "--output",
                r"\\server\share"
            ]
        );
        // DPAPI is off by default. With every default family, --dpapi adds it.
        let mut s = settings(&rules, Destination::E01(None));
        assert!(!s.choices.artifacts.iter().any(|id| id == wizard::DPAPI));
        s.choices.artifacts.push(wizard::DPAPI.into());
        let args = collect_arguments(&rules, &s).unwrap();
        assert!(args.iter().any(|a| a == "--dpapi"));
        assert!(!args.iter().any(|a| a == "--artifact"));
        // A narrower selection spells out every family, DPAPI included.
        s.choices.artifacts = vec!["windows.prefetch".into(), wizard::DPAPI.into()];
        let args = collect_arguments(&rules, &s).unwrap();
        assert!(args.windows(2).any(|w| w == ["--artifact", wizard::DPAPI]));
        assert!(!args.iter().any(|a| a == "--dpapi"));
        s.choices.artifacts.clear();
        assert!(collect_arguments(&rules, &s).is_err());
    }

    #[test]
    fn sftp_keeps_only_the_options_that_differ_from_the_defaults() {
        let rules = rules();
        let sftp = |port, directory| Destination::Sftp {
            host: "receiver.example".into(),
            user: "upload".into(),
            host_key: "SHA256:abc".into(),
            port,
            directory,
            staging_dir: Some(r"E:\Staging".into()),
        };
        let args = collect_arguments(&rules, &settings(&rules, sftp(None, None))).unwrap();
        assert!(
            args.windows(2)
                .any(|w| w == ["--sftp-staging-dir", r"E:\Staging"])
        );
        assert!(!args.iter().any(|a| matches!(
            a.as_str(),
            "--memory-staging-dir" | "--allow-same-volume-output"
        )));
        assert!(args.ends_with(&[
            "--sftp".into(),
            "receiver.example".into(),
            "--sftp-user".into(),
            "upload".into(),
            "--sftp-host-key".into(),
            "SHA256:abc".into()
        ]));
        let args = collect_arguments(
            &rules,
            &settings(&rules, sftp(Some(2222), Some("/evidence".into()))),
        )
        .unwrap();
        assert!(args.ends_with(&[
            "--sftp-port".into(),
            "2222".into(),
            "--sftp-directory".into(),
            "/evidence".into()
        ]));
    }

    #[test]
    fn image_destinations_reprompt_for_a_local_drive_but_zip_and_directory_allow_shares() {
        let rules = rules();
        let unc = r"\\server\share\evidence";
        for option in [2, 3] {
            let answers = format!("{option}\n?\n{unc}\nE:\\Local folder\n");
            let mut text = Vec::new();
            let mut p = Prompt::new(std::io::Cursor::new(answers), &mut text);
            let dest = ask_destination(&mut p, false).unwrap();
            let args = collect_arguments(&rules, &settings(&rules, dest)).unwrap();
            assert_eq!(args.last().unwrap(), r"E:\Local folder");
            assert!(
                String::from_utf8(text)
                    .unwrap()
                    .contains("Use ZIP or Directory")
            );
        }
        for dest in [
            Destination::Vhdx(Some(unc.into())),
            Destination::E01(Some(unc.into())),
        ] {
            assert!(collect_arguments(&rules, &settings(&rules, dest)).is_err());
        }
        for option in [1, 4] {
            let mut p = Prompt::new(
                std::io::Cursor::new(format!("{option}\n{unc}\n")),
                Vec::new(),
            );
            let dest = ask_destination(&mut p, false).unwrap();
            let args = collect_arguments(&rules, &settings(&rules, dest)).unwrap();
            assert_eq!(args.last().unwrap(), unc);
        }
    }

    #[test]
    fn sftp_staging_requires_a_drive_for_ram_and_consent_for_temp() {
        let rules = rules();
        let server = format!(
            "5\nreceiver.example\nupload\nSHA256:{}\n\n\n",
            "A".repeat(43)
        );
        for (ram, answers) in [(false, "\n\n"), (true, "\nWindows TEMP\n")] {
            let mut p = Prompt::new(
                std::io::Cursor::new(format!(
                    "{server}?\n{answers}\\\\server\\share\nE:\\Local stage\n"
                )),
                Vec::new(),
            );
            let mut s = settings(&rules, ask_destination(&mut p, ram).unwrap());
            s.choices.memory = ram;
            let args = collect_arguments(&rules, &s).unwrap();
            assert!(
                args.windows(2)
                    .any(|w| w == ["--sftp-staging-dir", r"E:\Local stage"])
            );
            assert_eq!(
                args.windows(2)
                    .any(|w| w == ["--memory-staging-dir", r"E:\Local stage"]),
                ram
            );
            assert!(!args.contains(&"--allow-same-volume-output".into()));
        }
        let mut p = Prompt::new(std::io::Cursor::new(format!("{server}\ny\n")), Vec::new());
        let mut s = settings(&rules, ask_destination(&mut p, false).unwrap());
        assert!(collect_arguments(&rules, &s).is_err());
        s.allow_same_volume = true;
        let args = collect_arguments(&rules, &s).unwrap();
        assert!(args.contains(&"--allow-same-volume-output".into()));
        assert!(!args.contains(&"--sftp-staging-dir".into()));
        s.choices.memory = true;
        assert!(collect_arguments(&rules, &s).is_err());
    }

    #[test]
    fn read_only_shortcuts_can_be_replaced_after_confirmation() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("改訂 Run.lnk");
        let mut p = Prompt::new(std::io::Cursor::new(b"n\ny\n"), Vec::new());
        save_link(&mut p, &path, b"first").unwrap();
        assert!(path.metadata().unwrap().permissions().readonly());
        let other = temp.path().join("archive.lnk");
        std::fs::hard_link(&path, &other).unwrap();
        assert!(save_link(&mut p, &path, b"second").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        save_link(&mut p, &path, b"second").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        assert!(path.metadata().unwrap().permissions().readonly());
        assert_eq!(std::fs::read(&other).unwrap(), b"first");
        assert!(other.metadata().unwrap().permissions().readonly());
        assert_eq!(temp.path().read_dir().unwrap().count(), 2);
    }

    #[test]
    fn a_file_that_appears_while_saving_is_not_overwritten() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("Run.lnk");
        std::fs::write(&path, b"other file").unwrap();
        assert!(publish_link(temp.path(), &path, b"shortcut", None).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"other file");
        assert_eq!(temp.path().read_dir().unwrap().count(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn blocked_replacement_leaves_the_previous_shortcut_intact() {
        use std::os::windows::fs::OpenOptionsExt;
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("Run.lnk");
        let mut p = Prompt::new(std::io::Cursor::new(b"y\n"), Vec::new());
        save_link(&mut p, &path, b"first").unwrap();
        let locked = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        assert!(save_link(&mut p, &path, b"second").is_err());
        drop(locked);
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        assert!(path.metadata().unwrap().permissions().readonly());
        assert_eq!(temp.path().read_dir().unwrap().count(), 1);
    }

    #[test]
    fn shortcut_cannot_replace_a_directory() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("directory.lnk");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("existing"), b"keep").unwrap();
        let mut p = Prompt::new(std::io::Cursor::new(b"y\n"), Vec::new());
        assert!(save_link(&mut p, &path, b"link").is_err());
        assert_eq!(std::fs::read(path.join("existing")).unwrap(), b"keep");
        assert_eq!(temp.path().read_dir().unwrap().count(), 1);
    }

    #[test]
    fn replacing_a_shortcut_never_writes_through_a_link() {
        use std::fs;
        let temp = tempfile::tempdir().unwrap();
        let original = temp.path().join("unrelated.txt");
        fs::write(&original, b"preserve").unwrap();
        let path = temp.path().join("Run.lnk");
        fs::hard_link(&original, &path).unwrap();
        let mut p = Prompt::new(std::io::Cursor::new(b"y\ny\n"), Vec::new());
        save_link(&mut p, &path, b"new link").unwrap();
        assert_eq!(fs::read(&original).unwrap(), b"preserve");
        assert_eq!(fs::read(&path).unwrap(), b"new link");
        #[cfg(unix)]
        {
            let symlink = temp.path().join("Other.lnk");
            std::os::unix::fs::symlink(&original, &symlink).unwrap();
            save_link(&mut p, &symlink, b"new link").unwrap();
            assert!(!symlink.is_symlink());
            assert_eq!(fs::read(&original).unwrap(), b"preserve");
            assert_eq!(fs::read(&symlink).unwrap(), b"new link");
        }
    }

    #[test]
    fn text_and_number_prompts_explain_default_and_validate() {
        let mut output = Vec::new();
        let mut p = Prompt::new(
            std::io::Cursor::new(b"?\n\n?\n\nvalue\n?\n0\n7\n"),
            &mut output,
        );
        assert_eq!(
            p.text("Name", Some("default"), "Name help").unwrap(),
            "default"
        );
        assert_eq!(p.text("Required", None, "Required help").unwrap(), "value");
        assert_eq!(p.number("Count", 3, 9, "Count help").unwrap(), 7);
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("Name [default, ?]: "));
        assert!(text.contains("Required [?]: "));
        assert!(text.contains("Count [3, ?]: "));
        for help in ["  Name help", "  Required help", "  Count help"] {
            assert!(text.contains(help), "{help}");
        }
        assert!(text.contains("Enter a value, ? for an explanation, or q to cancel."));
        assert!(text.contains("Enter a number from 1 through 9, or ? for an explanation."));
    }

    fn string_at(bytes: &[u8], at: &mut usize) -> String {
        let count = usize::from(u16::from_le_bytes([bytes[*at], bytes[*at + 1]]));
        let units: Vec<u16> = bytes[*at + 2..*at + 2 + count * 2]
            .chunks(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        *at += 2 + count * 2;
        String::from_utf16(&units).unwrap()
    }

    #[test]
    fn shell_link_has_an_id_list_a_relative_path_and_no_link_info() {
        let link = shell_link(
            "kumade.exe",
            "collect --no-wizard --zip",
            "Kumade test",
            true,
        )
        .unwrap();
        assert_eq!(&link[..4], &[0x4c, 0, 0, 0]);
        assert_eq!(&link[4..20], &LINK_CLSID);
        let flags = u32::from_le_bytes(link[20..24].try_into().unwrap());
        assert_eq!(
            flags,
            HAS_LINK_TARGET_ID_LIST
                | HAS_NAME
                | HAS_RELATIVE_PATH
                | HAS_ARGUMENTS
                | IS_UNICODE
                | FORCE_NO_LINK_INFO
                | FORCE_NO_LINK_TRACK
                | DISABLE_LINK_PATH_TRACKING
                | RUN_AS_USER
        );
        assert_eq!(flags & 0x2, 0, "no LinkInfo");
        let list = usize::from(u16::from_le_bytes([link[76], link[77]]));
        let items = &link[78..78 + list];
        assert!(items.windows(18).any(|w| w == MY_COMPUTER));
        assert!(items.windows(4).any(|w| w == b"C:\\\0"));
        let start = items
            .windows(PLACEHOLDER_PREFIX.len())
            .position(|s| s == PLACEHOLDER_PREFIX.as_bytes())
            .unwrap()
            + PLACEHOLDER_PREFIX.len();
        let id = std::str::from_utf8(&items[start..start + 32]).unwrap();
        assert_eq!(uuid::Uuid::parse_str(id).unwrap().get_version_num(), 4);
        let another = shell_link(
            "kumade.exe",
            "collect --no-wizard --zip",
            "Kumade test",
            true,
        )
        .unwrap();
        assert_ne!(items, &another[78..78 + list]);
        assert!(items.windows(11).any(|w| w == b"kumade.exe\0"));
        assert_eq!(&items[list - 2..], &[0, 0]);
        let mut at = 78 + list;
        assert_eq!(string_at(&link, &mut at), "Kumade test");
        assert_eq!(string_at(&link, &mut at), ".\\kumade.exe");
        assert_eq!(string_at(&link, &mut at), "collect --no-wizard --zip");
        assert_eq!(&link[at..], &[0, 0, 0, 0]);
        let plain = shell_link("kumade.exe", "x", "y", false).unwrap();
        assert_eq!(
            u32::from_le_bytes(plain[20..24].try_into().unwrap()) & RUN_AS_USER,
            0
        );
        assert!(shell_link("kumade.exe", &"a".repeat(MAX_ARGUMENTS + 1), "", false).is_err());
        assert!(shell_link("kumade", "", "", false).is_err());
    }
}
