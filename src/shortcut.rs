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

//! `create-shortcut`: ask the collection wizard's questions and save a Windows shortcut (.lnk)
//! that runs the same collection without questions, from the folder that holds kumade.exe.

use crate::{
    catalog::Rules,
    ui::{GREEN, ORANGE, WHITE},
    wizard::{self, Choices, Prompt},
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::HashSet,
    fs,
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
2 VHDX: an NTFS virtual disk that keeps NTFS streams and metadata (--vhdx)
3 E01: compressed, segmented evidence files with the same NTFS layout (--e01)
4 Directory: plain files in a folder you name (--output)
5 SFTP: stream to an SFTP receiver; Kumade asks for the password when it runs (--sftp)
S3 is not offered because it needs temporary AWS credentials in environment variables.";
    pub const RESULTS_FOLDER: &str =
        "Press Enter to save in the Kumade-Results folder beside kumade.exe, for example
on the drive you run it from. Or enter an absolute Windows path such as E:\\Evidence
or \\\\server\\share\\Evidence. A relative path is not accepted: an elevated program
starts in C:\\Windows\\System32, on the volume being collected.";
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
    pub const SAME_VOLUME: &str =
        "Kumade refuses to write to a volume it is collecting from, because new files can
overwrite deleted evidence. Answer Yes only if the results must go on such a volume,
for example when kumade.exe runs from C:. This adds --allow-same-volume-output.";
    pub const WORKERS: &str =
        "How many files Kumade copies at the same time (1-128). Press Enter for automatic:
the number of logical CPUs of the computer that runs the shortcut, up to 4.";
    pub const RUN_AS: &str =
        "Mark the shortcut so Windows asks for administrator rights (UAC) when it is
opened. Live collection, RAM capture, VSS and raw NTFS reads need an elevated
process. With No, right-click the shortcut and choose Run as administrator.";
    pub const EXECUTABLE: &str =
        "The file name of the Kumade program in the same folder as the shortcut, for example
kumade.exe or kumade-1.1.0-win-x64.exe. Use the Windows build that matches the
computers you will collect from (x64, x86 or ARM64).";
    pub const CREATE: &str =
        "Write a Windows shortcut (.lnk) that runs the command above. Keep it in the same
folder as the Kumade program: it starts the program beside itself, even after the
folder is copied to another drive or computer. Only the command is stored, never a
password.";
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
    let extra = selected
        .iter()
        .any(|id| !defaults.iter().any(|default| default == id));
    if everything_else && !extra {
        for (family, opt_out) in DISK_MEMORY {
            if defaults.iter().any(|id| id == family) && !selected.contains(family) {
                flag(&[opt_out]);
            }
        }
    } else {
        // An explicit selection names every family, the disk-memory ones included.
        for artifact in &rules.catalog.artifacts {
            if selected.contains(artifact.id.as_str()) {
                flag(&["--artifact", &artifact.id]);
            }
        }
    }
    if choices.yara {
        flag(&["--scan-processes"]);
    }
    if choices.file_yara {
        flag(&["--scan-files"]);
    }
    if choices.yara || choices.file_yara {
        flag(&["--yara-ruleset", choices.yara_ruleset.name()]);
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
    if let Some(threads) = settings.threads {
        flag(&["--threads", &threads.to_string()]);
    }
    if settings.allow_same_volume {
        flag(&["--allow-same-volume-output"]);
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
                flag(&[folder]);
            }
        }
        Destination::Directory(folder) => flag(&["--output", folder]),
        Destination::Sftp {
            host,
            user,
            host_key,
            port,
            directory,
        } => {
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

/// A drive path such as E:\Evidence or a UNC path such as \\server\share.
pub fn is_absolute_windows_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    let drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/');
    let unc = path
        .strip_prefix(r"\\")
        .and_then(|rest| rest.split_once('\\'))
        .is_some_and(|(server, share)| {
            !server.is_empty() && !share.split('\\').next().unwrap_or_default().is_empty()
        });
    (drive || unc) && !path.chars().any(|c| c.is_control() || c == '"')
}

const LINK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];
const HAS_LINK_TARGET_ID_LIST: u32 = 0x1;
const HAS_NAME: u32 = 0x4;
const HAS_RELATIVE_PATH: u32 = 0x8;
const HAS_ARGUMENTS: u32 = 0x20;
const IS_UNICODE: u32 = 0x80;
const RUN_AS_USER: u32 = 0x2000;
const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x20;
const SW_SHOWNORMAL: u32 = 1;
/// The shell item for This PC (My Computer).
const MY_COMPUTER: [u8; 18] = [
    0x1f, 0x50, 0xe0, 0x4f, 0xd0, 0x20, 0xea, 0x3a, 0x69, 0x10, 0xa2, 0xd8, 0x08, 0x00, 0x2b, 0x30,
    0x30, 0x9d,
];
/// The ID list names `C:\KumadeShortcutTarget\<program>`, a path that is never there, and no
/// LinkInfo. Windows then finds the program through the relative path beside the shortcut,
/// wherever the folder is, and updates the link. A LinkInfo for a missing folder on an existing
/// drive stops that search, and a link without an ID list does not start at all.
const PLACEHOLDER_FOLDER: &str = "KumadeShortcutTarget";
/// CreateProcess accepts 32,767 characters, including the program path.
const MAX_ARGUMENTS: usize = 30_000;

pub fn is_valid_executable(name: &str) -> bool {
    name.len() > 4
        && name
            .get(name.len() - 4..)
            .is_some_and(|ext| ext.eq_ignore_ascii_case(".exe"))
        && name.chars().all(|c| {
            c.is_ascii()
                && !c.is_ascii_control()
                && !matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
        && !name.starts_with(' ')
        && !name.ends_with(' ')
}

fn shell_item(out: &mut Vec<u8>, data: &[u8]) {
    out.extend(u16::try_from(data.len() + 2).unwrap().to_le_bytes());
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
    let mut flags =
        HAS_LINK_TARGET_ID_LIST | HAS_NAME | HAS_RELATIVE_PATH | HAS_ARGUMENTS | IS_UNICODE;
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
    shell_item(&mut items, &file_item(PLACEHOLDER_FOLDER, true));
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

fn ask_folder<R: BufRead, W: Write>(
    prompt: &mut Prompt<R, W>,
    beside: bool,
) -> Result<Option<String>> {
    loop {
        let answer = if beside {
            prompt.text("Results folder", Some(BESIDE), help::RESULTS_FOLDER)?
        } else {
            prompt.text("Output folder", None, help::OUTPUT_FOLDER)?
        };
        if beside && answer == BESIDE {
            return Ok(None);
        }
        if is_absolute_windows_path(&answer) {
            return Ok(Some(answer));
        }
        prompt.error(
            r"Enter an absolute Windows path such as E:\Evidence or \\server\share\Evidence.",
        )?;
    }
}

fn ask_sftp<R: BufRead, W: Write>(prompt: &mut Prompt<R, W>) -> Result<Destination> {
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
                });
            }
            Err(error) => prompt.error(&format!("{error:#}. Enter the SFTP details again."))?,
        }
    }
}

fn ask_destination<R: BufRead, W: Write>(prompt: &mut Prompt<R, W>) -> Result<Destination> {
    Ok(
        match prompt.number(
            "Output (1 ZIP, 2 VHDX, 3 E01, 4 Directory, 5 SFTP)",
            1,
            5,
            help::OUTPUT,
        )? {
            1 => Destination::Zip(ask_folder(prompt, true)?),
            2 => Destination::Vhdx(ask_folder(prompt, true)?),
            3 => Destination::E01(ask_folder(prompt, true)?),
            4 => Destination::Directory(ask_folder(prompt, false)?.context("Missing folder")?),
            _ => ask_sftp(prompt)?,
        },
    )
}

fn ask_threads<R: BufRead, W: Write>(prompt: &mut Prompt<R, W>) -> Result<Option<usize>> {
    loop {
        let answer = prompt.text("Acquisition workers", Some("automatic"), help::WORKERS)?;
        if answer == "automatic" {
            return Ok(None);
        }
        match answer.parse::<usize>() {
            Ok(n) if (1..=128).contains(&n) => return Ok(Some(n)),
            _ => {
                prompt.error("Enter a number from 1 through 128, or press Enter for automatic.")?
            }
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
        prompt.error("Enter a file name that ends in .exe, without a folder.")?;
    }
}

fn default_shortcut_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf))
        .unwrap_or_default()
        .join("Kumade-Collect.lnk")
}

/// Ask the wizard's questions, then the shortcut's, and save the .lnk file. `check` parses the
/// collect arguments the same way the command line does.
pub fn run<R: BufRead, W: Write>(
    prompt: &mut Prompt<R, W>,
    options: &Options,
    rules: &Rules,
    check: impl Fn(&[String]) -> Result<()>,
) -> Result<u8> {
    prompt.say("\nShortcut wizard:", GREEN)?;
    prompt.say(
        "Answer for the computers the shortcut will collect from. Enter ? for an explanation, or q to cancel.",
        WHITE,
    )?;
    let choices = wizard::shortcut_choices(prompt, rules)?;
    let destination = ask_destination(prompt)?;
    let allow_same_volume = !matches!(destination, Destination::Sftp { .. })
        && prompt.yes(
            "Allow output on a volume being collected",
            false,
            help::SAME_VOLUME,
        )?;
    let threads = ask_threads(prompt)?;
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
        "Kumade {} collection (created by create-shortcut)",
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
    ensure!(
        path.extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("lnk")),
        "The shortcut file name must end in .lnk"
    );
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
    {
        Ok(mut file) => file.write_all(&link)?,
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            ensure!(
                prompt.yes(&format!("Replace {}", path.display()), false, help::REPLACE)?,
                wizard::Cancelled::SHORTCUT
            );
            fs::write(&path, &link)?;
        }
        Err(error) => {
            return Err(error).with_context(|| format!("Cannot create {}", path.display()));
        }
    }
    prompt.say(&format!("Shortcut saved: {}", path.display()), GREEN)?;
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
        ] {
            assert!(!is_absolute_windows_path(path), "{path}");
        }
    }

    #[test]
    fn executable_names_are_plain_exe_files() {
        assert!(is_valid_executable("kumade.exe"));
        assert!(is_valid_executable("kumade-1.1.0-win-x64.EXE"));
        for name in [
            ".exe",
            "kumade",
            r"tools\kumade.exe",
            "kumade.exe ",
            "クマデ.exe",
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
                "--output",
                r"\\server\share"
            ]
        );
        // A family outside the default selection also needs the explicit list.
        let mut s = settings(&rules, Destination::E01(None));
        let extra = rules
            .catalog
            .artifacts
            .iter()
            .map(|a| a.id.clone())
            .find(|id| !wizard::default_artifacts(&rules, &[]).contains(id));
        if let Some(extra) = extra {
            s.choices.artifacts.push(extra.clone());
            let args = collect_arguments(&rules, &s).unwrap();
            assert!(args.windows(2).any(|w| w == ["--artifact", extra.as_str()]));
        }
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
        };
        let args = collect_arguments(&rules, &settings(&rules, sftp(None, None))).unwrap();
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
                | RUN_AS_USER
        );
        assert_eq!(flags & 0x2, 0, "no LinkInfo");
        let list = usize::from(u16::from_le_bytes([link[76], link[77]]));
        let items = &link[78..78 + list];
        assert!(items.windows(18).any(|w| w == MY_COMPUTER));
        assert!(items.windows(4).any(|w| w == b"C:\\\0"));
        assert!(items.windows(21).any(|w| w == b"KumadeShortcutTarget\0"));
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
