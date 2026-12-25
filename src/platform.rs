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

//! Windows-specific handles stay behind a small, compile-checked boundary.
#[cfg(any(windows, test))]
use crate::model::Issue;
use crate::model::{Source, SourceDiscovery};
use anyhow::{Result, bail};
use std::{
    fs::{File, OpenOptions},
    path::Path,
};

/// Resolve existing paths, including Windows volumes without a DOS drive name.
pub fn canonicalize(path: &Path) -> std::io::Result<std::path::PathBuf> {
    #[cfg(windows)]
    {
        windows::canonicalize_with(path, |path| std::fs::canonicalize(path))
    }
    #[cfg(not(windows))]
    {
        path.canonicalize()
    }
}

#[cfg(any(windows, test))]
fn record_source(report: &mut SourceDiscovery, id: String, path: &Path, result: Result<Source>) {
    match result {
        Ok(source) => report.sources.push(source),
        Err(error) => report.issues.push(Issue {
            source_id: id,
            path: path.display().to_string(),
            status: "Failed".into(),
            reason: format!("Volume could not be prepared: {error:#}"),
        }),
    }
}

/// Resolve a path's actual local volume, following mount points and path aliases.
#[cfg(windows)]
pub(crate) fn volume_identity(path: &Path) -> Result<Option<String>> {
    windows::volume_for_path(path)
}

/// Bind a live file handle to its original volume and exact relative path
/// before using file extents as offsets on a separately opened device.
#[cfg(windows)]
pub(crate) fn checked_file_volume(file: &File, root: &Path, relative: &Path) -> Result<String> {
    use windows_sys::Win32::Storage::FileSystem::VOLUME_NAME_GUID;
    let volume =
        volume_identity(root)?.ok_or_else(|| anyhow::anyhow!("Expected a local volume"))?;
    let actual = windows::final_path(file, VOLUME_NAME_GUID)?;
    if !actual
        .as_os_str()
        .eq_ignore_ascii_case(Path::new(&volume).join(relative).as_os_str())
    {
        bail!("Opened file does not match the planned volume and path");
    }
    Ok(volume)
}

/// A shortcut can move after creation, and a drive letter can be mapped to
/// a share. Check on the collecting machine before staging volatile evidence.
#[cfg(windows)]
pub fn check_image_output(path: &Path) -> Result<()> {
    if volume_identity(path)?.is_none() {
        bail!(
            "VHDX and E01 require a local drive. Choose a local output folder or use ZIP or directory output for a network share."
        );
    }
    Ok(())
}

#[cfg(any(windows, test))]
enum VolumeLocation {
    Local(String),
    Share {
        host: String,
        share: String,
        loopback: bool,
    },
}

#[cfg(any(windows, test))]
struct OutputVolumeId {
    location: VolumeLocation,
    serial: Option<u64>,
    // GetFileInformationByHandle has its own 32-bit serial. Never truncate a
    // FILE_ID_INFO serial to compare a newer filesystem with an older redirector.
    legacy_serial: Option<u32>,
}

#[cfg(any(windows, test))]
impl OutputVolumeId {
    fn matches(&self, other: &Self) -> Result<bool> {
        use VolumeLocation::{Local, Share};
        use anyhow::Context;
        // Volume serials identify volumes within one computer. Cloned
        // volumes on independent servers can legitimately return the same serial.
        let serials_match = self
            .serial
            .zip(other.serial)
            .map(|(a, b)| a == b)
            .or_else(|| {
                self.legacy_serial
                    .zip(other.legacy_serial)
                    .map(|(a, b)| a == b)
            });
        Ok(match (&self.location, &other.location) {
            (Local(a), Local(b)) => a.eq_ignore_ascii_case(b),
            (Local(_), Share { loopback, .. }) | (Share { loopback, .. }, Local(_)) => {
                // A local SMB share with no comparable ID is not proof of a
                // separate disk. Stop before writing to a possible source.
                *loopback && serials_match.context(
                    "Cannot verify that the local SMB share is on a separate volume. Use a drive path or a different destination."
                )?
            }
            (
                Share {
                    host: a,
                    share: x,
                    loopback: l,
                },
                Share {
                    host: b,
                    share: y,
                    loopback: r,
                },
            ) => (a == b || (*l && *r)) && serials_match.unwrap_or(x == y),
        })
    }
}

/// Identify the selected source that shares a filesystem with the destination. Resolve future destinations
/// through their existing ancestor so an unsuccessful check creates no files.
pub fn source_on_output_volume<'a>(
    output: &Path,
    sources: &'a [Source],
) -> Result<Option<&'a Source>> {
    use anyhow::Context;
    let mut existing = output;
    while !existing.try_exists()? {
        existing = existing
            .parent()
            .context("Output path has no existing ancestor")?;
    }
    #[cfg(unix)]
    let identify = |path: &Path| -> Result<u64> {
        use std::os::unix::fs::MetadataExt;
        Ok(path.metadata()?.dev())
    };
    #[cfg(windows)]
    let identify = windows::output_volume_id;
    let destination = identify(existing)
        .with_context(|| format!("Cannot identify the volume for output {}", output.display()))?;
    for source in sources.iter().filter(|source| source.image.is_none()) {
        let root = source.live_root();
        let origin = identify(root)
            .with_context(|| format!("Cannot identify source volume {}", root.display()))?;
        #[cfg(unix)]
        let same = origin == destination;
        #[cfg(windows)]
        let same = origin.matches(&destination).with_context(|| {
            format!(
                "Cannot compare source {} with output {}",
                root.display(),
                output.display()
            )
        })?;
        if same {
            return Ok(Some(source));
        }
    }
    Ok(None)
}

/// `IsWow64Process2` reports IMAGE_FILE_MACHINE_UNKNOWN for the process machine of an
/// x64 build running under the x64 emulation of Windows on ARM64, not only for native
/// processes, so the native machine must match the build architecture as well.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn native_machine_matches(
    process_machine: u16,
    native_machine: u16,
    build_machine: u16,
) -> bool {
    process_machine == 0 && native_machine == build_machine
}

/// Map the answers of `IsWow64Process` and `GetNativeSystemInfo` onto the machine codes
/// that `IsWow64Process2` returns. Before Windows 10 1511, WOW64 always ran 32-bit x86
/// code on a 64-bit processor and Windows had no x64 emulation.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn legacy_machines(wow64: bool, processor_architecture: u16) -> (u16, u16) {
    let native = match processor_architecture {
        0 => 0x014c,  // PROCESSOR_ARCHITECTURE_INTEL
        5 => 0x01c4,  // PROCESSOR_ARCHITECTURE_ARM
        9 => 0x8664,  // PROCESSOR_ARCHITECTURE_AMD64
        12 => 0xaa64, // PROCESSOR_ARCHITECTURE_ARM64
        _ => 0,
    };
    (if wow64 { 0x014c } else { 0 }, native)
}

/// Return the process and native machine codes of the current process, as
/// `IsWow64Process2` reports them. That function only exists on Windows 10 1511 and
/// later, so it is looked up at run time. Older Windows, which the legacy builds
/// support, falls back to `IsWow64Process` and `GetNativeSystemInfo`.
#[cfg(windows)]
pub fn process_machines() -> std::io::Result<(u16, u16)> {
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    type IsWow64Process2 = unsafe extern "system" fn(HANDLE, *mut u16, *mut u16) -> i32;
    let name: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
    // SAFETY: NUL-terminated UTF-16 module name; kernel32 stays loaded for the process lifetime.
    let module = unsafe { GetModuleHandleW(name.as_ptr()) };
    if module.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: valid module handle and a NUL-terminated ANSI export name.
    let Some(export) = (unsafe { GetProcAddress(module, c"IsWow64Process2".as_ptr().cast()) })
    else {
        return legacy_process_machines();
    };
    // SAFETY: the kernel32 export has the documented IsWow64Process2 signature.
    let function = unsafe {
        std::mem::transmute::<unsafe extern "system" fn() -> isize, IsWow64Process2>(export)
    };
    let (mut process, mut native) = (0u16, 0u16);
    // SAFETY: current process pseudo-handle and two initialized writable u16 values.
    if unsafe { function(GetCurrentProcess(), &mut process, &mut native) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((process, native))
}

/// The answer for [`process_machines`] on Windows before 10 1511.
#[cfg(windows)]
pub(crate) fn legacy_process_machines() -> std::io::Result<(u16, u16)> {
    use windows_sys::Win32::System::SystemInformation::{GetNativeSystemInfo, SYSTEM_INFO};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, IsWow64Process};
    let mut wow64 = 0;
    // SAFETY: current process pseudo-handle and an initialized writable BOOL.
    if unsafe { IsWow64Process(GetCurrentProcess(), &mut wow64) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut info = SYSTEM_INFO::default();
    // SAFETY: writable SYSTEM_INFO; the function has no failure mode.
    unsafe { GetNativeSystemInfo(&mut info) };
    // SAFETY: every SYSTEM_INFO union variant starts with wProcessorArchitecture.
    let architecture = unsafe { info.Anonymous.Anonymous.wProcessorArchitecture };
    Ok(legacy_machines(wow64 != 0, architecture))
}

#[cfg(any(windows, test))]
fn native_package(machine: u16, legacy: bool) -> &'static str {
    match machine {
        0xaa64 => "win-aarch64",
        0x8664 if legacy => "win-x64-legacy",
        0x8664 => "win-x64",
        0x014c if legacy => "win-x86-legacy",
        0x014c => "win-x86",
        _ => "native",
    }
}

/// A successful x86 directory listing can silently describe SysWOW64 instead of
/// System32. Warn before discovery, even if every file we do see can be read.
#[cfg(any(all(windows, target_arch = "x86"), test))]
fn redirected_sources_warning(process: u16, native: u16, legacy: bool) -> Option<String> {
    if process != 0x014c || !matches!(native, 0x8664 | 0xaa64) {
        return None;
    }
    let package = native_package(native, legacy);
    Some(format!(
        "WOW64 can hide System32 evidence including event logs, registry hives and scheduled tasks. Use the {package} build on this computer."
    ))
}

#[cfg(all(windows, target_arch = "x86"))]
pub(crate) fn live_coverage_warning() -> Option<String> {
    let (process, native) = process_machines().ok()?;
    redirected_sources_warning(process, native, cfg!(target_vendor = "win7"))
}

/// Refuse WOW64 and ARM64 x64 emulation for features that must run as a native process:
/// VSS requesters are unsupported there and an emulated scanner cannot see native address
/// space. The message names the Kumade build to use on this Windows.
#[cfg(windows)]
pub fn require_native_build(feature: &str) -> Result<()> {
    let (process, native) = process_machines()
        .map_err(|e| anyhow::anyhow!("Cannot determine the native Windows architecture: {e}"))?;
    let build = match std::env::consts::ARCH {
        "aarch64" => 0xaa64,
        "x86_64" => 0x8664,
        "x86" => 0x014c,
        _ => bail!("{feature}: unsupported build architecture"),
    };
    anyhow::ensure!(
        native_machine_matches(process, native, build),
        "{feature} requires a native-architecture build running without WOW64 or emulation; use Kumade's {} build on this Windows",
        native_package(native, cfg!(target_vendor = "win7"))
    );
    Ok(())
}

pub fn computer_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "UnknownComputer".into())
}

pub fn is_remote_windows_path(text: &str) -> bool {
    let value = text.replace('/', "\\").to_ascii_uppercase();
    value.starts_with("\\\\?\\UNC\\")
        || value.starts_with("\\??\\UNC\\")
        || (value.starts_with("\\\\") && !value.starts_with("\\\\?\\"))
}

/// Protect a newly created evidence root, without modifying any source ACL.
pub fn protect_output_root(root: &Path) -> Result<&'static str> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
        Ok("OwnerOnly")
    }
    #[cfg(windows)]
    {
        // Only the owner, Administrators and SYSTEM inherit access to the evidence.
        if windows::set_output_acl(root, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)")? {
            Ok("OwnerAdministratorsSystem")
        } else {
            Ok("FilesystemHasNoPersistentACLs")
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = root;
        bail!("Output permission hardening is unsupported on this platform")
    }
}

/// An elevated collector can create a file owned by Administrators. The
/// owner's ACE then does not let the same user's ordinary browser read it.
/// Give only the collector account an additional, non-inheriting read ACE.
#[cfg(windows)]
pub(crate) fn protect_html_report(report: &Path) -> Result<()> {
    let sid = windows::process_user_sid()?;
    let acl = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)(A;;FR;;;{sid})");
    windows::set_output_acl(report, &acl)?;
    Ok(())
}

pub fn enable_sparse_output(file: &File) -> bool {
    #[cfg(unix)]
    {
        let _ = file;
        true
    }
    #[cfg(windows)]
    {
        use std::{os::windows::io::AsRawHandle, ptr};
        use windows_sys::Win32::System::{IO::DeviceIoControl, Ioctl::FSCTL_SET_SPARSE};
        let mut bytes = 0;
        // SAFETY: the file is an owned writable output; this FSCTL requires no input.
        unsafe {
            DeviceIoControl(
                file.as_raw_handle(),
                FSCTL_SET_SPARSE,
                ptr::null(),
                0,
                ptr::null_mut(),
                0,
                &mut bytes,
                ptr::null_mut(),
            ) != 0
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        false
    }
}

pub fn open_source(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::*;
        options
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
    }
    Ok(options.open(path)?)
}

/// A metadata-only handle can still be available when a service denies
/// shared data reads. Never follow a replacement reparse point.
#[cfg(windows)]
pub(crate) fn open_source_attributes(path: &Path, root: &Path) -> Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::*;
    let input = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    validate_open_file(&input, root)?;
    Ok(input)
}

pub(crate) fn is_reparse_point(metadata: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        let _ = metadata;
        false
    }
}

pub fn is_reparse_directory(path: &Path) -> bool {
    #[cfg(windows)]
    {
        path.symlink_metadata().is_ok_and(|m| is_reparse_point(&m))
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

/// A handle's opened name can substitute for a normalized name only when
/// the entire immutable shadow volume is in scope. Never use a drive path,
/// a different shadow device or an unnormalized subdirectory as the boundary.
#[cfg(any(windows, test))]
fn matches_shadow_device(root: &str, opened_nt: &str, require_root: bool) -> bool {
    let root = root.trim_end_matches('\\');
    if crate::vss::snapshot_device_root(Path::new(root)).is_err() {
        return false;
    }
    let device = &root[r"\\?\GLOBALROOT".len()..];
    let Some(prefix) = opened_nt.get(..device.len()) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case(device) {
        return false;
    }
    let suffix = &opened_nt[device.len()..];
    if require_root {
        return matches!(suffix, "" | "\\");
    }
    suffix.strip_prefix('\\').is_some_and(|tail| {
        !tail.contains('/') && tail.split('\\').all(|c| !matches!(c, "" | "." | ".."))
    })
}

/// Check the object actually opened, rather than trusting its earlier pathname.
pub fn validate_open_file(file: &File, root: &Path) -> Result<()> {
    validate_open_path(file, root)?;
    #[cfg(windows)]
    {
        if is_reparse_point(&file.metadata()?) {
            bail!("Reparse-point payload is not acquired through native reads");
        }
    }
    Ok(())
}

pub(crate) fn validate_open_path(file: &File, root: &Path) -> Result<()> {
    if !file.metadata()?.is_file() {
        bail!("Source is not a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        #[cfg(target_os = "linux")]
        {
            let actual = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
            if !actual.starts_with(root) {
                bail!("Opened source escaped its planned root");
            }
        }
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::ffi::OsStringExt;
            // F_GETPATH resolves the opened descriptor, including any parent
            // symlink swap that occurred after directory enumeration.
            let mut path = vec![0_u8; libc::PATH_MAX as usize];
            // SAFETY: F_GETPATH writes at most PATH_MAX bytes to this owned buffer.
            let code = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETPATH, path.as_mut_ptr()) };
            if code == -1 {
                bail!(
                    "Cannot verify final source path: {}",
                    std::io::Error::last_os_error()
                );
            }
            let end = path
                .iter()
                .position(|b| *b == 0)
                .ok_or_else(|| anyhow::anyhow!("Unterminated final source path"))?;
            path.truncate(end);
            let actual = std::path::PathBuf::from(std::ffi::OsString::from_vec(path));
            if !actual.starts_with(root) {
                bail!("Opened source escaped its planned root");
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (file.as_raw_fd(), root);
            bail!("Handle-based source-path validation is unavailable on this platform");
        }
    }
    #[cfg(windows)]
    {
        let root = root
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("Unsupported source-root name"))?;
        // Compare paths in the same volume namespace. DOS-name lookup fails
        // for an accessible recovery/EFI volume that has no drive letter.
        let actual = if windows::is_shadow_path(root) {
            windows::shadow_handle_path(file, root, false)?
        } else {
            let flags = if root.to_ascii_lowercase().starts_with("\\\\?\\volume{") {
                windows_sys::Win32::Storage::FileSystem::VOLUME_NAME_GUID
            } else {
                windows_sys::Win32::Storage::FileSystem::VOLUME_NAME_DOS
            };
            windows::final_path(file, flags)?
        };
        let actual = actual
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("Unsupported final source name"))?;
        let root = root.trim_end_matches('\\');
        // Ignore ASCII drive/path casing, but require a full component boundary.
        if actual.len() <= root.len()
            || !actual
                .get(..root.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(root))
            || actual.as_bytes().get(root.len()) != Some(&b'\\')
        {
            bail!("Opened source escaped its planned root");
        }
    }
    Ok(())
}

pub(crate) fn is_app_exec_link(path: &Path, metadata: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        is_reparse_point(metadata)
            && open_source(path).is_ok_and(|file| crate::app_exec_link::has_tag(&file))
    }
    #[cfg(not(windows))]
    {
        let _ = (path, metadata);
        false
    }
}

/// Default live discovery skips recovery partitions and secondary output volumes.
pub fn live_sources(destination: Option<&Path>) -> Result<SourceDiscovery> {
    discover_live_sources(destination.as_slice(), false)
}

#[cfg(not(windows))]
pub fn discover_live_sources(
    _outputs: &[&Path],
    _include_recovery: bool,
) -> Result<SourceDiscovery> {
    bail!(
        "Live acquisition requires Windows. Use --source <WINDOWS-VOLUME-DIRECTORY> or --image <FILE> for offline collection."
    )
}

/// `outputs` are the local paths this run writes to. A secondary volume holding one
/// is left out of scope; the running Windows volume is always kept.
#[cfg(windows)]
pub fn discover_live_sources(outputs: &[&Path], include_recovery: bool) -> Result<SourceDiscovery> {
    #[cfg(target_arch = "x86")]
    if let Some(message) = live_coverage_warning() {
        crate::ui::diagnostic_field("Coverage warning", &message);
    }
    windows::live_sources(outputs, include_recovery)
}

#[cfg(windows)]
pub(crate) const BACKUP_PRIVILEGE: &str = "SeBackupPrivilege";
#[cfg(windows)]
pub(crate) const METADATA_PRIVILEGES: &[&str] = &[
    BACKUP_PRIVILEGE,
    "SeRestorePrivilege",
    "SeSecurityPrivilege",
    "SeManageVolumePrivilege",
];

#[cfg(windows)]
pub use windows::exclude_staging_from_live_sources;

/// A registry value's type and stored bytes, an absent value, or its individual read error.
pub(crate) type RegistryValueRead = Result<Option<(u32, Vec<u8>)>>;

#[cfg(windows)]
pub(crate) use windows::{check_privileges, local_machine_values, system_windows_directory};

#[cfg(not(windows))]
pub fn enable_backup_privilege() -> Result<()> {
    bail!("Windows privileges are not available")
}
#[cfg(windows)]
pub fn enable_backup_privilege() -> Result<()> {
    windows::enable_backup_privilege()
}

#[cfg(windows)]
mod windows {
    use super::*;
    use anyhow::{Context, ensure};
    use std::{
        mem::size_of,
        os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
        path::PathBuf,
        ptr,
    };
    use windows_sys::Win32::{
        Foundation::*,
        Security::*,
        Storage::FileSystem::*,
        System::{
            Registry::*,
            Threading::*,
            WindowsProgramming::{DRIVE_FIXED, DRIVE_REMOTE},
        },
    };

    pub(super) fn final_path(file: &File, flags: u32) -> std::io::Result<std::path::PathBuf> {
        use std::os::windows::{ffi::OsStringExt, io::AsRawHandle};
        let mut buffer = vec![0u16; 32768];
        // SAFETY: file owns a live handle and the buffer has the advertised capacity.
        let length = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                flags,
            )
        };
        if length == 0 {
            return Err(std::io::Error::last_os_error());
        }
        if length as usize >= buffer.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Final path exceeds the Windows path limit",
            ));
        }
        Ok(std::ffi::OsString::from_wide(&buffer[..length as usize]).into())
    }

    /// A VSS snapshot path: `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN\...`.
    pub(super) fn is_shadow_path(text: &str) -> bool {
        text.to_ascii_lowercase()
            .starts_with("\\\\?\\globalroot\\device\\harddiskvolumeshadowcopy")
    }

    pub(super) fn shadow_handle_path(
        file: &File,
        root: &str,
        require_root: bool,
    ) -> std::io::Result<PathBuf> {
        let actual = match final_path(file, VOLUME_NAME_NT) {
            // Windows 7 can open a snapshot yet reject normalization with
            // ERROR_INVALID_PARAMETER. Still query the same handle, never the
            // caller's path or a live volume. Fail closed on any ambiguity.
            Err(error)
                if cfg!(target_vendor = "win7")
                    && error.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) =>
            {
                let opened = final_path(file, VOLUME_NAME_NT | FILE_NAME_OPENED)?;
                if !opened
                    .to_str()
                    .is_some_and(|nt| matches_shadow_device(root, nt, require_root))
                {
                    return Err(error);
                }
                opened
            }
            other => other?,
        };
        let mut name = std::ffi::OsString::from(r"\\?\GLOBALROOT");
        name.push(actual);
        Ok(PathBuf::from(name))
    }

    /// Opening with zero desired access resolves identity without reading payloads.
    /// Follow the explicitly supplied root, just as canonicalize normally does.
    fn identity_handle(path: &Path) -> std::io::Result<File> {
        use std::os::windows::fs::OpenOptionsExt;
        OpenOptions::new()
            .access_mode(0)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
    }

    pub(super) fn canonicalize_with(
        path: &Path,
        normal: impl FnOnce(&Path) -> std::io::Result<std::path::PathBuf>,
    ) -> std::io::Result<std::path::PathBuf> {
        // A snapshot root has neither a DOS name nor a volume GUID, so both of
        // those lookups fail. Resolve it in the NT namespace and keep the
        // GLOBALROOT prefix that planned snapshot paths carry.
        if let Some(root) = path.to_str().filter(|s| is_shadow_path(s)) {
            return shadow_handle_path(&identity_handle(path)?, root, true);
        }
        match normal(path) {
            Ok(path) => Ok(path),
            Err(error) if error.raw_os_error() == Some(ERROR_PATH_NOT_FOUND as i32) => {
                let file = identity_handle(path)?;
                final_path(&file, VOLUME_NAME_GUID)
            }
            Err(error) => Err(error),
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }

    fn process_token(access: TOKEN_ACCESS_MASK) -> Result<OwnedHandle> {
        let mut token = ptr::null_mut();
        // SAFETY: the current process handle is valid and the output is writable.
        if unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut token) } == 0 {
            return Err(std::io::Error::last_os_error()).context("Cannot open process token");
        }
        // SAFETY: a successful OpenProcessToken returns an owned handle.
        Ok(unsafe { OwnedHandle::from_raw_handle(token) })
    }

    pub(super) fn process_user_sid() -> Result<String> {
        use std::ffi::CStr;
        use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidA;

        // TokenUser contains a pointer into the same buffer. Keep the
        // TOKEN_USER header aligned and the SID storage alive during conversion.
        #[repr(C)]
        struct UserInfo {
            user: TOKEN_USER,
            sid: [u8; SECURITY_MAX_SID_SIZE as usize],
        }
        let token = process_token(TOKEN_QUERY)?;
        let mut info = UserInfo {
            user: TOKEN_USER::default(),
            sid: [0; SECURITY_MAX_SID_SIZE as usize],
        };
        let mut returned = 0;
        // SAFETY: the handle allows queries and info is writable for the passed size.
        if unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                (&raw mut info).cast(),
                size_of::<UserInfo>() as u32,
                &mut returned,
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error())
                .context("Cannot identify the collector account");
        }
        let mut raw = ptr::null_mut();
        // SAFETY: TokenUser supplied this SID and the output pointer is writable.
        if unsafe { ConvertSidToStringSidA(info.user.User.Sid, &mut raw) } == 0 {
            return Err(std::io::Error::last_os_error())
                .context("Cannot convert the collector SID");
        }
        // SAFETY: the API returns a NUL-terminated ASCII SID allocated by LocalAlloc.
        let sid = unsafe { CStr::from_ptr(raw.cast()) }.to_owned();
        // SAFETY: sid owns a separate copy; release the API allocation once.
        unsafe { LocalFree(raw.cast()) };
        Ok(sid.into_string()?)
    }

    /// False means the destination file system has no persistent ACLs.
    pub(super) fn set_output_acl(root: &Path, acl: &str) -> Result<bool> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
        let path: Vec<u16> = root.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut volume = vec![0u16; 32768];
        let mut flags = 0;
        // SAFETY: path is NUL-terminated and volume is a sized writable buffer.
        if unsafe { GetVolumePathNameW(path.as_ptr(), volume.as_mut_ptr(), volume.len() as u32) }
            == 0
        {
            bail!(
                "Cannot inspect destination volume: {}",
                std::io::Error::last_os_error()
            );
        }
        // SAFETY: volume is an API-supplied terminated path; optional outputs are null.
        if unsafe {
            GetVolumeInformationW(
                volume.as_ptr(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut flags,
                ptr::null_mut(),
                0,
            )
        } == 0
        {
            bail!("Cannot inspect destination ACL capability");
        }
        if flags & 0x8 == 0 {
            return Ok(false);
        }
        let sddl = wide(acl);
        let mut descriptor = ptr::null_mut();
        // SAFETY: descriptor is initialized by the conversion API; SDDL is terminated.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut descriptor,
                ptr::null_mut(),
            )
        } == 0
        {
            bail!("Cannot build output ACL");
        }
        // SAFETY: descriptor is live and the path names the newly created output file or directory.
        let result = unsafe {
            SetFileSecurityW(
                path.as_ptr(),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                descriptor,
            )
        };
        let error = std::io::Error::last_os_error();
        // SAFETY: the SDDL API allocated this buffer with LocalAlloc; it is no longer used.
        unsafe {
            LocalFree(descriptor);
        }
        if result == 0 {
            return Err(error.into());
        }
        Ok(true)
    }

    fn is_elevated(token: &OwnedHandle) -> Result<bool> {
        let mut elevation = TOKEN_ELEVATION::default();
        let mut returned = 0;
        // SAFETY: the token is open for queries and the output matches TokenElevation.
        if unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenElevation,
                (&raw mut elevation).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut returned,
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error()).context("Cannot inspect elevation");
        }
        Ok(elevation.TokenIsElevated != 0)
    }

    fn enable_privilege_on(token: &OwnedHandle, name: &str) -> Result<bool> {
        let mut luid = LUID::default();
        // SAFETY: the privilege name is NUL-terminated and the LUID is writable.
        if unsafe { LookupPrivilegeValueW(ptr::null(), wide(name).as_ptr(), &mut luid) } == 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("Cannot resolve {name}"));
        }
        let state = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        // SAFETY: the token allows adjustment, the state holds one initialized entry,
        // and no previous-state output is requested.
        unsafe {
            SetLastError(0);
            if AdjustTokenPrivileges(
                token.as_raw_handle(),
                0,
                &state,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
            ) == 0
            {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("Cannot enable {name}"));
            }
            Ok(GetLastError() != ERROR_NOT_ALL_ASSIGNED)
        }
    }

    /// Return the first unmet prerequisite, or an error if the token cannot be inspected.
    pub(crate) fn check_privileges(
        names: &[&str],
        require_elevation: bool,
    ) -> Result<Option<String>> {
        let token = process_token(TOKEN_QUERY | TOKEN_DUPLICATE)?;
        let elevated = is_elevated(&token)?;
        if require_elevation && !elevated {
            return Ok(Some("run as administrator".into()));
        }

        // Exercise the same privilege check as collection on a disposable token.
        let mut copy = ptr::null_mut();
        // SAFETY: the source permits duplication and the output is writable. The
        // duplicate uses default security attributes and is never impersonated.
        if unsafe {
            DuplicateTokenEx(
                token.as_raw_handle(),
                TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,
                ptr::null(),
                SecurityIdentification,
                TokenImpersonation,
                &mut copy,
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error()).context("Cannot check token privileges");
        }
        // SAFETY: DuplicateTokenEx succeeded and transferred ownership of the new handle.
        let copy = unsafe { OwnedHandle::from_raw_handle(copy) };
        for &name in names {
            if !enable_privilege_on(&copy, name)? {
                return Ok(Some(if elevated {
                    format!("{name} is missing")
                } else {
                    "run as administrator".into()
                }));
            }
        }
        Ok(None)
    }

    pub fn enable_backup_privilege() -> Result<()> {
        let token = process_token(TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES)?;
        ensure!(
            is_elevated(&token)?,
            "Full live collection needs an elevated local administrator; run as administrator or select an offline --source"
        );
        ensure!(
            enable_privilege_on(&token, BACKUP_PRIVILEGE)?,
            "Token does not hold SeBackupPrivilege"
        );
        Ok(())
    }

    fn profile_paths() -> Result<Vec<std::path::PathBuf>> {
        // RegGetValueW expands REG_EXPAND_SZ to REG_SZ before checking the
        // requested type. Windows 7 rejects RRF_RT_REG_EXPAND_SZ with automatic
        // expansion (ERROR_INVALID_PARAMETER), even on the size query.
        let profile_flags = RRF_RT_REG_SZ;
        let mut key = ptr::null_mut();
        let path = wide("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList");
        // SAFETY: static root, valid path and output key.
        let code =
            unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_READ, &mut key) };
        ensure!(
            code == 0,
            "Cannot enumerate ProfileList: Windows error {code}"
        );
        let result = (|| {
            let mut paths = Vec::new();
            for index in 0.. {
                let mut name = vec![0u16; 512];
                let mut length = name.len() as u32;
                // SAFETY: registry key is open and the buffer capacity matches length.
                let code = unsafe {
                    RegEnumKeyExW(
                        key,
                        index,
                        name.as_mut_ptr(),
                        &mut length,
                        ptr::null(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                    )
                };
                if code == ERROR_NO_MORE_ITEMS {
                    break;
                }
                ensure!(
                    code == 0,
                    "ProfileList enumeration failed: Windows error {code}"
                );
                name.truncate(length as usize);
                name.push(0);
                let mut bytes = 0;
                // SAFETY: size query with null data; the strings are NUL-terminated.
                let code = unsafe {
                    RegGetValueW(
                        key,
                        name.as_ptr(),
                        wide("ProfileImagePath").as_ptr(),
                        profile_flags,
                        ptr::null_mut(),
                        ptr::null_mut(),
                        &mut bytes,
                    )
                };
                if code == ERROR_FILE_NOT_FOUND {
                    continue;
                }
                ensure!(
                    code == 0 && bytes < 1024 * 1024,
                    "Cannot size ProfileImagePath: Windows error {code}"
                );
                let mut data = vec![0u16; (bytes as usize).div_ceil(2)];
                // SAFETY: capacity matches the queried byte count; API expands REG_EXPAND_SZ.
                let code = unsafe {
                    RegGetValueW(
                        key,
                        name.as_ptr(),
                        wide("ProfileImagePath").as_ptr(),
                        profile_flags,
                        ptr::null_mut(),
                        data.as_mut_ptr() as *mut _,
                        &mut bytes,
                    )
                };
                ensure!(
                    code == 0,
                    "Cannot read ProfileImagePath: Windows error {code}"
                );
                let length = data.iter().position(|&c| c == 0).unwrap_or(data.len());
                paths.push(std::path::PathBuf::from(String::from_utf16(
                    &data[..length],
                )?));
            }
            Ok(paths)
        })();
        // SAFETY: this function owns the open registry key.
        unsafe {
            RegCloseKey(key);
        }
        result
    }

    #[cfg(test)]
    #[test]
    fn live_profile_discovery_expands_windows_profile_paths() {
        // Read the same built-in profiles as live collection without requiring
        // elevation or creating keys. A raw %SystemRoot% path is not usable.
        let paths = profile_paths().expect("read ProfileImagePath for local profiles");
        assert!(paths.iter().any(|p| p.is_absolute()));
        for path in paths {
            let text = path.to_string_lossy().to_ascii_lowercase();
            assert!(!text.starts_with("%systemroot%") && !text.starts_with("%systemdrive%"));
        }
    }

    /// The type and stored data of each named value of a key under HKEY_LOCAL_MACHINE
    /// (`None` for a value that is not set), or `None` when the key does not exist.
    /// REG_EXPAND_SZ data is returned as stored, without expanding its variables.
    /// A failed read of one value must not discard the others.
    pub(crate) fn local_machine_values<const N: usize>(
        path: &str,
        names: [&str; N],
    ) -> Result<Option<[RegistryValueRead; N]>> {
        const MAX_DATA: u32 = 1024 * 1024;
        let mut key = ptr::null_mut();
        let wide_path = wide(path);
        // SAFETY: static root, valid NUL-terminated path and output key.
        let code = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                wide_path.as_ptr(),
                0,
                KEY_QUERY_VALUE,
                &mut key,
            )
        };
        if code == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        ensure!(code == 0, "Cannot open HKLM\\{path}: Windows error {code}");
        let read = |name: &str| -> RegistryValueRead {
            let wide_name = wide(name);
            // The value can grow between the size query and the read; ask again.
            for _ in 0..4 {
                let (mut kind, mut size) = (0, 0);
                // SAFETY: size query with null data; key and name are valid.
                let code = unsafe {
                    RegGetValueW(
                        key,
                        ptr::null(),
                        wide_name.as_ptr(),
                        RRF_RT_ANY | RRF_NOEXPAND,
                        &mut kind,
                        ptr::null_mut(),
                        &mut size,
                    )
                };
                if code == ERROR_FILE_NOT_FOUND {
                    return Ok(None);
                }
                ensure!(
                    code == 0 && size <= MAX_DATA,
                    "Cannot size HKLM\\{path}\\{name}: Windows error {code}"
                );
                let mut data = vec![0u8; size as usize];
                // SAFETY: the buffer has the byte capacity passed in size.
                let code = unsafe {
                    RegGetValueW(
                        key,
                        ptr::null(),
                        wide_name.as_ptr(),
                        RRF_RT_ANY | RRF_NOEXPAND,
                        &mut kind,
                        data.as_mut_ptr().cast(),
                        &mut size,
                    )
                };
                match code {
                    0 => {
                        data.truncate(size as usize);
                        return Ok(Some((kind, data)));
                    }
                    ERROR_MORE_DATA => continue,
                    ERROR_FILE_NOT_FOUND => return Ok(None),
                    _ => bail!("Cannot read HKLM\\{path}\\{name}: Windows error {code}"),
                }
            }
            bail!("HKLM\\{path}\\{name} kept changing while it was read")
        };
        let values = names.map(read);
        // SAFETY: this function owns the open registry key.
        unsafe {
            RegCloseKey(key);
        }
        Ok(Some(values))
    }

    pub(crate) fn system_windows_directory() -> Result<PathBuf> {
        let mut directory = vec![0u16; 32768];
        // SAFETY: writable buffer with its actual UTF-16 capacity.
        let length = unsafe {
            windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW(
                directory.as_mut_ptr(),
                directory.len() as u32,
            )
        } as usize;
        ensure!(
            length > 0 && length < directory.len(),
            "Cannot resolve the Windows directory"
        );
        Ok(PathBuf::from(String::from_utf16(&directory[..length])?))
    }

    pub(super) fn windows_volume_name() -> Result<String> {
        volume_for_path(&system_windows_directory()?)?
            .context("The running Windows volume must be local")
    }

    /// Resolve the actual volume, including junctions, mounted folders, GUID
    /// paths and differently cased drive aliases. Never compare path prefixes
    /// to decide which volume holds evidence output.
    pub(super) fn volume_for_path(path: &Path) -> Result<Option<String>> {
        use std::os::windows::ffi::OsStrExt;
        if is_remote_windows_path(&path.to_string_lossy()) {
            return Ok(None);
        }
        // Start from a verified existing ancestor: trailing output components
        // may not exist, and GetVolumePathName accepts invalid path tails.
        let absolute = if path.is_absolute() {
            path.to_owned()
        } else {
            std::env::current_dir()?.join(path)
        };
        let mut existing = absolute.as_path();
        while !existing.try_exists()? {
            existing = existing
                .parent()
                .context("Destination path has no existing ancestor")?;
        }
        let existing = crate::platform::canonicalize(existing)?;
        let input: Vec<u16> = existing.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut mount = vec![0u16; 32768];
        ensure!(
            // SAFETY: terminated existing path and owned writable buffer.
            unsafe { GetVolumePathNameW(input.as_ptr(), mount.as_mut_ptr(), mount.len() as u32) }
                != 0,
            "Cannot resolve volume mount point: {}",
            std::io::Error::last_os_error()
        );
        // A mapped network drive is remote even if its path has a DOS letter.
        // SAFETY: the mount buffer contains the terminated API result.
        if unsafe { GetDriveTypeW(mount.as_ptr()) } == DRIVE_REMOTE {
            return Ok(None);
        }
        let mut volume = vec![0u16; 1024];
        ensure!(
            // SAFETY: terminated mount point and owned writable buffer.
            unsafe {
                GetVolumeNameForVolumeMountPointW(
                    mount.as_ptr(),
                    volume.as_mut_ptr(),
                    volume.len() as u32,
                )
            } != 0,
            "Cannot resolve volume identity: {}",
            std::io::Error::last_os_error()
        );
        let end = volume
            .iter()
            .position(|&c| c == 0)
            .context("Invalid volume name")?;
        Ok(Some(String::from_utf16(&volume[..end])?))
    }

    fn network_share(path: &Path) -> Result<(String, String)> {
        use std::os::windows::ffi::OsStringExt;
        use std::path::{Component, Prefix};
        use windows_sys::Win32::NetworkManagement::WNet::WNetGetConnectionW;
        let mut canonical = crate::platform::canonicalize(path)?;
        // Some redirectors retain the mapped drive letter in the final path.
        if let Some(Component::Prefix(prefix)) = canonical.components().next()
            && let Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) = prefix.kind()
        {
            let drive = [u16::from(letter), u16::from(b':'), 0];
            let mut remote = vec![0u16; 32768];
            let mut count = remote.len() as u32;
            // SAFETY: terminated drive name and a buffer of the specified length.
            let code =
                unsafe { WNetGetConnectionW(drive.as_ptr(), remote.as_mut_ptr(), &mut count) };
            if code != NO_ERROR {
                return Err(std::io::Error::from_raw_os_error(code as i32))
                    .with_context(|| format!("Cannot identify the server for {}", path.display()));
            }
            let end = remote
                .iter()
                .position(|&c| c == 0)
                .context("Invalid network drive mapping")?;
            canonical = std::ffi::OsString::from_wide(&remote[..end]).into();
        }
        if let Some(Component::Prefix(prefix)) = canonical.components().next()
            && let Prefix::UNC(host, share) | Prefix::VerbatimUNC(host, share) = prefix.kind()
        {
            return Ok((
                host.to_string_lossy().trim_end_matches('.').to_lowercase(),
                share.to_string_lossy().to_lowercase(),
            ));
        }
        bail!(
            "Cannot identify the server and share for {}",
            path.display()
        )
    }

    fn is_loopback_share(handle: &File) -> bool {
        use windows_sys::Win32::System::WindowsProgramming::REMOTE_PROTOCOL_INFO_FLAG_LOOPBACK;
        let mut info = FILE_REMOTE_PROTOCOL_INFO::default();
        // SAFETY: live file handle and a writable buffer of the requested type and size.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle.as_raw_handle(),
                FileRemoteProtocolInfo,
                (&raw mut info).cast(),
                size_of::<FILE_REMOTE_PROTOCOL_INFO>() as u32,
            )
        };
        ok != 0 && info.Flags & REMOTE_PROTOCOL_INFO_FLAG_LOOPBACK != 0
    }

    pub(super) fn output_volume_id(path: &Path) -> Result<OutputVolumeId> {
        let handle = identity_handle(path).ok();
        let location = match volume_for_path(path)? {
            Some(guid) => VolumeLocation::Local(guid),
            None => {
                let (host, share) = network_share(path)?;
                let loopback = host == "localhost"
                    || host
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
                    || handle.as_ref().is_some_and(is_loopback_share);
                VolumeLocation::Share {
                    host,
                    share,
                    loopback,
                }
            }
        };
        let serial = handle.as_ref().and_then(|handle| {
            let mut info = FILE_ID_INFO::default();
            // SAFETY: live file handle, writable FILE_ID_INFO and its exact size.
            let ok = unsafe {
                GetFileInformationByHandleEx(
                    handle.as_raw_handle(),
                    FileIdInfo,
                    (&raw mut info).cast(),
                    size_of::<FILE_ID_INFO>() as u32,
                )
            };
            (ok != 0 && info.VolumeSerialNumber != 0).then_some(info.VolumeSerialNumber)
        });
        // Windows 7 lacks FileIdInfo, and an SMB server may only support
        // the older query even when the local drive supports both.
        let legacy_serial = handle
            .as_ref()
            .and_then(|file| crate::metadata::volume_file_reference(file).ok())
            .map(|(serial, _)| serial)
            .filter(|&serial| serial != 0);
        Ok(OutputVolumeId {
            location,
            serial,
            legacy_serial,
        })
    }

    fn is_recovery_partition(
        info: &windows_sys::Win32::System::Ioctl::PARTITION_INFORMATION_EX,
    ) -> bool {
        use windows_sys::Win32::System::Ioctl::*;
        match info.PartitionStyle {
            PARTITION_STYLE_GPT => {
                // SAFETY: PartitionStyle selects the GPT arm.
                let actual = unsafe { info.Anonymous.Gpt.PartitionType };
                let expected = PARTITION_MSFT_RECOVERY_GUID;
                (actual.data1, actual.data2, actual.data3, actual.data4)
                    == (
                        expected.data1,
                        expected.data2,
                        expected.data3,
                        expected.data4,
                    )
            }
            PARTITION_STYLE_MBR => {
                // SAFETY: PartitionStyle selects the MBR arm.
                u32::from(unsafe { info.Anonymous.Mbr.PartitionType }) == PARTITION_MSFT_RECOVERY
            }
            _ => false,
        }
    }

    #[cfg(test)]
    #[test]
    fn recovery_types_are_distinct_from_other_hidden_and_data_partitions() {
        use windows_sys::Win32::System::Ioctl::*;
        for (kind, recovery) in [
            (PARTITION_MSFT_RECOVERY_GUID, true),
            (PARTITION_SYSTEM_GUID, false),
            (PARTITION_MSFT_RESERVED_GUID, false),
            (PARTITION_BASIC_DATA_GUID, false),
        ] {
            let info = PARTITION_INFORMATION_EX {
                PartitionStyle: PARTITION_STYLE_GPT,
                Anonymous: PARTITION_INFORMATION_EX_0 {
                    Gpt: PARTITION_INFORMATION_GPT {
                        PartitionType: kind,
                        ..Default::default()
                    },
                },
                ..Default::default()
            };
            assert_eq!(is_recovery_partition(&info), recovery);
        }
        for (kind, recovery) in [(PARTITION_MSFT_RECOVERY, true), (PARTITION_IFS, false)] {
            let info = PARTITION_INFORMATION_EX {
                PartitionStyle: PARTITION_STYLE_MBR,
                Anonymous: PARTITION_INFORMATION_EX_0 {
                    Mbr: PARTITION_INFORMATION_MBR {
                        PartitionType: kind as u8,
                        ..Default::default()
                    },
                },
                ..Default::default()
            };
            assert_eq!(is_recovery_partition(&info), recovery);
        }
        assert!(!is_recovery_partition(&PARTITION_INFORMATION_EX {
            PartitionStyle: PARTITION_STYLE_RAW,
            ..Default::default()
        }));
    }

    fn known_recovery_volume(volume: &str) -> bool {
        use windows_sys::Win32::System::{IO::DeviceIoControl, Ioctl::*};

        // A volume handle (no trailing backslash) supports this read-only query.
        // Virtual volumes may have no underlying partition. Keep them in scope.
        let Ok(handle) = identity_handle(Path::new(volume.trim_end_matches('\\'))) else {
            return false;
        };
        let mut info = PARTITION_INFORMATION_EX::default();
        let bytes = size_of::<PARTITION_INFORMATION_EX>() as u32;
        let mut returned = 0;
        // SAFETY: handle is live and the output buffer and length match its Windows type.
        let ok = unsafe {
            DeviceIoControl(
                handle.as_raw_handle(),
                IOCTL_DISK_GET_PARTITION_INFO_EX,
                ptr::null(),
                0,
                (&raw mut info).cast(),
                bytes,
                &mut returned,
                ptr::null_mut(),
            )
        };
        ok != 0 && returned == bytes && is_recovery_partition(&info)
    }

    fn destination_exclusion(source_id: String, path: String) -> Issue {
        Issue { source_id, path, status: "Excluded".into(),
            reason: "Destination volume: this run writes its output here, so the volume is not acquired (only the running Windows volume is acquired regardless)".into() }
    }

    /// Apply a newly selected local staging destination to the existing automatic
    /// discovery report, keeping the running Windows volume in scope.
    pub fn exclude_staging_from_live_sources(
        report: &mut SourceDiscovery,
        staging: &Path,
    ) -> Result<()> {
        let Some(guid) = volume_for_path(staging)? else {
            return Ok(());
        };
        if guid.eq_ignore_ascii_case(&windows_volume_name()?) {
            return Ok(());
        }
        for (index, source) in report.sources.iter().enumerate() {
            if volume_for_path(&source.root)?.is_some_and(|v| v.eq_ignore_ascii_case(&guid)) {
                let source = report.sources.remove(index);
                report.issues.push(destination_exclusion(
                    source.id,
                    source.root.display().to_string(),
                ));
                ensure!(
                    !report.sources.is_empty(),
                    "No accessible source volumes remain after excluding the staging volume"
                );
                return Ok(());
            }
        }
        // Volume preparation failures carry the original GUID as their path.
        if let Some(issue) = report
            .issues
            .iter_mut()
            .find(|i| i.status == "Failed" && i.path.eq_ignore_ascii_case(&guid))
        {
            *issue = destination_exclusion(issue.source_id.clone(), issue.path.clone());
        }
        Ok(())
    }

    pub fn live_sources(outputs: &[&Path], include_recovery: bool) -> Result<SourceDiscovery> {
        enable_backup_privilege()?;
        let system_volume = windows_volume_name()?;
        let mut destination_volumes = Vec::new();
        for path in outputs {
            destination_volumes.extend(volume_for_path(path)?);
        }
        let profiles = profile_paths()?;
        let mut report = SourceDiscovery::default();
        let mut volume = vec![0u16; 1024];
        // SAFETY: writable buffer with advertised capacity.
        let handle = unsafe { FindFirstVolumeW(volume.as_mut_ptr(), volume.len() as u32) };
        ensure!(
            handle != INVALID_HANDLE_VALUE,
            "Cannot enumerate volumes: {}",
            std::io::Error::last_os_error()
        );
        let result: Result<()> = (|| {
            loop {
                let n = volume
                    .iter()
                    .position(|&c| c == 0)
                    .context("Invalid volume name")?;
                let guid = String::from_utf16(&volume[..n])?;
                let system = guid.eq_ignore_ascii_case(&system_volume);
                // Local fixed volumes only; removable media stays an explicit choice.
                // SAFETY: volume contains the API-supplied NUL-terminated volume path.
                if system || unsafe { GetDriveTypeW(volume.as_ptr()) } == DRIVE_FIXED {
                    let unavailable_id =
                        format!("Volume-{}", &crate::model::sha256(guid.as_bytes())[..12]);
                    let attempted = (|| -> Result<Option<Source>> {
                        let mut needed = 0;
                        // SAFETY: null buffer is a documented size query.
                        unsafe {
                            GetVolumePathNamesForVolumeNameW(
                                volume.as_ptr(),
                                ptr::null_mut(),
                                0,
                                &mut needed,
                            );
                        }
                        ensure!(
                            needed > 0 && needed < 1024 * 1024,
                            "Cannot size mount points for {guid}"
                        );
                        let mut mounts = vec![0u16; needed as usize];
                        ensure!(
                            // SAFETY: mount buffer has the queried capacity.
                            unsafe {
                                GetVolumePathNamesForVolumeNameW(
                                    volume.as_ptr(),
                                    mounts.as_mut_ptr(),
                                    needed,
                                    &mut needed,
                                )
                            } != 0,
                            "Cannot enumerate volume mount points"
                        );
                        let mount = mounts
                            .split(|&c| c == 0)
                            .filter(|s| !s.is_empty())
                            .map(String::from_utf16)
                            .collect::<std::result::Result<Vec<_>, _>>()?
                            .into_iter()
                            .min_by_key(|s| s.len())
                            .unwrap_or(guid.clone());
                        let id = if mount.len() == 3 && mount.as_bytes()[1] == b':' {
                            mount[..1].to_uppercase()
                        } else {
                            format!("Volume-{}", &crate::model::sha256(guid.as_bytes())[..12])
                        };
                        if !system
                            && destination_volumes
                                .iter()
                                .any(|d| d.eq_ignore_ascii_case(&guid))
                        {
                            report.issues.push(destination_exclusion(id, mount));
                            return Ok(None);
                        }
                        if !system && !include_recovery && known_recovery_volume(&guid) {
                            report.issues.push(Issue {
                                source_id: id,
                                path: mount,
                                status: "Excluded".into(),
                                reason: "Windows recovery partition (WinRE); include with --include-recovery-partitions".into(),
                            });
                            return Ok(None);
                        }
                        let mut fsname = vec![0u16; 64];
                        // SAFETY: optional outputs are null; fsname is a valid writable buffer.
                        let inspected = unsafe {
                            GetVolumeInformationW(
                                volume.as_ptr(),
                                ptr::null_mut(),
                                0,
                                ptr::null_mut(),
                                ptr::null_mut(),
                                ptr::null_mut(),
                                fsname.as_mut_ptr(),
                                fsname.len() as u32,
                            )
                        };
                        if inspected == 0 {
                            let error = std::io::Error::last_os_error();
                            // Unformatted, BitLocker-locked and empty removable
                            // volumes hold nothing a live collection can read;
                            // they are recorded without failing the run.
                            let unreadable = [
                                ERROR_NOT_READY,
                                ERROR_UNRECOGNIZED_VOLUME,
                                ERROR_NO_MEDIA_IN_DRIVE,
                            ]
                            .iter()
                            .any(|&code| error.raw_os_error() == Some(code as i32));
                            if !system && unreadable {
                                report.issues.push(Issue {
                                    source_id: id,
                                    path: mount,
                                    status: "Excluded".into(),
                                    reason: format!(
                                        "Volume has no readable file system (unformatted, locked or no media): {error}"
                                    ),
                                });
                                return Ok(None);
                            }
                            bail!("Cannot inspect filesystem type: {error}");
                        }
                        let end = fsname.iter().position(|&c| c == 0).unwrap_or(fsname.len());
                        let ntfs = String::from_utf16(&fsname[..end])?.eq_ignore_ascii_case("NTFS");
                        let mut source = crate::discovery::directory_source(
                            Path::new(&mount),
                            &id,
                            &computer_name(),
                        )?;
                        if ntfs {
                            source.raw_device = Some(guid.trim_end_matches('\\').into());
                        }
                        for profile in &profiles {
                            if !profile.is_absolute()
                                || is_remote_windows_path(&profile.to_string_lossy())
                            {
                                source.excluded_profiles.push(profile.display().to_string());
                                continue;
                            }
                            if let Ok(path) = crate::platform::canonicalize(profile)
                                && path.starts_with(&source.root)
                            {
                                source.profile_roots.push(path);
                            }
                        }
                        source.profile_roots.sort();
                        source.profile_roots.dedup();
                        source.live = true;
                        Ok(Some(source))
                    })();
                    match attempted {
                        Ok(Some(source)) => {
                            record_source(&mut report, unavailable_id, Path::new(&guid), Ok(source))
                        }
                        Ok(None) => {}
                        Err(error) => {
                            record_source(&mut report, unavailable_id, Path::new(&guid), Err(error))
                        }
                    }
                }
                // SAFETY: handle is live and the buffer is writable.
                if unsafe { FindNextVolumeW(handle, volume.as_mut_ptr(), volume.len() as u32) } == 0
                {
                    // SAFETY: this call reads the immediately preceding API result.
                    let e = unsafe { GetLastError() };
                    if e != ERROR_NO_MORE_FILES {
                        report.issues.push(Issue {
                            source_id: "VolumeEnumeration".into(),
                            path: "Local fixed volumes".into(),
                            status: "Failed".into(),
                            reason: format!("Volume enumeration stopped: Windows error {e}"),
                        });
                    }
                    break;
                }
            }
            Ok(())
        })();
        // SAFETY: handle is exclusively owned by this enumeration.
        unsafe {
            FindVolumeClose(handle);
        }
        result?;
        ensure!(
            !report.sources.is_empty(),
            "No accessible fixed volumes were discovered: {}",
            report
                .issues
                .iter()
                .map(|i| i.reason.as_str())
                .collect::<Vec<_>>()
                .join("; ")
        );
        Ok(report)
    }
}

// The live discovery test enumerates fixed volumes several times. Hold this
// guard for the entire lifetime of any test disk, including its dismount, so
// the runner's set of volumes cannot change between those enumerations.
#[cfg(all(windows, test))]
pub(crate) fn lock_test_volumes() -> std::sync::MutexGuard<'static, ()> {
    static VOLUMES: std::sync::Mutex<()> = std::sync::Mutex::new(());
    VOLUMES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    use std::path::PathBuf;

    #[test]
    fn opened_shadow_names_are_confined_to_the_exact_snapshot_device() {
        let root = r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy2\";
        let device = r"\Device\HarddiskVolumeShadowCopy2";
        assert!(matches_shadow_device(root, device, true));
        assert!(matches_shadow_device(root, &format!("{device}\\"), true));
        let file = r"\Device\HarddiskVolumeShadowCopy2\Windows\System32\winevt\Logs\System.evtx";
        assert!(matches_shadow_device(root, file, false));
        assert!(!matches_shadow_device(root, file, true));
        assert!(!matches_shadow_device(
            &format!("{root}Windows"),
            file,
            false
        ));
        for outside in [
            r"\Device\HarddiskVolume2\Windows\file",
            r"\Device\HarddiskVolumeShadowCopy20\Windows\file",
            r"\Device\HarddiskVolumeShadowCopy3\Windows\file",
            r"\Device\HarddiskVolumeShadowCopy2\..\file",
            r"\Device\HarddiskVolumeShadowCopy2\Windows\\file",
            r"\Device\HarddiskVolumeShadowCopy2\Windows/../file",
            r"\Device\HarddiskVolumeShadowCopy2\",
            r"\Device\HarddiskVolumeShadowCopy",
        ] {
            assert!(!matches_shadow_device(root, outside, false), "{outside}");
        }
    }

    #[test]
    fn wow64_warning_names_a_compatible_native_package() {
        let (x86, x64) = legacy_machines(true, 9);
        let warning = redirected_sources_warning(x86, x64, true).unwrap();
        assert!(warning.contains("System32"));
        assert!(warning.contains("win-x64-legacy"));
        assert!(
            !redirected_sources_warning(x86, x64, false)
                .unwrap()
                .contains("-legacy")
        );
        assert!(
            redirected_sources_warning(x86, 0xaa64, false)
                .unwrap()
                .contains("win-aarch64")
        );
        for machine in [0x014c, 0x8664, 0xaa64] {
            assert!(redirected_sources_warning(0, machine, true).is_none());
        }
    }

    #[test]
    fn legacy_architecture_answers_use_iswow64process2_machine_codes() {
        assert_eq!(legacy_machines(false, 9), (0, 0x8664));
        assert_eq!(legacy_machines(true, 9), (0x014c, 0x8664));
        assert_eq!(legacy_machines(false, 0), (0, 0x014c));
        assert_eq!(legacy_machines(false, 5), (0, 0x01c4));
        assert_eq!(legacy_machines(false, 12), (0, 0xaa64));
        assert_eq!(legacy_machines(false, 6), (0, 0));
        // On Windows 7 or 8.1, an x64 process passes the native-build check; a 32-bit one doesn't.
        let (process, native) = legacy_machines(false, 9);
        assert!(native_machine_matches(process, native, 0x8664));
        let (process, native) = legacy_machines(true, 9);
        assert!(!native_machine_matches(process, native, 0x014c));
    }

    #[cfg(windows)]
    #[test]
    fn legacy_fallback_matches_iswow64process2() {
        let current = process_machines().unwrap();
        // x64 emulation on ARM64 Windows 11 has no equivalent on older Windows.
        if current.0 == 0 && current.1 == 0xaa64 && std::env::consts::ARCH != "aarch64" {
            return;
        }
        assert_eq!(legacy_process_machines().unwrap(), current);
    }

    #[test]
    fn windows_volume_serials_are_scoped_to_the_server() {
        let local = |guid: &str| OutputVolumeId {
            location: VolumeLocation::Local(guid.into()),
            serial: Some(42),
            legacy_serial: None,
        };
        let share = |host: &str, name: &str, loopback, serial| OutputVolumeId {
            location: VolumeLocation::Share {
                host: host.into(),
                share: name.into(),
                loopback,
            },
            serial,
            legacy_serial: None,
        };
        let c = local("volume-c");
        let a = share("nas-a", "evidence", false, Some(42));
        let loopback = share("workstation", "c$", true, Some(42));
        for (left, right, expected) in [
            (&c, local("VOLUME-C"), true),
            (&c, local("volume-d"), false),
            (&a, share("nas-b", "evidence", false, Some(42)), false),
            (&a, local("volume-c"), false),
            (&a, share("nas-a", "other-share", false, Some(42)), true),
            (&a, share("nas-a", "evidence", false, Some(99)), false),
            (&a, share("nas-a", "evidence", false, None), true),
            (&a, share("nas-a", "other-share", false, None), false),
            (&loopback, local("volume-c"), true),
            (
                &loopback,
                share("127.0.0.1", "other-share", true, Some(42)),
                true,
            ),
            (&loopback, share("nas-a", "c$", false, Some(42)), false),
        ] {
            assert_eq!(left.matches(&right).unwrap(), expected);
            assert_eq!(right.matches(left).unwrap(), expected);
        }
    }

    #[test]
    fn loopback_volume_check_uses_the_best_common_serial_or_stops() {
        let local = |serial, legacy_serial| OutputVolumeId {
            location: VolumeLocation::Local("volume-c".into()),
            serial,
            legacy_serial,
        };
        let share = |serial, legacy_serial| OutputVolumeId {
            location: VolumeLocation::Share {
                host: "localhost".into(),
                share: "c$".into(),
                loopback: true,
            },
            serial,
            legacy_serial,
        };
        let old_share = share(None, Some(17));
        for disk in [local(None, Some(17)), local(Some(81), Some(17))] {
            assert!(disk.matches(&old_share).unwrap());
            assert!(old_share.matches(&disk).unwrap());
            assert!(!disk.matches(&share(None, Some(18))).unwrap());
            assert!(disk.matches(&share(None, None)).is_err());
        }
        // Two different full IDs take priority over colliding 32-bit IDs.
        assert!(
            !local(Some(81), Some(17))
                .matches(&share(Some(82), Some(17)))
                .unwrap()
        );
        assert!(local(Some(17), None).matches(&old_share).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn image_output_preflight_checks_the_collecting_machine() {
        let tmp = tempfile::tempdir().unwrap();
        check_image_output(&tmp.path().join("new").join("test.vhdx")).unwrap();
        for path in [
            r"\\server\share\test.E01",
            r"\\?\UNC\server\share\test.vhdx",
        ] {
            let err = check_image_output(Path::new(path)).unwrap_err();
            assert!(err.to_string().contains("local drive"));
        }
    }

    #[cfg(windows)]
    #[test]
    fn local_drive_and_its_accessible_smb_admin_share_match() {
        use std::path::{Component, Prefix};
        let windows = windows::system_windows_directory().unwrap();
        let Some(Component::Prefix(prefix)) = windows.components().next() else {
            panic!("Expected a Windows volume")
        };
        let Prefix::Disk(letter) = prefix.kind() else {
            return;
        };
        let drive = char::from(letter);
        let unc = PathBuf::from(format!(r"\\localhost\{drive}$\"));
        if !unc.try_exists().unwrap_or(false) {
            // Administrative shares can be disabled or inaccessible to the test account.
            return;
        }
        let mut local = windows::output_volume_id(&windows).unwrap();
        let mut remote = windows::output_volume_id(&unc).unwrap();
        assert!(
            local.matches(&remote).unwrap(),
            "Expected {drive}: and {} to match",
            unc.display()
        );
        // Exercise the Windows 7 path on newer Windows CI hosts too.
        local.serial = None;
        remote.serial = None;
        assert!(local.matches(&remote).unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn live_sources_keep_the_windows_volume_and_exclude_a_secondary_destination_volume() {
        fn is_system(system: &str, source: &Source) -> bool {
            source.raw_device.as_ref().is_some_and(|device| {
                device
                    .to_string_lossy()
                    .eq_ignore_ascii_case(system.trim_end_matches('\\'))
            })
        }
        let _volumes = lock_test_volumes();
        let system = windows::windows_volume_name().unwrap();
        let sources = live_sources(None).unwrap().sources;
        assert_eq!(sources.iter().filter(|s| is_system(&system, s)).count(), 1);
        // Every local volume keeps the catalog scope; nothing is metadata-only by default.
        assert!(sources.iter().all(|s| s.live && !s.metadata_only));
        // Output on the Windows volume never removes that volume from scope.
        let windows_root = sources
            .iter()
            .find(|s| is_system(&system, s))
            .unwrap()
            .root
            .clone();
        let report = live_sources(Some(&windows_root.join("Kumade-Results"))).unwrap();
        assert_eq!(report.sources.len(), sources.len());
        assert!(report.sources.iter().any(|s| is_system(&system, s)));
        // A secondary volume that holds the output is excluded with a durable reason.
        if let Some(secondary) = sources.iter().find(|s| !is_system(&system, s)) {
            let mut aliases = vec![
                secondary.root.clone(),
                PathBuf::from(secondary.root.to_string_lossy().to_ascii_lowercase()),
            ];
            // Non-NTFS volumes are sources too but have no raw device to alias.
            if let Some(device) = &secondary.raw_device {
                aliases.push(PathBuf::from(format!("{}\\", device.display())));
            }
            for alias in aliases {
                let report = live_sources(Some(&alias.join("Kumade-Results"))).unwrap();
                assert!(
                    report.sources.iter().all(|s| s.id != secondary.id),
                    "{}",
                    alias.display()
                );
                assert!(report.sources.iter().any(|s| is_system(&system, s)));
                assert!(report.issues.iter().any(|i| i.source_id == secondary.id
                    && i.status == "Excluded"
                    && i.reason.starts_with("Destination volume")));
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn volume_identity_is_preserved_through_guid_paths_and_uncreated_destinations() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::*;
        let temp = tempfile::tempdir().unwrap();
        let handle = OpenOptions::new()
            .access_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(temp.path())
            .unwrap();
        let guid_path = windows::final_path(&handle, VOLUME_NAME_GUID).unwrap();
        let normal = windows::volume_for_path(temp.path()).unwrap().unwrap();
        let future = guid_path
            .join("not-created")
            .join("HOST_2026-11-20_15-23-12.vhdx");
        assert_eq!(
            windows::volume_for_path(&future).unwrap().as_deref(),
            Some(normal.as_str())
        );
        let source = crate::discovery::directory_source(temp.path(), "C", "TEST").unwrap();
        assert_eq!(
            source_on_output_volume(&future, std::slice::from_ref(&source))
                .unwrap()
                .map(|s| s.id.as_str()),
            Some("C")
        );
        let differently_cased = PathBuf::from(temp.path().to_string_lossy().to_ascii_lowercase());
        assert_eq!(
            windows::volume_for_path(&differently_cased)
                .unwrap()
                .as_deref(),
            Some(normal.as_str())
        );
        assert_eq!(
            windows::volume_for_path(Path::new(r"\\example.invalid\share\capture")).unwrap(),
            None
        );
    }

    #[test]
    fn unavailable_volume_does_not_discard_an_accessible_source() {
        let temp = tempfile::tempdir().unwrap();
        let source = crate::discovery::directory_source(temp.path(), "C", "HOST01").unwrap();
        let mut report = SourceDiscovery::default();
        record_source(
            &mut report,
            "UnavailableVolume".into(),
            Path::new("unavailable-volume"),
            Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "fixture denied").into()),
        );
        record_source(&mut report, "C".into(), temp.path(), Ok(source));
        assert_eq!(report.sources.len(), 1);
        assert_eq!(report.sources[0].id, "C");
        assert_eq!(report.issues.len(), 1);
        assert_eq!(report.issues[0].status, "Failed");
        assert!(report.issues[0].reason.contains("fixture denied"));
    }

    #[cfg(windows)]
    #[test]
    fn missing_dos_volume_name_falls_back_to_a_resolved_guid_path() {
        let temp = tempfile::tempdir().unwrap();
        let resolved = super::windows::canonicalize_with(temp.path(), |_| {
            Err(std::io::Error::from_raw_os_error(3))
        })
        .unwrap();
        assert!(
            resolved
                .to_string_lossy()
                .to_ascii_lowercase()
                .starts_with("\\\\?\\volume{")
        );
        assert!(resolved.is_dir());
        assert_eq!(
            std::fs::canonicalize(&resolved).unwrap(),
            std::fs::canonicalize(temp.path()).unwrap()
        );
    }

    #[cfg(windows)]
    #[test]
    fn canonicalization_does_not_mask_access_denied() {
        let result = super::windows::canonicalize_with(Path::new("does-not-exist"), |_| {
            Err(std::io::Error::from_raw_os_error(5))
        });
        assert_eq!(result.unwrap_err().raw_os_error(), Some(5));
    }

    #[cfg(windows)]
    #[test]
    fn source_containment_uses_the_guid_namespace_when_the_root_does() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::*;
        let temp = tempfile::tempdir().unwrap();
        let inside = temp.path().join("inside");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&inside).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(inside.join("input"), b"fixture").unwrap();
        let root_handle = OpenOptions::new()
            .access_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(&inside)
            .unwrap();
        let other_handle = OpenOptions::new()
            .access_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(&outside)
            .unwrap();
        let guid_root = super::windows::final_path(&root_handle, VOLUME_NAME_GUID).unwrap();
        let other_root = super::windows::final_path(&other_handle, VOLUME_NAME_GUID).unwrap();
        let file = open_source(&inside.join("input")).unwrap();
        validate_open_file(&file, &guid_root).unwrap();
        assert!(validate_open_file(&file, &other_root).is_err());
    }
}
