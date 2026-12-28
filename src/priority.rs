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

//! Best-effort scheduling for this collector process. Apply once, before starting
//! worker pools. Linux workers inherit the creating thread's nice and I/O policy.
//! Never change the priority of the shell, a service, or another process.

use std::io;

pub const MAX_WORKERS: usize = 128;

pub fn worker_limit(low_priority: bool) -> usize {
    if low_priority { 2 } else { MAX_WORKERS }
}

/// Policies accepted by the OS. A device scheduler may still ignore I/O hints.
#[derive(Clone, Debug, serde::Serialize)]
pub struct Adjustments {
    #[serde(rename = "CPU")]
    cpu: Option<String>,
    #[serde(rename = "IO")]
    io: Option<String>,
    #[serde(rename = "Warnings")]
    pub warnings: Vec<String>,
}

impl Adjustments {
    /// Both adjustments are independent. A denied request must not prevent
    /// evidence collection or remove the worker cap.
    pub fn apply() -> Self {
        #[cfg(windows)]
        {
            // Entering background mode resets the priority class to Normal, so
            // lower the class afterwards, starting from the inherited class.
            let inherited = windows_class();
            let disk = disk();
            Self::from_results(cpu(inherited), disk)
        }
        #[cfg(not(windows))]
        Self::from_results(cpu(), disk())
    }

    fn from_results(cpu: io::Result<String>, disk: io::Result<String>) -> Self {
        let mut warnings = Vec::new();
        let mut accepted = |resource: &str, result: io::Result<String>| match result {
            Ok(policy) => Some(policy),
            Err(error) => {
                warnings.push(format!("Could not lower {resource} priority: {error}"));
                None
            }
        };
        Self {
            cpu: accepted("CPU", cpu),
            io: accepted("I/O", disk),
            warnings,
        }
    }
}

#[cfg(windows)]
fn windows_class() -> io::Result<u32> {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetPriorityClass};
    // SAFETY: the pseudo-handle always designates this process and needs no close.
    match unsafe { GetPriorityClass(GetCurrentProcess()) } {
        0 => Err(io::Error::last_os_error()),
        class => Ok(class),
    }
}

/// Call after `disk`. Keep an inherited Idle class, which is already lower.
#[cfg(windows)]
fn cpu(inherited: io::Result<u32>) -> io::Result<String> {
    use windows_sys::Win32::System::Threading::*;
    let (target, name) = if inherited? == IDLE_PRIORITY_CLASS {
        (IDLE_PRIORITY_CLASS, "Idle")
    } else {
        (BELOW_NORMAL_PRIORITY_CLASS, "BelowNormal")
    };
    // SAFETY: the pseudo-handle always designates this process and needs no close.
    if unsafe { SetPriorityClass(GetCurrentProcess(), target) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // Record the class in effect, not the one requested.
    match windows_class()? {
        class if class == target => Ok(name.into()),
        class => Err(io::Error::other(format!(
            "Windows kept priority class {class:#x}"
        ))),
    }
}

#[cfg(windows)]
fn disk() -> io::Result<String> {
    use windows_sys::Win32::{
        Foundation::ERROR_PROCESS_MODE_ALREADY_BACKGROUND,
        System::Threading::{GetCurrentProcess, PROCESS_MODE_BACKGROUND_BEGIN, SetPriorityClass},
    };
    // Background mode lowers resource priorities (including memory) for all
    // current and future threads. It is a separate call, not a priority-class bit.
    // SAFETY: this mode can only be requested for the current process.
    if unsafe { SetPriorityClass(GetCurrentProcess(), PROCESS_MODE_BACKGROUND_BEGIN) } == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_PROCESS_MODE_ALREADY_BACKGROUND as i32) {
            return Err(error);
        }
    }
    Ok("WindowsBackground".into())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn cpu() -> io::Result<String> {
    // SAFETY: errno is thread-local. -1 is also a valid nice value, so
    // distinguish an actual read failure before changing the inherited value.
    unsafe {
        #[cfg(target_os = "linux")]
        let errno = libc::__errno_location();
        #[cfg(target_os = "macos")]
        let errno = libc::__error();
        *errno = 0;
        let current = libc::getpriority(libc::PRIO_PROCESS, 0);
        if current == -1 && *errno != 0 {
            return Err(io::Error::last_os_error());
        }
        let target = current.max(10);
        if target != current && libc::setpriority(libc::PRIO_PROCESS, 0, target) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(format!("Nice{target}"))
    }
}

#[cfg(target_os = "linux")]
fn disk() -> io::Result<String> {
    // linux/ioprio.h: lowest best-effort level (ionice -c2 -n7). Preserve
    // inherited idle-class I/O, which already yields to all best-effort work.
    const PROCESS: libc::c_long = 1;
    const CLASS_SHIFT: u32 = 13;
    const IDLE: libc::c_long = 3;
    const LOW: libc::c_long = (2 << CLASS_SHIFT) | 7;
    // SAFETY: both calls take scalar arguments. ID 0 selects the calling task.
    unsafe {
        let current = libc::syscall(libc::SYS_ioprio_get, PROCESS, 0 as libc::c_long);
        if current == -1 {
            return Err(io::Error::last_os_error());
        }
        if current >> CLASS_SHIFT == IDLE {
            return Ok("Idle".into());
        }
        if current != LOW
            && libc::syscall(libc::SYS_ioprio_set, PROCESS, 0 as libc::c_long, LOW) == -1
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok("BestEffort7".into())
}

#[cfg(target_os = "macos")]
fn disk() -> io::Result<String> {
    // Darwin <sys/resource.h>. libc does not expose setiopolicy_np.
    const IOPOL_TYPE_DISK: i32 = 0;
    const IOPOL_SCOPE_PROCESS: i32 = 0;
    const IOPOL_THROTTLE: i32 = 3;
    unsafe extern "C" {
        fn setiopolicy_np(iotype: i32, scope: i32, policy: i32) -> i32;
    }
    // SAFETY: valid scalar disk policy for this process only.
    if unsafe { setiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_PROCESS, IOPOL_THROTTLE) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok("Throttle".into())
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn cpu() -> io::Result<String> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn disk() -> io::Result<String> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_denied_os_request_preserves_the_other_result() {
        let denied = || Err(io::ErrorKind::PermissionDenied.into());
        let partial = Adjustments::from_results(denied(), Ok("Idle".into()));
        assert!(partial.cpu.is_none());
        assert_eq!(partial.io.as_deref(), Some("Idle"));
        assert_eq!(partial.warnings.len(), 1);
        assert!(partial.warnings[0].contains("CPU"));
        let both = Adjustments::from_results(denied(), denied());
        assert_eq!(both.warnings.len(), 2);
        assert!(both.warnings[1].contains("I/O"));
    }

    /// Windows resets the class to Normal when a process enters background mode.
    #[cfg(windows)]
    #[test]
    fn background_mode_keeps_the_lower_cpu_class() {
        const CHILD: &str = "KUMADE_PRIORITY_TEST_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let applied = Adjustments::apply();
            assert!(applied.warnings.is_empty(), "{:?}", applied.warnings);
            assert_eq!(applied.io.as_deref(), Some("WindowsBackground"));
            assert_eq!(applied.cpu.as_deref(), Some("BelowNormal"));
            assert_eq!(
                windows_class().unwrap(),
                windows_sys::Win32::System::Threading::BELOW_NORMAL_PRIORITY_CLASS
            );
            return;
        }
        // These settings apply to the whole process. Keep them out of the test runner.
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "priority::tests::background_mode_keeps_the_lower_cpu_class",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let report = String::from_utf8_lossy(&child.stdout);
        // An empty filter match would also exit successfully.
        assert!(
            child.status.success() && report.contains(" 1 passed;"),
            "{report}{}",
            String::from_utf8_lossy(&child.stderr)
        );
    }
}
