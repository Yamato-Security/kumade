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

//! Retry source I/O only. An output operation must never be repeated here.
use anyhow::Result;
use std::{io, time::Duration};

const DELAYS: [Duration; 2] = [Duration::from_millis(100), Duration::from_millis(300)];

fn transient(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        let io = match cause.downcast_ref::<ntfs::NtfsError>() {
            Some(ntfs::NtfsError::Io(inner)) => Some(inner),
            _ => cause.downcast_ref::<io::Error>(),
        };
        io.is_some_and(|io| {
            matches!(
                io.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::TimedOut
                    | io::ErrorKind::Interrupted
                    | io::ErrorKind::WouldBlock
            ) || (cfg!(windows) && matches!(io.raw_os_error(), Some(32 | 33)))
        })
    })
}

pub(crate) fn read<T>(used: &mut u8, attempt: impl FnMut(bool) -> Result<T>) -> Result<T> {
    with_retries(used, false, attempt)
}

/// Only a file actually seen on a live source may momentarily disappear
/// during rotation. Do not pause for absent optional paths or frozen sources.
pub(crate) fn open<T>(
    used: &mut u8,
    seen_live: bool,
    attempt: impl FnMut(bool) -> Result<T>,
) -> Result<T> {
    with_retries(used, seen_live, attempt)
}

pub(crate) fn not_found(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<io::Error>()
        .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
}

fn with_retries<T>(
    used: &mut u8,
    retry_missing: bool,
    mut attempt: impl FnMut(bool) -> Result<T>,
) -> Result<T> {
    let mut retry = false;
    loop {
        match attempt(retry) {
            Err(e)
                if (*used as usize) < DELAYS.len()
                    && (transient(&e) || (retry_missing && not_found(&e))) =>
            {
                let delay = DELAYS[*used as usize];
                *used += 1;
                std::thread::sleep(delay);
                retry = true;
            }
            result => return result,
        }
    }
}

/// Bytes returned by a failed read never reach the destination. A retry must
/// start at the first byte not yet delivered, even if a decoder advanced internally.
pub(crate) fn copy(
    size: u64,
    chunk_size: usize,
    used: &mut u8,
    writer: &mut impl io::Write,
    mut source: impl FnMut(u64, bool, &mut [u8]) -> Result<usize>,
) -> Result<u64> {
    let mut buf = vec![0; size.min(chunk_size as u64) as usize];
    let mut offset = 0;
    while offset < size {
        let limit = (size - offset).min(buf.len() as u64) as usize;
        let n = read(used, |retry| source(offset, retry, &mut buf[..limit]))?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
        offset += n as u64;
    }
    Ok(offset)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, Write};

    #[test]
    fn missing_live_name_reappears_on_the_second_attempt() {
        let mut used = 0;
        let mut calls = 0;
        let result = open(&mut used, true, |retry| {
            calls += 1;
            if retry {
                Ok("reopened")
            } else {
                Err(io::Error::from(io::ErrorKind::NotFound).into())
            }
        });
        assert_eq!((result.unwrap(), used, calls), ("reopened", 1, 2));
    }

    #[test]
    fn no_missing_retry_for_optional_paths_or_after_open() {
        let mut used = 0;
        let missing = |_| -> Result<()> { Err(io::Error::from(io::ErrorKind::NotFound).into()) };
        assert!(open(&mut used, false, missing).is_err());
        assert!(read(&mut used, missing).is_err());
        assert_eq!(used, 0);
    }

    #[test]
    fn transient_ntfs_failure_after_delivering_bytes_does_not_repeat_or_skip_data() {
        let original = b"0123456789";
        let mut input = io::Cursor::new(original);
        let mut output = Vec::new();
        let mut retries = 0;
        let mut injected = false;
        let n = copy(10, 4, &mut retries, &mut output, |offset, retry, buf| {
            if retry {
                assert_eq!(offset, 4);
                input.seek(io::SeekFrom::Start(offset))?;
            }
            let n = input.read(buf)?;
            if offset == 4 && !injected {
                injected = true;
                return Err(ntfs::NtfsError::Io(io::ErrorKind::UnexpectedEof.into()).into());
            }
            Ok(n)
        })
        .unwrap();
        assert_eq!((n, retries), (10, 1));
        assert_eq!(output, original);
    }

    #[test]
    fn persistent_eof_keeps_the_delivered_prefix_and_shares_one_budget_per_file() {
        let mut output = Vec::new();
        let mut retries = 0;
        let mut calls = 0;
        let result = copy(8, 4, &mut retries, &mut output, |offset, _, buf| {
            calls += 1;
            if calls == 1 || offset != 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
            buf.copy_from_slice(b"data");
            Ok(buf.len())
        });
        assert!(result.is_err());
        assert_eq!((retries, calls), (2, 4));
        assert_eq!(output, b"data");
    }

    #[test]
    fn destination_errors_and_permanent_source_errors_do_not_spend_retries() {
        struct FailingDestination;
        impl Write for FailingDestination {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::TimedOut.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut retries = 0;
        assert!(copy(1, 1, &mut retries, &mut FailingDestination, |_, _, _| Ok(1)).is_err());
        assert!(
            read::<()>(&mut retries, |_| Err(io::Error::from(
                io::ErrorKind::PermissionDenied
            )
            .into()))
            .is_err()
        );
        assert_eq!(retries, 0);
    }
}
