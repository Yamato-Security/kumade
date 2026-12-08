// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5

use anyhow::{Result, ensure};

const TAG: u32 = 0x8000_001b;

fn validate(buffer: &[u8]) -> Result<()> {
    ensure!(buffer.len() >= 8, "Truncated reparse header");
    let tag = u32::from_le_bytes(buffer[..4].try_into()?);
    ensure!(
        tag == TAG,
        "Expected an app execution alias, found reparse tag {tag:#010x}"
    );
    let length = u16::from_le_bytes(buffer[4..6].try_into()?) as usize;
    ensure!(
        length >= 4 && length + 8 == buffer.len(),
        "Invalid app execution alias data length"
    );
    Ok(())
}

#[cfg(windows)]
pub(crate) fn has_tag(file: &std::fs::File) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_TAG_INFO, FileAttributeTagInfo, GetFileInformationByHandleEx,
    };
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: the handle is live and info is a writable tag-info buffer.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileAttributeTagInfo,
            (&mut info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            std::mem::size_of_val(&info) as u32,
        )
    };
    ok != 0 && info.ReparseTag == TAG
}

#[cfg(windows)]
pub(crate) fn read(file: &std::fs::File) -> Result<Vec<u8>> {
    use std::{os::windows::io::AsRawHandle, ptr};
    use windows_sys::Win32::System::{IO::DeviceIoControl, Ioctl::FSCTL_GET_REPARSE_POINT};
    let mut data = vec![0; 16 * 1024]; // MAXIMUM_REPARSE_DATA_BUFFER_SIZE
    let mut returned = 0;
    // SAFETY: live no-follow handle, no input and an output buffer of the stated size.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_GET_REPARSE_POINT,
            ptr::null(),
            0,
            data.as_mut_ptr().cast(),
            data.len() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    ensure!(
        returned as usize <= data.len(),
        "Invalid reparse buffer size"
    );
    data.truncate(returned as usize);
    validate(&data)?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_type_and_length_before_export() {
        let mut record = vec![0x1b, 0, 0, 0x80, 4, 0, 0, 0, 3, 0, 0, 0];
        assert!(validate(&record).is_ok());
        assert!(validate(&record[..7]).is_err());
        assert!(validate(&record[..11]).is_err());
        record[0] = 0x17;
        assert!(validate(&record).is_err());
    }
}
