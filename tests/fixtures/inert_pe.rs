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

// Inert PE32. No program, loader, entry point or code. There is a 512-byte
// alignment gap before the only section. See SOURCES.md.
pub fn pe() -> Vec<u8> {
    let mut b = vec![0u8; 1536];
    b[..2].copy_from_slice(b"MZ");
    b[60] = 128;
    b[128..130].copy_from_slice(b"PE");
    b[132..134].copy_from_slice(&0x14cu16.to_le_bytes());
    b[134] = 1;
    b[148] = 224;
    b[150] = 2;
    b[152..154].copy_from_slice(&0x10bu16.to_le_bytes());
    b[212..216].copy_from_slice(&512u32.to_le_bytes());
    b[244] = 16;
    b[376..381].copy_from_slice(b".data");
    b[392..396].copy_from_slice(&512u32.to_le_bytes());
    b[396..400].copy_from_slice(&1024u32.to_le_bytes());
    b[1097] = 42;
    b
}
