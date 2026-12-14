#!/usr/bin/env python3
# Copyright (C) 2026 Shirofune Security Co., Ltd.
# SPDX-License-Identifier: RPL-1.5
"""Check that a Windows executable imports only reviewed functions.

Windows refuses to start a program when one of its static imports is missing, so the
legacy Windows packages must not import anything newer than Windows 7 SP1. Every import is
compared with a reviewed list. A new import fails the check until someone confirms that
the function exists on the oldest supported Windows and adds it to the list.

Usage:
  check_windows_imports.py kumade.exe scripts/windows-7-imports.txt
  check_windows_imports.py kumade.exe --list
"""
import argparse
import pathlib
import struct
import sys


def imports(data):
    """Return the static imports of a PE file as sorted 'dll!function' strings."""
    if data[:2] != b"MZ":
        raise ValueError("not a PE file")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("missing PE signature")
    sections, optional_size = struct.unpack_from("<2xH12xH", data, pe + 4)
    optional = pe + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    if magic not in (0x10B, 0x20B):
        raise ValueError(f"unknown optional header magic {magic:#x}")
    wide = magic == 0x20B
    directories = optional + (112 if wide else 96)
    import_rva = struct.unpack_from("<I", data, directories + 8)[0]
    table = optional + optional_size
    ranges = [struct.unpack_from("<8xIIII", data, table + 40 * i) for i in range(sections)]

    def offset(rva):
        for size, address, raw_size, raw in ranges:
            if address <= rva < address + max(size, raw_size):
                return raw + rva - address
        raise ValueError(f"RVA {rva:#x} is outside every section")

    def text(rva):
        start = offset(rva)
        return data[start:data.index(b"\0", start)].decode("ascii")

    names = set()
    descriptor = offset(import_rva) if import_rva else None
    while descriptor is not None:
        lookup, _, _, name, first = struct.unpack_from("<5I", data, descriptor)
        if not (lookup or name or first):
            break
        dll = text(name).lower()
        thunk = offset(lookup or first)
        step, ordinal_flag = (8, 1 << 63) if wide else (4, 1 << 31)
        while True:
            entry = struct.unpack_from("<Q" if wide else "<I", data, thunk)[0]
            if entry == 0:
                break
            if entry & ordinal_flag:
                names.add(f"{dll}!#{entry & 0xFFFF}")
            else:
                names.add(f"{dll}!{text((entry & 0x7FFFFFFF) + 2)}")
            thunk += step
        descriptor += 20
    return sorted(names)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("binary", type=pathlib.Path)
    parser.add_argument("allowed", type=pathlib.Path, nargs="?")
    parser.add_argument("--list", action="store_true", help="print every import and exit")
    args = parser.parse_args()
    found = imports(args.binary.read_bytes())
    if args.list or args.allowed is None:
        print("\n".join(found))
        return 0
    if not args.allowed.is_file():
        print("\n".join(found))
        print(f"::error::{args.allowed} does not exist. Review the imports above and save them there.")
        return 1
    reviewed = {
        line.strip().lower()
        for line in args.allowed.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    new = [name for name in found if name.lower() not in reviewed]
    print(f"{args.binary.name}: {len(found)} imports, {len(new)} not yet reviewed for {args.allowed.name}")
    for name in new:
        print(f"::error::{args.binary.name} imports {name}, which is not in {args.allowed}. "
              "Confirm that it exists on Windows 7 SP1 and Server 2008 R2, then add it.")
    return 1 if new else 0


if __name__ == "__main__":
    sys.exit(main())
