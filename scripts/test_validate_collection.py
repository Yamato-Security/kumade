#!/usr/bin/env python3
# Copyright (C) 2026 Shirofune Security Co., Ltd.
# SPDX-License-Identifier: RPL-1.5
#
# Unless explicitly acquired and licensed from Licensor under another license, the contents of this
# file are subject to the Reciprocal Public License ("RPL") Version 1.5, or subsequent versions as
# allowed by the RPL, and You may not copy or use this file in either source code or executable
# form, except in compliance with the terms and conditions of the RPL.
#
# All software distributed under the RPL is provided strictly on an "AS IS" basis, WITHOUT WARRANTY
# OF ANY KIND, EITHER EXPRESS OR IMPLIED, AND LICENSOR HEREBY DISCLAIMS ALL SUCH WARRANTIES,
# INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR
# PURPOSE, QUIET ENJOYMENT, OR NON-INFRINGEMENT. See the RPL for specific language governing rights
# and limitations under the RPL.
"""Regression: an unreadable EVTX can be collected and hash-verified successfully."""
import argparse
import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from validate_collection import count_records, declared_length_issue, evidence_file


def run(expected, *args):
    cmd = subprocess.run(args, capture_output=True, text=True, errors="replace")
    if cmd.returncode != expected:
        raise RuntimeError(f"expected {expected}, got {cmd.returncode}\n{cmd.stdout}\n{cmd.stderr}")
    return cmd


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for tool in ["kumade", "juntei", "hayabusa"]:
        parser.add_argument("--" + tool, required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        volume = work / "C"
        evtx = volume / "Windows/System32/winevt/Logs/Bad.evtx"
        evtx.parent.mkdir(parents=True)
        evtx.write_bytes(b"damaged event log")
        collected = work / "collected"
        run(0, args.kumade, "collect", "-w", "-q", "-d", volume, "-o", collected,
            "--artifact", "windows.eventlogs", "--computer", "NEGATIVE")
        (root,) = collected.iterdir()
        run(0, args.kumade, "verify", root)
        manifest = json.loads((root / "Manifest.jsonl").read_text(encoding="utf-8"))
        assert manifest["Status"] == "Acquired"
        output = work / "validation"
        command = [sys.executable, Path(__file__).with_name("validate_collection.py"),
                   root, "--juntei", args.juntei, "--hayabusa", args.hayabusa]
        run(1, *command, "--output", output, "--require", "EVTX")
        with (output / "Validation.csv").open(encoding="utf-8", newline="") as report:
            (row,) = csv.DictReader(report)
        assert row["ObservationId"] == manifest["ObservationId"]
        assert row["Result"] == "Failed" and row["Records"] == "0" and row["Detail"]
        run(2, *command, "--output", root / "analysis")
        assert not (root / "analysis").exists()
        run(0, args.kumade, "verify", root)

        # Windows 10 1803 and later leave the RegBack hives as 0-byte files.
        regback = work / "R/Windows/System32/config/RegBack/SYSTEM"
        regback.parent.mkdir(parents=True)
        regback.write_bytes(b"")
        empty = work / "empty-collected"
        run(0, args.kumade, "collect", "-w", "-q", "-d", work / "R", "-o", empty,
            "--artifact", "windows.registry.system", "--computer", "EMPTY")
        (empty_root,) = empty.iterdir()
        report = work / "empty-validation"
        # Nothing parses positively, so the run fails, but the empty hive is no problem row.
        result = run(1, sys.executable, Path(__file__).with_name("validate_collection.py"), empty_root,
                     "--juntei", args.juntei, "--hayabusa", args.hayabusa, "--output", report)
        assert "requiring review" not in result.stderr, result.stderr
        with (report / "Validation.csv").open(encoding="utf-8", newline="") as rows:
            (row,) = csv.DictReader(rows)
        assert (row["Family"], row["Result"], row["Records"]) == ("Registry", "Empty", "0"), row

        for family, magic, body in (("EVTX", b"ElfFile\0", 65536), ("Registry", b"regf", 4096)):
            primary = work / family
            header = bytearray(4096)
            header[:len(magic)] = magic
            if family == "EVTX":
                header[40:42] = (4096).to_bytes(2, "little")
                header[42:44] = (1).to_bytes(2, "little")
            else:
                header[40:44] = body.to_bytes(4, "little")
            primary.write_bytes(header + bytes(body - 1))
            assert declared_length_issue(primary, family)
            with primary.open("ab") as stream:
                stream.write(b"xx")
            assert not declared_length_issue(primary, family)

        metrics = work / "metrics.csv"
        metrics.write_text('Total,ID,Event\n7,42,"two\nlines"\n3,45,other\n', encoding="utf-8")
        assert count_records(metrics, "EVTX") == 10
        for unsafe in ["../file", r"C:\file", r"\\server\share\file", "C/file:stream"]:
            try:
                evidence_file(root, unsafe)
            except ValueError:
                continue
            raise AssertionError(f"accepted unsafe path {unsafe}")
    print("Confirmed that sealed, unreadable EVTX fails per-file validation and the evidence stays intact.")


if __name__ == "__main__":
    main()
