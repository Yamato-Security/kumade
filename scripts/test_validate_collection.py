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
"""Validate sealed collections with the actual Juntei and Hayabusa executables."""
import argparse
import csv
import json
from pathlib import Path, PureWindowsPath
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

from validate_collection import count_records, declared_length_issue, empty_evtx_channel, evidence_file


def run(expected, *args):
    cmd = subprocess.run(args, capture_output=True, text=True, errors="replace")
    if cmd.returncode != expected:
        raise RuntimeError(f"expected {expected}, got {cmd.returncode}\n{cmd.stdout}\n{cmd.stderr}")
    return cmd


def initialized_channel():
    # Minimal Windows EVTX with one initialized chunk and no active event records.
    image = bytearray(4096 + 65536)
    struct.pack_into("<8sQQQIHHHH", image, 0, b"ElfFile\0", 0, 0, 1, 128, 1, 3, 4096, 1)
    struct.pack_into("<I", image, 124, zlib.crc32(image[:120]))
    struct.pack_into("<8sqqqqIIII", image, 4096, b"ElfChnk\0", 1, -1, -1, -1, 128, 0, 512, 0)
    struct.pack_into("<I", image, 4096 + 124, zlib.crc32(image[4096:4216] + image[4224:4608]))
    return image


def check_gate(args, work):
    volume = work / "gate" / "C"
    config = volume / "Windows/System32/config"
    regback = config / "RegBack"
    logs = volume / "Windows/System32/winevt/Logs"
    for directory in (regback, logs):
        directory.mkdir(parents=True)
    (regback / "SYSTEM").touch()
    channel = initialized_channel()
    (logs / "Empty.evtx").write_bytes(channel)
    prefetch = volume / "GOOD.pf"
    shutil.copyfile(args.juntei_fixtures / "prefetch/CMD.EXE-087B4001.pf", prefetch)
    catalog = work / "catalog.yaml"

    def validate(case, expected, *required, partial_hunt=False):
        files = [p.relative_to(volume).as_posix() for p in volume.rglob("*") if p.is_file()]
        catalog.write_text(json.dumps({"SchemaVersion": 1, "Artifacts": [{
            "Id": "test.evidence", "Name": "Validation fixtures", "Category": "Test",
            "Patterns": files}]}), encoding="utf-8")
        collected = work / (case + "-collection")
        collection_exit = 3 if partial_hunt else 0
        run(collection_exit, args.kumade, "collect", "--allow-same-volume-output", "-w", "-q", "-d", volume, "-o", collected,
            "--catalog", catalog, "--computer", "TEST")
        (root,) = collected.iterdir()
        run(collection_exit, args.kumade, "verify", root)
        if partial_hunt:
            hunt = json.loads((root / "ScanResults/PersistenceSummary.json").read_text(encoding="utf-8"))
            assert hunt["Status"] == "Partial" and hunt["Checks"].get("failed", 0) > 0, hunt
            with (root / "ScanResults/PersistenceCoverage.csv").open(encoding="utf-8-sig", newline="") as coverage:
                assert any(row["CheckID"] == "context" and row["Status"] == "failed"
                           and "SYSTEM" in row["Detail"] for row in csv.DictReader(coverage))
        output = work / (case + "-report")
        run(expected, sys.executable, Path(__file__).with_name("validate_collection.py"),
            root, "--juntei", args.juntei, "--hayabusa", args.hayabusa,
            "--output", output, "--require", *required)
        with (output / "Validation.csv").open(encoding="utf-8", newline="") as report:
            return {PureWindowsPath(row["RelativeOutputPath"]).as_posix(): row for row in csv.DictReader(report)}

    rows = validate("expected-empty", 0, "Prefetch")
    assert rows["C/Windows/System32/config/RegBack/SYSTEM"]["Result"] == "Empty"
    assert rows["C/Windows/System32/winevt/Logs/Empty.evtx"]["Result"] == "Empty"
    validate("require-records", 1, "EVTX")

    (config / "SYSTEM").touch()
    (logs / "Security.evtx").touch()
    dirty = volume / "Amcache.hve"
    shutil.copyfile(args.juntei_fixtures / "amcache/amcache_win10.hve", dirty)
    mft = (args.juntei_fixtures / "mft/MFT").read_bytes()
    record_size = int.from_bytes(mft[28:32], "little")
    (volume / "$MFT").write_bytes(mft[:-record_size // 2])
    # A zero-event parser result cannot excuse a damaged header.
    channel[4096 + 124] ^= 1
    (logs / "Invalid.evtx").write_bytes(channel)
    # An empty primary SYSTEM hive fails the persistence hunt. The acquired
    # bytes must still verify and remain available for per-file validation.
    rows = validate("needs-review", 1, "Prefetch", partial_hunt=True)
    for path in ("C/Windows/System32/config/SYSTEM", "C/Windows/System32/winevt/Logs/Security.evtx"):
        assert rows[path]["Result"] == "Failed" and rows[path]["Records"] == "0", rows[path]
    row = rows["C/Amcache.hve"]
    assert row["Result"] == "Review" and int(row["Records"]) > 0 and "not applied" in row["Detail"], row
    row = rows["C/$MFT"]
    assert row["Result"] == "Review" and int(row["Records"]) > 0 and "trailing" in row["Detail"], row
    assert rows["C/Windows/System32/winevt/Logs/Invalid.evtx"]["Result"] in {"Failed", "NoRecords"}
    # One clean result in this same collection must not mask the problem rows.
    assert rows["C/GOOD.pf"]["Result"] == "Parsed"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for tool in ["kumade", "juntei", "hayabusa"]:
        parser.add_argument("--" + tool, required=True, type=Path)
    parser.add_argument("--juntei-fixtures", required=True, type=Path, help="test_files directory from the Juntei release under test")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        volume = work / "C"
        evtx = volume / "Windows/System32/winevt/Logs/Bad.evtx"
        evtx.parent.mkdir(parents=True)
        evtx.write_bytes(b"damaged event log")
        collected = work / "collected"
        run(0, args.kumade, "collect", "--allow-same-volume-output", "-w", "-q", "-d", volume, "-o", collected,
            "--artifact", "windows.eventlogs", "--computer", "NEGATIVE")
        (root,) = collected.iterdir()
        run(0, args.kumade, "verify", root)
        manifest = json.loads((root / "Kumade/Manifest.jsonl").read_text(encoding="utf-8"))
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

        # The previous layout allowed a source named Kumade with its own manifest.
        legacy = work / "legacy"
        shutil.copytree(root, legacy)
        for name in ["Run.json", "Seal.json", "Manifest.jsonl"]:
            (legacy / "Kumade" / name).rename(legacy / name)
        (legacy / "Kumade/Manifest.jsonl").write_text("ordinary evidence", encoding="utf-8")
        legacy_report = work / "legacy-validation"
        run(1, sys.executable, Path(__file__).with_name("validate_collection.py"), legacy,
            "--juntei", args.juntei, "--hayabusa", args.hayabusa, "--output", legacy_report)
        with (legacy_report / "Validation.csv").open(encoding="utf-8", newline="") as report:
            (row,) = csv.DictReader(report)
        assert row["ObservationId"] == manifest["ObservationId"]

        # Windows 10 1803 and later leave the RegBack hives as 0-byte files.
        regback = work / "R/Windows/System32/config/RegBack/SYSTEM"
        regback.parent.mkdir(parents=True)
        regback.write_bytes(b"")
        empty = work / "empty-collected"
        run(0, args.kumade, "collect", "--allow-same-volume-output", "-w", "-q", "-d", work / "R", "-o", empty,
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

        check_gate(args, work)
        channel = work / "preallocated.evtx"
        channel.write_bytes(initialized_channel() + bytes(65536))
        assert empty_evtx_channel(channel)
        with channel.open("r+b") as raw:
            raw.seek(4096 + 65536)
            raw.write(b"ElfChnk\0")
        assert not empty_evtx_channel(channel)
        # MFT volumes can use record sizes other than 1 KiB.
        large = work / "large-record.mft"
        record = bytearray(4096)
        struct.pack_into("<4s", record, 0, b"FILE")
        struct.pack_into("<II", record, 24, 256, len(record))
        large.write_bytes(record)
        assert not declared_length_issue(large, "MFT")
        large.write_bytes(record + record[:7])
        assert "7 of 4096" in declared_length_issue(large, "MFT")
        metrics = work / "metrics.csv"
        metrics.write_text('Total,ID,Event\n7,42,"two\nlines"\n3,45,other\n', encoding="utf-8")
        assert count_records(metrics, "EVTX") == 10
        for unsafe in ["../file", r"C:\file", r"\\server\share\file", "C/file:stream"]:
            try:
                evidence_file(root, unsafe)
            except ValueError:
                continue
            raise AssertionError(f"accepted unsafe path {unsafe}")
    print("Passed structural validation regressions for dirty hives, incomplete MFT records, primary files and empty channels.")


if __name__ == "__main__":
    main()
