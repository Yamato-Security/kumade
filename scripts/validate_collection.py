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
"""Check core Windows artifacts with Juntei and Hayabusa. See docs/output/analysis.md."""
import argparse
import csv
import json
import ntpath
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import zlib
from collections import Counter
from pathlib import Path, PureWindowsPath

# Each command takes one file. Registry Read also replays available sibling logs.
PARSERS = {
    "Registry": ("parse-registry", "read"),
    "MFT": ("parse-ntfs", "mft"),
    "LNK": ("parse-file", "lnk"),
    "Prefetch": ("parse-file", "prefetch"),
    "EVTX": ("eid-metrics",),
}
SYSTEM_HIVES = {"system", "software", "sam", "security", "default"}
FIELDS = ["ObservationId", "SourceId", "SourcePath", "RelativeOutputPath", "AcquisitionStatus",
          "Family", "Parser", "Result", "Records", "Detail"]


def family_of(row):
    if row["StreamName"]:
        return None
    source = PureWindowsPath(row["SourcePath"])
    name = source.name.lower()
    system_hive = name in SYSTEM_HIVES and (
        source.parent.name.lower() in {"config", "regback"} or
        "windows.registry.system" in row["ArtifactIds"].split(";"))
    if system_hive or name in {"ntuser.dat", "usrclass.dat", "amcache.hve"}:
        return "Registry"
    if name == "$mft":
        return "MFT"
    return {".lnk": "LNK", ".evtx": "EVTX", ".pf": "Prefetch"}.get(PureWindowsPath(name).suffix)


def empty_file_result(source_path):
    source = PureWindowsPath(source_path)
    if source.name.lower() in SYSTEM_HIVES and source.parent.match("Windows/System32/config/RegBack"):
        return "Empty", 0, "Zero-byte RegBack backup placeholder"
    return "Failed", 0, "Primary evidence file has 0 bytes"


def evidence_file(root, relative):
    if not isinstance(relative, str) or not relative:
        raise ValueError("missing relative payload path")
    parts = relative.replace("\\", "/").split("/")
    path = root
    for part in parts:
        reserved = (ntpath.isreserved(part) if hasattr(ntpath, "isreserved")
                    else PureWindowsPath(part).is_reserved())
        if part in ("", ".", "..") or ":" in part or part.rstrip(". ") != part or reserved:
            raise ValueError("unsafe manifest path")
        path = path / part
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("linked evidence path")
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("expected a regular file")
    return path


def diagnostics(log):
    # Hayabusa can exit zero even after failing to open an EVTX. Juntei can
    # produce usable rows alongside damaged entries. Preserve the first reason.
    with log.open(encoding="utf-8", errors="replace") as lines:
        for line in lines:
            line = re.sub(r"\x1b\[[0-9;]*m", "", line).strip()
            if re.match(r"^(\[(ERROR|WARN(?:ING)?)\]|Could not parse\b|Error:)", line, re.I):
                return line[:450]
            if line.startswith(("Damaged entries:", "Damaged keys and values:", "With problems:",
                                "Dirty hives whose transaction logs were not applied")):
                if any(int(n.replace(",", "")) for n in re.findall(r"\d[\d,]*", line)):
                    return line[:450]
    return ""


def count_records(path, family):
    # CSV may contain quoted multiline values. EVTX metrics has one row per
    # event ID and channel, with the number of events in Total.
    header = {"EVTX": "Total", "Registry": "KeyPath", "MFT": "EntryNum",
              "Prefetch": "ExecutableName", "LNK": "SourceFile"}[family]
    with path.open(encoding="utf-8-sig", newline="") as source:
        reader = csv.DictReader(source, strict=True)
        if header not in (reader.fieldnames or []):
            raise ValueError(f"missing parser CSV column {header}")
        if family == "EVTX":
            return sum(int(row[header].replace(",", "")) for row in reader)
        return sum(1 for _ in reader)


def declared_length_issue(path, family):
    # A parser can recover complete records and silently ignore the lost tail.
    if family not in {"EVTX", "Registry", "MFT"}:
        return ""
    with path.open("rb") as src:
        header = src.read(64)
        size = src.seek(0, 2)
    if family == "MFT":
        if not header.startswith(b"FILE") or len(header) < 32:
            return "Cannot determine MFT record size from the first FILE header"
        used, record_size = struct.unpack_from("<II", header, 24)
        if record_size < 256 or record_size & (record_size - 1) or not 32 <= used <= record_size:
            return "Invalid MFT record size in the first FILE header"
        tail = size % record_size
        if tail:
            return f"Incomplete trailing MFT record: {tail} of {record_size} bytes"
        return ""
    if family == "EVTX" and header.startswith(b"ElfFile\x00") and len(header) >= 44:
        header_block = int.from_bytes(header[40:42], "little")
        chunks = int.from_bytes(header[42:44], "little")
        minimum = header_block + chunks * 65536
    elif family == "Registry" and header.startswith(b"regf") and len(header) >= 44:
        minimum = 4096 + int.from_bytes(header[40:44], "little")
    else:
        return ""
    if size < minimum:
        return f"Header declares at least {minimum} bytes; the stored file has {size}"
    return ""


def empty_evtx_channel(path):
    # Confirm the recognizable, initialized Windows empty-channel layout. A
    # zero count alone can also mean a damaged log or an unreadable chunk.
    with path.open("rb") as src:
        size = src.seek(0, 2)
        if size < 4096 + 65536 or (size - 4096) % 65536:
            return False
        src.seek(0)
        header = src.read(128)
        if len(header) != 128 or header[:8] != b"ElfFile\0":
            return False
        first, last, next_id, header_size, minor, major, block, chunks = struct.unpack_from(
            "<QQQIHHHH", header, 8)
        if ((first, last, next_id, header_size, major, block, chunks) != (0, 0, 1, 128, 3, 4096, 1)
                or minor not in (1, 2) or zlib.crc32(header[:120]) != int.from_bytes(header[124:], "little")):
            return False
        src.seek(block)
        chunk = src.read(512)
        if len(chunk) != 512 or chunk[:8] != b"ElfChnk\0":
            return False
        # Empty record ranges use -1 sentinels. The next record would start
        # at byte 512. Bytes beyond that offset are slack, outside the records.
        if struct.unpack_from("<qqqqIIII", chunk, 8) != (1, -1, -1, -1, 128, 0, 512, 0):
            return False
        if zlib.crc32(chunk[:120] + chunk[128:]) != int.from_bytes(chunk[124:128], "little"):
            return False
        # Some logs have extra preallocated space. A second populated chunk
        # contradicts the empty header, even if Hayabusa emitted zero rows.
        src.seek(block + 65536)
        return all(not data.strip(b"\0") for data in iter(lambda: src.read(65536), b""))


def parse_one(path, family, program, work):
    # One scratch directory per file. Late errors never reuse a sibling's output.
    with tempfile.TemporaryDirectory(dir=work) as directory:
        scratch = Path(directory)
        result = scratch / "records.csv"
        log = scratch / "parser.log"
        args = [program, *PARSERS[family], "-f", path, "-o", result, "-q", "-K"]
        args += ["-v", "-Q", "--threads", "1"] if family == "EVTX" else ["-t", "csv"]
        with log.open("wb") as output:
            run = subprocess.run(args, cwd=scratch, stdout=output, stderr=subprocess.STDOUT)
        issue = diagnostics(log) or declared_length_issue(path, family)
        if run.returncode:
            return "Failed", 0, f"Parser exit {run.returncode}. {issue}".strip()
        if not result.is_file():
            return "Failed", 0, issue or "Parser did not produce its CSV"
        records = count_records(result, family)
        if issue:
            return ("Review" if records else "Failed"), records, issue
        if not records:
            if family == "EVTX" and empty_evtx_channel(path):
                return "Empty", 0, "Initialized EVTX channel with no active records"
            return "NoRecords", 0, "Parser emitted no records; inspect the file"
        return "Parsed", records, ""


def tool_path(value):
    located = shutil.which(value)
    if not located:
        raise ValueError(f"executable not found: {value}")
    return Path(located).resolve(strict=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("collection", type=Path, help="verified Kumade collection directory")
    parser.add_argument("--output", required=True, type=Path, help="new report directory outside the collection")
    parser.add_argument("--juntei", default="juntei")
    parser.add_argument("--hayabusa", default="hayabusa")
    parser.add_argument("--require", nargs="+", choices=PARSERS, default=[],
                        help="require at least one positively parsed file in each named family")
    args = parser.parse_args()
    csv.field_size_limit(2**31 - 1)
    root = args.collection.resolve(strict=True)
    # Kumade keeps its records in a Kumade folder; version 1.1 and earlier kept them at the root.
    records = "" if (root / "Manifest.jsonl").is_file() and not (root / "Kumade/Manifest.jsonl").is_file() else "Kumade/"
    manifest = evidence_file(root, records + "Manifest.jsonl")
    output = args.output.resolve()
    if output.is_relative_to(root):
        parser.error("output must be outside the collection")
    juntei, hayabusa = map(tool_path, (args.juntei, args.hayabusa))
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    passed = Counter()
    issues = 0
    with manifest.open(encoding="utf-8-sig") as rows, (output / "Validation.csv").open(
            "x", encoding="utf-8", newline="") as target:
        writer = csv.writer(target)
        writer.writerow(FIELDS)
        for number, line in enumerate(rows, 1):
            try:
                row = json.loads(line)
                family = family_of(row)
                status = row["Status"]
                relative = row["RelativeOutputPath"]
                tool = "Hayabusa" if family == "EVTX" else "Juntei" if family else ""
                if not family:
                    result, count, detail = "NotChecked", "", "Outside the supported validation profile"
                elif status not in {"Acquired", "Transferred", "Partial"}:
                    result, count, detail = "NotAcquired", "", row["Reason"]
                else:
                    try:
                        path = evidence_file(root, relative)
                        if path.stat().st_size == 0:
                            result, count, detail = empty_file_result(row["SourcePath"])
                        else:
                            if family == "Registry":
                                # Juntei can open these beside the hive for read-only replay.
                                for ext in (".LOG", ".LOG1", ".LOG2"):
                                    try:
                                        evidence_file(root, str(relative) + ext)
                                    except FileNotFoundError:
                                        pass
                            program = hayabusa if family == "EVTX" else juntei
                            result, count, detail = parse_one(path, family, program, output)
                    except (ValueError, OSError, csv.Error) as exc:
                        result, count, detail = "Failed", "", str(exc)
                    if status == "Partial" and result in {"Parsed", "Empty"}:
                        result, detail = "Review", f"Partial acquisition. {detail or 'Parser emitted records.'}"
                if result == "Parsed":
                    passed[family] += 1
                if result in {"Failed", "Review", "NoRecords"} or (family and status in {"Partial", "Failed"}):
                    issues += 1
                writer.writerow([row["ObservationId"], row["SourceId"], row["SourcePath"], relative,
                                 status, family, tool, result, count, detail])
            except (KeyError, TypeError, ValueError) as exc:
                raise ValueError(f"Invalid Manifest.jsonl row {number}: {exc}") from exc
    print(f"Report: {output / 'Validation.csv'}")
    for family in PARSERS:
        print(f"{family}: {passed[family]} file(s) with parsed records")
    missing = [family for family in args.require if not passed[family]]
    if missing:
        print("No positively parsed files for: " + ", ".join(missing), file=sys.stderr)
    if issues:
        print(f"Manifest rows requiring review: {issues}", file=sys.stderr)
    if not sum(passed.values()):
        print("No supported file produced a clean record.", file=sys.stderr)
    return int(bool(issues or missing or not sum(passed.values())))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, csv.Error) as error:
        sys.exit(f"Validation error: {error}")
