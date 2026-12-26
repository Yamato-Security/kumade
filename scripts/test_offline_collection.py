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
"""Collect a synthetic offline Windows volume with a built binary, then verify it.

Covers directory output, ZIP output and `verify` on the extracted archive. Needs only
the Python standard library and no network access.
"""

import argparse
import csv
import hashlib
import json
import pathlib
import subprocess
import tempfile
import zipfile

# The default persistence hunt parses these inputs. Use the same small valid
# hives and event log as the Rust tests so a malformed input still fails CI.
FIXTURES = pathlib.Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "persistence"
FILES = {
    "Windows/Prefetch/APP.EXE-12345678.pf": b"synthetic prefetch",
    "Windows/System32/config/SYSTEM": (FIXTURES / "synthetic" / "SYSTEM").read_bytes(),
    "Windows/System32/winevt/Logs/Security.evtx": (FIXTURES / "task-creation.evtx").read_bytes(),
    "Users/test/NTUSER.DAT": (FIXTURES / "synthetic" / "NTUSER.DAT").read_bytes(),
    "Users/test/AppData/Roaming/Microsoft/Windows/Recent/日本語.lnk": b"synthetic shortcut",
}


def run(binary, *args):
    result = subprocess.run([str(binary), *map(str, args)], capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit(
            f"{' '.join(map(str, args))} exited with {result.returncode}\n{result.stdout}\n{result.stderr}"
        )
    return result.stdout


def check_collection(binary, root, label):
    """Every planned file is acquired byte for byte, and `verify` accepts the run."""
    hunt = json.loads((root / "ScanResults/PersistenceSummary.json").read_text(encoding="utf-8"))
    if hunt["Status"] != "Complete" or not hunt["Findings"]:
        raise SystemExit(f"{label}: the persistence hunt did not read the test hives")
    rows = [json.loads(line) for line in (root / "Kumade/Manifest.jsonl").read_text(encoding="utf-8").splitlines()]
    acquired = {}
    for row in rows:
        if row["Status"] != "Acquired":
            raise SystemExit(f"{label}: {row['SourcePath']} is {row['Status']}: {row['Reason']}")
        acquired[row["SourcePath"].replace("\\", "/")] = row
    for relative, data in FILES.items():
        matches = [row for path, row in acquired.items() if path.endswith("/C/" + relative)]
        if len(matches) != 1:
            raise SystemExit(f"{label}: {relative} was not collected exactly once")
        row = matches[0]
        stored = (root / row["RelativeOutputPath"]).read_bytes()
        if stored != data or row["SHA-256"] != hashlib.sha256(data).hexdigest():
            raise SystemExit(f"{label}: {relative} differs from its source")
    run(binary, "verify", root)
    print(f"{label}: {len(rows)} files collected and verified")


def check_catalogue_examples(binary, work):
    """Check both published selections against the same set of example paths."""
    checklist = pathlib.Path(__file__).resolve().parents[1] / "docs/collector-artifact-coverage.csv"
    source = work / "checklist" / "C"
    output = work / "checklist-plan"
    # Represent the supported raw NTFS streams by their exported filenames.
    exports = {
        r"$Extend\$UsnJrnl:$J": "$J",
        "$Secure:$SDS": "$SDS",
        r"$Extend\$RmMetadata\$TxfLog\$Tops:$T": "$T",
    }
    examples = set()
    expected = {}
    with checklist.open(encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            original = pathlib.PureWindowsPath(row["Example Windows path"])
            if original.anchor != "C:\\" or len(original.parts) < 2 or ".." in original.parts:
                raise ValueError(f"Expected a path under C:\\ in the checklist: {original}")
            relative = original.relative_to(original.anchor)
            target = source / exports.get(str(relative), relative.as_posix())
            if not target.resolve().is_relative_to(source.resolve()):
                raise ValueError(f"Example path escapes the test volume: {original}")
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as sample:
                # Planning reads the SYSTEM hive for the NTDS folders of windows.dc.
                sample.write(FILES.get(relative.as_posix(), b"example"))
            name = target.relative_to(source).as_posix()
            examples.add(name)
            if row["Kumade"] == "1":
                expected[name] = [row["Kumade catalog ID"]]
    run(binary, "collect-test", "-w", "-X", "-d", source, "-o", output)
    plan = json.loads((output / "Plan.json").read_text(encoding="utf-8"))
    actual = {entry["RelativePath"].replace("\\", "/"): entry["Artifacts"] for entry in plan["Files"]}
    if actual != expected or len(actual) != len(plan["Files"]):
        changed = sorted(k for k in actual.keys() | expected.keys() if actual.get(k) != expected.get(k))
        raise SystemExit(f"Checklist differs from the default plan or has duplicate entries: {changed}")
    print(f"Checked {len(actual)} default disk matches and catalog IDs against the comparison checklist")

    # An opt-in path can match multiple definitions but must only be planned once.
    output = work / "all-checklist-plan"
    run(binary, "collect-test", "-w", "-X", "-A", "-d", source, "-o", output)
    plan = json.loads((output / "Plan.json").read_text(encoding="utf-8"))
    paths = {entry["RelativePath"].replace("\\", "/") for entry in plan["Files"]}
    if paths != examples or len(paths) != len(plan["Files"]):
        raise SystemExit(f"Checklist differs from the -A plan or has duplicate entries: {sorted(paths ^ examples)}")
    print(f"Checked all {len(paths)} example paths with -A")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=pathlib.Path)
    args = parser.parse_args()
    binary = args.binary.resolve()
    with tempfile.TemporaryDirectory(prefix="kumade-offline-") as tmp:
        work = pathlib.Path(tmp)
        volume = work / "evidence" / "C"
        for relative, data in FILES.items():
            path = volume / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        print(run(binary, "--version").strip())
        check_catalogue_examples(binary, work)
        common = ["--no-wizard", "--quiet", "-d", volume, "--computer", "HOST01"]

        run(binary, "collect-test", "--allow-same-volume-output", "-d", volume, "--computer", "HOST01", "-o", work / "plan")
        if not any((work / "plan").rglob("Plan.json")):
            raise SystemExit("collect-test wrote no Plan.json")

        run(binary, "collect", "--allow-same-volume-output", *common, "-o", work / "directory")
        (root,) = [p for p in (work / "directory").iterdir() if p.is_dir()]
        check_collection(binary, root, "Directory output")

        archive = work / "archive" / "HOST01.zip"
        run(binary, "collect", "--allow-same-volume-output", *common, "--zip", archive)
        extracted = work / "extracted"
        with zipfile.ZipFile(archive) as z:
            if z.testzip() is not None:
                raise SystemExit("ZIP output has a damaged member")
            z.extractall(extracted)
        (root,) = [p for p in extracted.iterdir() if p.is_dir()]
        check_collection(binary, root, "ZIP output")


if __name__ == "__main__":
    main()
