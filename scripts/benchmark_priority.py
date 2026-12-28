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
"""Compare acquisition priorities on synthetic files in a temporary directory.

Run on a test host with a release binary. Each trial verifies the collection
outside the timed interval. Only the synthetic source and one output coexist.
"""

import argparse
import hashlib
import itertools
import json
import os
from pathlib import Path
import platform
import random
import shutil
import statistics
import subprocess
import tempfile
import time

MODES = {
    "normal-4": ["-w", "-q", "-T4"],
    "normal-2": ["-w", "-q", "-T2"],
    "background": ["-b", "-T4"],
}


def collect(binary, source, expected, mode):
    with tempfile.TemporaryDirectory(dir=source.parent, prefix="output-") as dest:
        cmd = [binary, "collect", "-d", source, "-o", dest, "-X", "--reserve-mib", "0",
               "-a", "windows.prefetch", "-P", *MODES[mode]]
        start = time.perf_counter()
        subprocess.run(cmd, check=True)
        elapsed = time.perf_counter() - start
        root, = Path(dest).iterdir()
        records = root / "Kumade"
        run = json.loads((records / "Run.json").read_text(encoding="utf-8"))
        if (run["LowPriorityRequested"] != (mode == "background")
                or run["AcquisitionWorkers"] != (4 if mode == "normal-4" else 2)):
            raise RuntimeError(f"Wrong acquisition settings for {mode}")
        if mode == "background" and run["PriorityAdjustments"]["Warnings"]:
            raise RuntimeError(f"Priority adjustments failed: {run['PriorityAdjustments']}")
        rows = [json.loads(row) for row in (records / "Manifest.jsonl").read_text(encoding="utf-8").splitlines()]
        hashes = {Path(row["RelativeOutputPath"]).name: row["SHA-256"] for row in rows}
        if len(rows) != len(expected) or hashes != expected:
            raise RuntimeError("Collected files do not match the synthetic input")
        subprocess.run([binary, "verify", root], stdout=subprocess.DEVNULL, check=True)
        return elapsed, run.get("PriorityAdjustments")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--files", type=int, default=256, help="Number of 2 MiB synthetic files")
    args = parser.parse_args()
    if args.files < 1:
        parser.error("--files must be positive")
    binary = args.binary.resolve(strict=True)
    print(platform.platform(), os.cpu_count(), "logical CPUs,", args.files, "x 2 MiB", flush=True)
    with tempfile.TemporaryDirectory(prefix="kumade-priority-") as tmp:
        # Keep space for the source, one complete collection and its metadata.
        source_mib = args.files * 2
        required_mib = 2 * source_mib + 64
        if shutil.disk_usage(tmp).free < required_mib * 1024 * 1024:
            parser.error(f"Need at least {required_mib} MiB free on the temporary volume")
        source = Path(tmp) / "C"
        folder = source / "Windows" / "Prefetch"
        folder.mkdir(parents=True)
        rng = random.Random(31)
        expected = {}
        for i in range(args.files):
            data = rng.randbytes(2 * 1024 * 1024)
            name = f"BENCH-{i:05}.pf"
            (folder / name).write_bytes(data)
            expected[name] = hashlib.sha256(data).hexdigest()
        samples = {mode: [] for mode in MODES}
        for mode in MODES:
            _, adjustments = collect(binary, source, expected, mode)
            print("Warm-up:", mode, adjustments, flush=True)
        # Balance warm caches and changes in host load across trial positions.
        for order in itertools.permutations(MODES):
            for mode in order:
                elapsed, _ = collect(binary, source, expected, mode)
                samples[mode].append(elapsed)
                print(f"{mode} {elapsed:.3f} s", flush=True)
        for mode, values in samples.items():
            median = statistics.median(values)
            change = median / statistics.median(samples["normal-4"]) - 1
            print(f"{mode}: median {median:.3f} s ({change:+.1%}), range {min(values):.3f}-{max(values):.3f} s")


if __name__ == "__main__":
    main()
