#!/usr/bin/env python3
# Copyright (C) 2026 Shirofune Security Co., Ltd.
# SPDX-License-Identifier: RPL-1.5
"""Portable real SSH/SFTP roundtrip using only Python's standard library.

The same test runs on the local Windows VM and CI. Generated credentials stay in
memory and are never printed into the test output.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import queue
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import zipfile


def receiver(
    binary, parent, expires="60s", listen="127.0.0.1:0", allow_ips=(), sources=1
):
    arguments = [
        str(binary),
        "receive-sftp",
        "--listen",
        listen,
        "--output",
        str(parent),
        "--expires",
        expires,
        "--reserve-mib",
        "0",
        "--max-stored-gib",
        "1",
        "--max-uncompressed-gib",
        "1",
    ]
    if sources > 1:
        arguments.extend(["--collectors", str(sources)])
    for address in allow_ips:
        arguments.extend(["--allow-ip", address])
    process = subprocess.Popen(
        arguments,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    lines, events = [], queue.Queue()

    def read():
        for line in process.stdout:
            lines.append(line)
            events.put(line)
        events.put(None)

    threading.Thread(target=read, daemon=True).start()
    fields = {}
    accounts = {}
    source = None
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        line = events.get(timeout=20)
        if line is None:
            raise AssertionError(
                "Receiver exited before publishing connection information"
            )
        if line.startswith("Source:"):
            source = line.split(":", 1)[1].strip()
            accounts[source] = {}
        for key in (
            "SFTP receiver",
            "Evidence directory",
            "Temporary username",
            "Temporary password",
            "SSH fingerprint",
        ):
            if line.startswith(key + ":"):
                target = (
                    accounts[source] if source and key.startswith("Temporary ") else fields
                )
                target[key] = line.split(":", 1)[1].strip()
        if (
            sources > 1
            and len(accounts) == sources
            and all(len(account) == 2 for account in accounts.values())
            and {"SFTP receiver", "Evidence directory", "SSH fingerprint"} <= fields.keys()
        ):
            fields["Sources"] = accounts
            return process, fields, lines
        if sources == 1 and len(fields) == 5:
            return process, fields, lines
    raise AssertionError("Receiver startup timed out")


def check_allowlists(binary, root):
    cases = [
        ("127.0.0.1:0", "127.0.0.1", True),
        ("127.0.0.1:0", "::ffff:127.0.0.1", True),
        ("127.0.0.1:0", "127.0.0.2", False),
    ]
    # Some systems intentionally disable IPv6 or dual-stack sockets. Unit tests
    # always cover canonicalization; run the wire regression when available.
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as probe:
            probe.bind(("::", 0))
            dual_stack = probe.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY) == 0
    except OSError:
        dual_stack = False
    if dual_stack:
        cases.extend([
            ("[::]:0", "127.0.0.1", True),
            ("[::]:0", "::ffff:127.0.0.1", True),
            ("[::]:0", "127.0.0.2", False),
        ])
    for index, (listen, address, expected) in enumerate(cases):
        process, fields, _ = receiver(
            binary, root / f"allowlist-{index}", listen=listen, allow_ips=(address,)
        )
        try:
            port = int(fields["SFTP receiver"].rsplit(":", 1)[1])
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
                    accepted = client.recv(128).startswith(b"SSH-")
            except (ConnectionResetError, BrokenPipeError):
                accepted = False
            assert process.poll() is None, "Receiver exited during allowlist test"
            assert accepted == expected, f"Allowlist failed for {listen}, {address}"
        finally:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=10)


def check_image_zip(args, image, receipt, expected_exit, encrypted):
    """Verify a real receiver export without publishing loose image files."""
    args = list(args)
    binary = args[0]
    target = image.with_name("Case " + image.name)
    archive = Path(str(target) + ".zip")
    report = receipt.with_name("packaged.json")
    args[args.index(str(image))] = str(target)
    args[args.index(str(receipt))] = str(report)
    if encrypted:
        keys = receipt.parent / "keys"
        subprocess.run([binary, "create-encryption-keys", "-o", str(keys)], check=True, capture_output=True)
        args.extend(["-Z", str(keys / "encryption-key.pub")])
    else:
        args.append("--zip")
    result = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", timeout=120)
    assert result.returncode == expected_exit, result.stderr
    assert not target.exists() and not Path(str(target) + ".json").exists()
    assert not list(target.parent.glob(".kumade-image-*"))
    delivered = json.loads(report.read_text())
    assert delivered["AcquisitionState"] == json.loads(receipt.read_text())["AcquisitionState"]
    published = Path(str(archive) + ".age") if encrypted else archive
    # Refusing a repeat must not leave a new receipt behind.
    refused = report.with_name("duplicate.json")
    args[args.index(str(report))] = str(refused)
    original = hashlib.sha256(published.read_bytes()).digest()
    assert subprocess.run(args, capture_output=True).returncode == 2
    assert not refused.exists() and hashlib.sha256(published.read_bytes()).digest() == original
    if encrypted:
        assert not archive.exists()
        subprocess.run([binary, "decrypt", "-f", str(published), "-k",
                        str(keys / "private-encryption-key"), "-o", str(archive)],
                       check=True, capture_output=True, timeout=90)
    with zipfile.ZipFile(archive) as z:
        assert z.testzip() is None
        if image.suffix == ".e01":
            segments = delivered["E01"]["Segments"]
            assert z.namelist() == [s["File"] for s in segments] + [target.name + ".json"]
            internal = json.loads(z.read(target.name + ".json"))
            assert internal["Verified"] and internal["Segments"] == segments
            assert internal["MediaSHA256"] == delivered["E01"]["VirtualMediaSHA256"]
            for seg in segments:
                assert hashlib.sha256(z.read(seg["File"])).hexdigest() == seg["SHA256"]
        else:
            assert z.namelist() == [target.name]
            with z.open(target.name) as disk:
                assert disk.read(8) == b"vhdxfile"


def execute(binary):
    vhdx_export = "--vhdx <FILE>" in subprocess.check_output([str(binary), "verify-delivery", "--help"], text=True, encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix="kumade-receiver-test-") as temp:
        root = Path(temp)
        source = root / "C"
        prefetch = source / "Windows/Prefetch"
        prefetch.mkdir(parents=True)
        contents = {
            "DATA.pf": secrets.token_bytes(1024 * 1024),
            "SPARSE.pf": bytes(8 * 1024 * 1024),
            "CLOCK$.pf": b"reserved clock filename",
            "CONIN$.pf": b"reserved console input filename",
            "conout$.pf": b"reserved console output filename",
            "%43LOCK$.pf": b"literal encoding prefix must not collide",
        }
        restored_names = {
            "CLOCK$.pf": "%43LOCK$.pf",
            "CONIN$.pf": "%43ONIN$.pf",
            "conout$.pf": "%63onout$.pf",
            "%43LOCK$.pf": "%2543LOCK$.pf",
        }
        for name, data in contents.items():
            # Extended paths let Windows create the literal NTFS source names.
            path = str(prefetch.resolve() / name)
            if os.name == "nt" and not path.startswith('\\\\?\\'):
                path = '\\\\?\\' + path
            with open(path, "wb") as source_file:
                source_file.write(data)
        for compressed, partial in ((True, False), (False, False), (True, True)):
            mode = "partial" if partial else ("gzip" if compressed else "plain")
            expected_exit = 3 if partial else 0
            process, fields, lines = receiver(binary, root / mode)
            try:
                port = fields["SFTP receiver"].rsplit(":", 1)[1]
                staging = root / ("metadata-" + mode)
                staging.mkdir()
                report = root / (mode + ".html")
                arguments = [
                    str(binary),
                    "collect",
                    "--html-summary",
                    str(report),
                    "--allow-same-volume-output",
                    "-d",
                    str(source),
                    "--computer",
                    "TESTHOST",
                    "--case", "IR-042",
                    "--examiner", "A. Sato",
                    "--note", "First note",
                    "--note", "Second note",
                    "--artifact",
                    "windows.prefetch",
                    "--sftp",
                    "127.0.0.1",
                    "--sftp-port",
                    port,
                    "--sftp-user",
                    fields["Temporary username"],
                    "--sftp-host-key",
                    fields["SSH fingerprint"],
                    "--sftp-password-stdin",
                    "--sftp-staging-dir",
                    str(staging),
                    "--reserve-mib",
                    "0",
                    "--background" if partial else "--no-wizard",
                    "-T",
                    "4",
                ]
                if partial:
                    arguments.append("--memory")
                if not compressed:
                    arguments.append("--sftp-no-compression")
                wrong = arguments.copy()
                wrong[wrong.index(fields["SSH fingerprint"])] = "SHA256:" + "A" * 43
                failed = subprocess.run(
                    wrong,
                    input=fields["Temporary password"] + "\n",
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=30,
                )
                assert failed.returncode == 2, "Wrong host pin accepted"
                failed = subprocess.run(
                    arguments,
                    input="wrong-password\n",
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=30,
                )
                assert failed.returncode == 2, "Wrong password accepted"
                # A disconnected progress viewer must not interrupt delivery.
                # Exercise the receipt fallback on the uncompressed round trip.
                stdout = subprocess.PIPE
                if mode == "plain":
                    reader, stdout = os.pipe()
                    os.close(reader)
                try:
                    result = subprocess.run(
                        arguments,
                        input=fields["Temporary password"] + "\n",
                        stdout=stdout,
                        stderr=subprocess.PIPE,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=60,
                    )
                finally:
                    if mode == "plain":
                        os.close(stdout)
                if result.returncode != expected_exit:
                    raise AssertionError(
                        "Collection failed: "
                        + result.stderr.replace(
                            fields["Temporary password"], "[redacted]"
                        )
                    )
                assert fields["Temporary password"] not in (result.stdout or "") + result.stderr
                assert report.is_file()
                assert not list(staging.iterdir()), (
                    "Collector left local payload or metadata staging"
                )
                assert process.wait(timeout=60) == expected_exit, (
                    "Receiver failed its independent readback"
                )
                case = Path(fields["Evidence directory"])
                receipt = json.loads((case / "ReadbackReceipt.json").read_text())
                assert (
                    receipt["PayloadHashesVerified"]
                    and receipt["PayloadRecordsVerified"] == len(contents)
                )
                assert receipt["AcquisitionState"] == (
                    "Partial" if partial else "CompleteWithinSelectedPrototypeScope"
                )
                if partial:
                    assert result.stdout == "", "Background collection wrote to stdout"
                receipt_output = result.stderr if partial or mode == "plain" else result.stdout
                assert receipt["DeliverySHA256"] in receipt_output, (
                    "Server/collector delivery digests differ"
                )
                assert (
                    fields["Temporary password"]
                    not in (case / "Receiver.json").read_text()
                )
                delivery = receipt["DeliveryId"] + "-delivery.json"
                restored = root / ("restored-" + mode)
                verified = subprocess.run(
                    [
                        str(binary),
                        "verify-delivery",
                        "--incoming",
                        str(case / "incoming"),
                        "--delivery",
                        delivery,
                        "--delivery-sha256",
                        receipt["DeliverySHA256"],
                        "--receipt",
                        str(case / "SecondReceipt.json"),
                        "--restore",
                        str(restored),
                        "--max-uncompressed-gib",
                        "1",
                        "--uploader-revoked",
                    ],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=60,
                )
                assert verified.returncode == expected_exit, verified.stderr
                state = "Partial" if partial else "Complete"
                assert f"Acquisition state: {state}" in verified.stdout.splitlines()
                assert "Case ID: IR-042" in verified.stdout.splitlines()
                assert "Examiner: A. Sato" in verified.stdout.splitlines()
                assert [line for line in verified.stdout.splitlines() if line.startswith("Note: ")] == [
                    "Note: First note", "Note: Second note"
                ]
                for name, data in contents.items():
                    assert (
                        hashlib.sha256(
                            (restored / "C/Windows/Prefetch" / restored_names.get(name, name)).read_bytes()
                        ).digest()
                        == hashlib.sha256(data).digest()
                    )
                for image_type in (("vhdx", "e01") if vhdx_export else ()):
                    image = root / (f"{mode}.{image_type}")
                    receipt_dir = root / (f"{mode}-{image_type}-receipts")
                    image_receipt = receipt_dir / "ImageReceipt.json"
                    args = [str(binary), "verify-delivery", "--incoming", str(case / "incoming"),
                            "--delivery", delivery, "--delivery-sha256", receipt["DeliverySHA256"],
                            "--receipt", str(image_receipt), f"--{image_type}", str(image), "--uploader-revoked"]
                    if image_type == "e01":
                        for incompatible in (["--restore", str(root / "unused")], ["--vhdx", str(root / "unused.vhdx")]):
                            clash = subprocess.run(args + incompatible, capture_output=True, text=True, encoding="utf-8")
                            assert clash.returncode == 2 and "cannot be used with" in clash.stderr, clash.stderr
                    # A bad receipt destination must not strand the image. Retry
                    # the identical command once the missing parent exists.
                    rejected_path = subprocess.run(args, capture_output=True, text=True, encoding="utf-8")
                    assert rejected_path.returncode == 2 and "Cannot stage receipt" in rejected_path.stderr, rejected_path.stderr
                    assert not image.exists() and not image_receipt.exists()
                    receipt_dir.mkdir()
                    exported = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", timeout=90)
                    assert exported.returncode == expected_exit, exported.stderr
                    with image.open("rb") as stream:
                        signature = stream.read(8)
                        assert signature == (b"vhdxfile" if image_type == "vhdx" else b"EVF\x09\x0d\x0a\xff\0")
                    report = json.loads(image_receipt.read_text())
                    assert report["AcquisitionState"] == receipt["AcquisitionState"]
                    assert report[image_type.upper()]["Layout"] == "GPT-NTFS"
                    assert report[image_type.upper()]["LogicalSectorBytes"] == 512
                    if image_type == "e01":
                        segments = report["E01"]["Segments"]
                        assert len(segments) == 1
                        assert segments[0]["File"] == image.name
                        assert segments[0]["SHA256"] == hashlib.sha256(image.read_bytes()).hexdigest()
                    if mode != "plain":
                        check_image_zip(args, image, image_receipt, expected_exit, encrypted=partial)
                    refused = root / "RefusedReceipt.json"
                    args[args.index(str(image_receipt))] = str(refused)
                    assert subprocess.run(args, capture_output=True).returncode == 2
                    assert not refused.exists()
                incoming = root / ("corrupt-" + mode)
                shutil.copytree(case / "incoming", incoming)
                payload = next(incoming.glob("*-payload-*"))
                with payload.open("r+b") as f:
                    f.write(b"damaged")
                for format_name in (("vhdx", "e01") if vhdx_export else ("",)):
                    rejected = subprocess.run(
                        [
                            str(binary),
                            "verify-delivery",
                            "--incoming",
                            str(incoming),
                            "--delivery",
                            delivery,
                            "--delivery-sha256",
                            receipt["DeliverySHA256"],
                            "--receipt",
                            str(root / "MustNotExist.json"),
                            *([f"--{format_name}", str(root / f"MustNotExist.{format_name}")] if format_name else []),
                            "--uploader-revoked",
                        ],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=30,
                    )
                    assert (
                        rejected.returncode == 2
                        and not (root / "MustNotExist.json").exists()
                        and not (root / f"MustNotExist.{format_name}").exists()
                    )
            finally:
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=10)
        check_allowlists(binary, root)
        process, fields, lines = receiver(binary, root / "expired", "2s")
        try:
            assert process.wait(timeout=15) == 3
            case = Path(fields["Evidence directory"])
            assert not (case / "ReadbackReceipt.json").exists()
            assert (
                json.loads((case / "ReceiverInterrupted.json").read_text())["Status"]
                == "Expired"
            )
        finally:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=10)
    print(
        "PASS: built-in SSH/SFTP gzip/plain roundtrips, host pin, password rejection, no local payload staging, device-name encoding, IP allowlists, native readback/restore, corruption rejection and expiry"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    execute(parser.parse_args().binary.resolve(strict=True))
