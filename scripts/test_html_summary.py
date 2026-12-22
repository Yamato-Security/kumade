#!/usr/bin/env python3
# Copyright (C) 2026 Shirofune Security Co., Ltd.
# SPDX-License-Identifier: RPL-1.5

"""Open a real standalone collection report with the runner's ChromeDriver."""

import argparse
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
import urllib.error
import urllib.request


def exercise(report, directory):
    # Use the WebDriver HTTP API directly. No browser packages or downloaded drivers.
    with subprocess.Popen(
        ["chromedriver", "--port=0"], stdout=subprocess.PIPE, text=True
    ) as driver:
        session = ""
        try:
            for line in driver.stdout:
                match = re.search(r"successfully on port (\d+)", line)
                if match:
                    port = int(match[1])
                    break
            else:
                raise RuntimeError("ChromeDriver did not start")

            client = urllib.request.build_opener(urllib.request.ProxyHandler({}))

            def send(path, data=None):
                url = f"http://127.0.0.1:{port}/session{session}{path}"
                request = urllib.request.Request(
                    url, headers={"Content-Type": "application/json"},
                    data=json.dumps(data).encode() if data is not None else None,
                    method="POST" if data is not None else "DELETE",
                )
                try:
                    with client.open(request, timeout=35) as response:
                        return json.load(response)["value"]
                except urllib.error.HTTPError as e:
                    raise RuntimeError(e.read().decode()) from e

            options = {"args": [
                "--headless", "--disable-background-networking", "--disable-dev-shm-usage",
                "--no-first-run", f"--user-data-dir={directory / 'profile'}",
            ]}
            session = "/" + send("", {"capabilities": {"alwaysMatch": {
                "browserName": "chrome", "goog:chromeOptions": options,
            }}})["sessionId"]
            send("/url", {"url": report.as_uri()})
            # Test the file as written, including CSP and asynchronous decompression.
            result = send("/execute/async", {"args": [], "script": r"""
                const done = arguments[0], get = s => document.querySelector(s);
                const all = s => Array.from(document.querySelectorAll(s));
                const check = (ok, why) => {if (!ok) throw new Error(why);};
                (async () => {
                    const deadline = performance.now() + 15000;
                    while (get('main').hidden) {
                        check(performance.now() < deadline, get('#notice').textContent);
                        await new Promise(r => setTimeout(r, 30));
                    }
                    check(!window.injected && !get('img'), 'unsafe catalog text');
                    check(get('#hostname').textContent === 'HOST01', 'host');
                    check(get('#totals strong').textContent === '2', 'duplicate count');
                    const bars = all('#bars .bar');
                    check(bars.length === 2, 'chart membership');
                    const title = bars[0].title;
                    check(title.includes('23 bytes read'), 'byte count');
                    bars[0].click();
                    check(all('#chips button').length === 1, 'chart selection');
                    check(all('#art-table tbody tr').length === 1, 'family filter');
                    get('#bars .bar').click();
                    check(all('#chips button').length === 0, 'chart deselection');
                    check(all('#art-table tbody tr').length === 3, 'overlapping matches');
                    get('#mode [data-key="files"]').click();
                    check(all('#art-table tbody tr').length === 2, 'unique records');
                    get('#art-table .linktext').click();
                    check(get('#drawer').open && get('#drawer-body').textContent.includes('東京'), 'file details');
                    get('#close-drawer').click();
                    get('#show-settings').click();
                    check(get('#drawer .red') && get('#drawer .green'), 'setting colors');
                    check(get('#providers').textContent.includes('No live inventory'), 'offline source');
                    check(!performance.getEntriesByType('resource').some(e => /^https?:/.test(e.name)), 'network request');
                })().then(() => done('ok'), e => done(String(e)));
            """})
            assert result == "ok", result
        finally:
            try:
                if session:
                    send("")
            finally:
                driver.terminate()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        source = root / "source"
        (source / "Windows").mkdir(parents=True)
        (source / "Windows" / "東京.pf").write_bytes(b"x" * 23)
        (source / "Windows" / "another.txt").write_bytes(b"123")
        catalog = root / "catalog.yml"
        catalog.write_text("""SchemaVersion: 1
Artifacts:
 - Id: one
   Name: '</script><img src=x onerror="window.injected=1">'
   Category: First
   Patterns: ['Windows/*.pf']
 - Id: two
   Name: Other
   Category: Second
   Patterns: ['Windows/*.txt']
 - Id: three
   Name: Also matches
   Category: Third
   Patterns: ['Windows/*.pf']
""", encoding="utf-8")
        report = root / "summary.html"
        subprocess.run(
            [args.binary.resolve(), "collect", "-b", "-X", "-P", "-c", "HOST01",
             "-d", source, "-C", catalog, "-o", root / "case", "-H", report, "--reserve-mib", "0"],
            check=True,
        )
        exercise(report, root)
    print("Standalone HTML summary opened and filtered successfully")


if __name__ == "__main__":
    main()
