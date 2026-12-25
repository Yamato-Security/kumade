#!/usr/bin/env python3
# Copyright (C) 2026 Shirofune Security Co., Ltd.
# SPDX-License-Identifier: RPL-1.5

"""Open a real standalone collection report with the runner's ChromeDriver."""

import argparse
import base64
import gzip
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
import urllib.error
import urllib.request


def encoded(data):
    return base64.b64encode(gzip.compress(json.dumps(data).encode())).decode()


def omitted_tables(report):
    """Model missing system and process tables without changing any executable JS."""
    html = report.read_text(encoding="utf-8")
    match = re.search(r'id="context">([^<]+)</script>', html)
    context = json.loads(gzip.decompress(base64.b64decode(match[1])))
    assert context["omissions"] == []
    for name in ("HostInfo", "Processes", "Services"):
        path = f"LiveInfo/{name}.json"
        context["providers"].append(dict(
            Provider=name, Status="Success", OutputFile=path, Rows=1, Bytes=60,
            StartedUtc="2026-12-01T00:00:00Z",
        ))
        if name != "Services":
            context["omissions"].append(dict(file=path, unverified=True, reason="SHA-256 mismatch"))

    context["scans"]["files"] = {"status": "Success", "matches": 1, "detections": 1}
    context["omissions"].append(dict(
        file="ScanResults/YaraFileDetections.csv", unverified=True, reason="SHA-256 mismatch"
    ))

    table = [["Computer", "CollectedUtc", "Provider", "Name"],
             [["HOST01", "2026-12-01T00:00:00Z", "Services", "VerifiedService"]]]
    html = html[:match.start(1)] + encoded(context) + html[match.end(1):]
    block = f'<script type="application/octet-stream" id="live-2">{encoded(table)}</script>'
    output = report.with_name("incomplete.html")
    output.write_text(html.replace("<script>", block + "<script>", 1), encoding="utf-8")
    return output


def alert_tables(report, review_only=False, offline=False):
    """Model a scan with three sources and a second host with the same path."""
    html = report.read_text(encoding="utf-8")

    def read(key):
        m = re.search(f'id="{key}">([^<]+)</script>', html)
        return json.loads(gzip.decompress(base64.b64decode(m[1])))

    context, run = read("context"), read("run")
    run["summary"]["ProcessScanStatus"] = "Partial"
    context["sources"][0].update(id="C", root="\\\\?\\C:\\", live=True, computer="HOST01")
    context["scans"].update(
        files=dict(status="Success", matches=1, detections=1),
        process=dict(matches=2, detections=2, incomplete=1),
        persistence=dict(status="Complete", alerts=1, findings=9, needsReview=7, inventory=1),
    )
    if offline:
        context["sources"][0].update(live=False, root="evidence/C", computer="Acquisition17")
        context["scans"]["persistence"]["computer"] = "HOST01"
    if review_only:
        run["summary"]["ProcessScanStatus"] = None
        context["scans"] = dict(persistence=dict(status="Complete", alerts=0, findings=8, needsReview=7, inventory=1))
    for name, data in (("run", run), ("context", context)):
        html = re.sub(rf'(id="{name}">)[^<]+', lambda m: m[1] + encoded(data), html)
    unsafe = '</script><img src=x onerror="window.injected=1">'
    target = r"C:\Windows\Example.exe"
    reference = "https://github.com/example/rules//blob/efe10/main.yar#L8-L21"
    hit = dict(Rule="MemoryRule", PID="202", ImagePath=target, ProcessName="Example.exe",
               Level="Critical", Score="75", Quality="-9", ScanStatus="Scanned",
               Metadata=json.dumps(dict(description=unsafe, severity="critical", reference=reference,
                   unsafe="javascript:alert(1) file:///secret https://person:secret@example.com")),
               MatchLocations=json.dumps([dict(Pattern="$a", Address="0xFEED", Length=4, XorKey=0)]))
    tables = {
        "files": [dict(
            Computer="Acquisition17" if offline else "HOST01", SourceId="C", FilePath="windows/example.exe",
            Signed="Yes", Publisher="Example", SignerGroup="Other", ForgeTier="Core", ScanPackage="Full",
            Rule="DiskRule", Level="High", Score="80", Quality="80", SHA256="abc123",
            ObservationId=read("rows-0")[0]["ObservationId"], Metadata="{}", MatchLocations="[]",
        )],
        "process": [
            dict(hit, Computer="host01", Signed="Yes", OriginalFileName="Genuine.exe", Publisher="Microsoft Corporation",
                 SHA256="c"*64, ImpHash="1"*32, SignerGroup="Microsoft", ForgeTier="Extended", ScanPackage="Full"),
            dict(hit, Computer="HOST02", PID="404", Metadata="{}", Level="Unrated", Score="", Quality="",
                 ForgeTier="Full", ScanPackage="Full"),
        ],
        "persistence": [dict(
            Comp="HOST01", CheckID="test", Technique="Startup",
            Path="Test", Value=target, ResolvedPath="Windows/Example.exe",
            TargetSourceId="C", ResolutionStatus="collected", SHA256="a"*64, Disposition="Alert",
            Severity="MEDIUM", ProfileSeverity="MEDIUM", TriageReason="Specific indicator",
            Description=unsafe, MitreID="T0000",
        )],
    }
    review = dict(tables["persistence"][0], Disposition="Review", TriageReason="Unknown registration",
                  Technique="Review item", Path="First entry", ResolvedPath="Windows/Related.exe")
    if review_only:
        tables = {"persistence": []}
    tables["persistence"].extend([
        review, dict(review, Path="Second entry", ResolvedPath="windows/related.EXE"),
        dict(review, Comp="HOST02"), dict(review, TargetSourceId="snapshot"),
        dict(review, SHA256="b"*64), dict(review, SHA256=""), dict(review, SHA256=""),
        dict(review, Severity="INFO", Disposition="Inventory", TriageReason="Known registration"),
    ])
    blocks = "".join(
        f'<script type="application/octet-stream" id="alerts-{k}">{encoded(v)}</script>'
        for k, v in tables.items()
    )
    output = report.with_name("alerts.html")
    output.write_text(html.replace("<script>", blocks + "<script>", 1), encoding="utf-8")
    return output


def sigma_reports(binary, root):
    """Use the actual parser and bundled rules for both entry points."""
    web = root / "web"
    site = web / "inetpub/logs/LogFiles/W3SVC1"
    http = web / "Windows/System32/LogFiles/HTTPERR"
    for folder in (site, http):
        folder.mkdir(parents=True)
    (site / "u_ex261225.log").write_text(
        "#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query cs(User-Agent) sc-status\n"
        "2026-12-25 00:01:02 192.0.2.5 GET /test/.git/config - browser 200\n"
        "2026-12-25 00:02:03 192.0.2.6 GET /.env - browser 404\n",
        encoding="utf-8")
    (http / "httperr1.log").write_text(
        "#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason s-queuename\n"
        "2026-12-25 00:05:01 192.0.2.7 53311 192.0.2.1 80 HTTP/1.1 GET /.git/config 400 1 BadRequest -\n",
        encoding="utf-8")
    for standalone, command in [(True, ["sigma-scan", "-q"]), (False, [
            "collect", "-b", "-X", "-P", "-a", "windows.iis", "--reserve-mib", "0"])]:
        out = root / command[0]
        report = out.with_suffix(".html")
        subprocess.run([binary, *command, "-c", "WEB01", "-d", web, "-o", out, "-H", report], check=True)
        yield standalone, report if standalone else alert_tables(report)


def check_sigma(send, standalone, report):
    send("/url", {"url": report.as_uri()})
    result = send("/execute/async", {"args": [standalone], "script": r"""
        const [standalone, done] = arguments;
        const get = s => document.querySelector(s), all = s => [...document.querySelectorAll(s)];
        const check = (ok, why) => {if (!ok) throw new Error(why);};
        const rows = () => all("#alert-rows tbody tr");
        const choose = (id,value) => { get(id).value=value; get(id).dispatchEvent(new Event("change")); };
        const safe = a => a.target==="_blank" && a.relList.contains("noopener") &&
            a.relList.contains("noreferrer") && a.referrerPolicy==="no-referrer" && /^https?:$/.test(a.protocol);
        (async () => {
            for (let i=0; i<400 && get("main").hidden; i++) await new Promise(r => setTimeout(r,30));
            check(!get("main").hidden,get("#notice").textContent);
            if (standalone) {
                check(!get("#artifacts") && !get("#live") && get("#totals").textContent.includes("Matched rules"),
                    "standalone report should have only scan data");
            } else {
                check(rows().length===8 && get("#sigma-summary").textContent.includes("Matches 4"),"mixed results");
                get("#alert-sources button:last-child").click();
                check(get("#forge-filters").hidden && get("#signer-filters").hidden,"YARA controls on Sigma");
            }
            check(rows().length===4 && all("#alert-rows a.open-rule").length===4 &&
                get("#alert-rows").textContent.includes("Client IP"), "Sigma table");
            check(all("a[href]:not([href^='#'])").every(safe),"unsafe anchors");
            choose("#alert-level","High");
            check(rows().length===1 && get(".alert-ring strong").textContent==="1","filter high");
            choose("#alert-level","Medium");
            check(rows().length===2,"switch level directly");
            choose("#sigma-log-type","HTTPERR");
            check(rows().length===1 && rows()[0].textContent.includes("192.0.2.7"),"level and log type");
            const a = get("#alert-rows a.open-rule");
            check(/\/iis-sigma-rules\/blob\/v[^/]+\/rules\/sigmahq\/web_source_code_enumeration\.yml$/.test(a.href),
                "bundled YAML");
            a.addEventListener("click",e=>e.preventDefault(),{once:true});
            a.click();
            check(!get("#drawer").open && rows().length===1,"rule click also selected row");
            get("#alert-rows .linktext").click();
            check(get("#drawer").open && get("#drawer-body").textContent.includes("BadRequest"),"request context");
            const links = all("#drawer-body a");
            check(links.some(a => a.href.includes("/SigmaHQ/sigma/blob/") &&
                a.href.endsWith("web_source_code_enumeration.yml")) && links.every(safe),"original rule");
            check(!!get("#drawer .view-manifest")!==standalone,"manifest link");
            if (!standalone) {
                get("#drawer .view-manifest").click();
                check(get("#drawer").textContent.includes("httperr1.log"),"corresponding manifest row");
            }
            get("#close-drawer").click();
            get("#alert-tools .reset").click();
            check(rows().length===(standalone ? 4 : 8) && !get("#alert-level").value &&
                !get("#sigma-log-type").value, "clear all Sigma filters");
            check(!performance.getEntriesByType("resource").some(e=>/^https?:/.test(e.name)),"unexpected request");
        })().then(() => done("ok"), e => done(String(e)));
    """})
    assert result == "ok", result


def exercise(report, directory, sigma):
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
                    check(get('#report-warning').hidden, 'unexpected integrity warning');
                    check(get('#alert-content').hidden && get('#alert-count').hidden, 'disabled scans');
                    check(get('#alert-summary').textContent.includes('No alert results available'), 'no coverage');
                    check(get('#totals strong').textContent === '2', 'duplicate count');
                    const bars = all('#bars .bar');
                    check(bars.length === 2, 'chart membership');
                    const title = bars[0].title;
                    check(title.startsWith('First · ') && title.includes('23 bytes read'), 'stable attribution');
                    bars[0].click();
                    check(all('#chips button').length === 1, 'chart selection');
                    check(all('#art-table tbody tr').length === 1, 'family filter');
                    get('#bars .bar').click();
                    check(all('#chips button').length === 0, 'chart deselection');
                    check(all('#art-table tbody tr').length === 3, 'overlapping matches');
                    get('#shared-matches').click();
                    check(all('#bars .bar').length === 3, 'reveal another matching category');
                    const bar = name => all('#bars .bar').find(b => b.querySelector('.bar-title').textContent === name);
                    bar('Third').click();
                    bar('First').click();
                    get('#mode [data-key="files"]').click();
                    check(get('#scope-note').textContent.startsWith('1 collected · 23 bytes read'), 'shared selection counted twice');
                    check(all('#art-table tbody tr').length === 1, 'shared selection has duplicate rows');
                    get('#reset').click();
                    get('#shared-matches').click();
                    check(all('#bars .bar').length === 2, 'reset shared mode');
                    check(all('#art-table tbody tr').length === 2, 'unique records');
                    get('#art-table .linktext').click();
                    check(get('#drawer').open && get('#drawer-body').textContent.includes('東京'), 'file details');
                    get('#close-drawer').click();
                    get('#show-settings').click();
                    check(get('#drawer .red') && get('#drawer .green'), 'setting colors');
                    all('#drawer .topic-settings .jump').find(b => b.textContent.trim() === 'Third').click();
                    check(!get('#drawer').open && all('#art-table tbody tr').length === 1, 'choice filter');
                    get('#mode [data-key="files"]').click();
                    check(get('#scope-note').textContent.startsWith('1 collected · 23 bytes read'), 'choice includes shared files');
                    check(get('#providers').textContent.includes('No live inventory'), 'offline source');
                    check(!performance.getEntriesByType('resource').some(e => /^https?:/.test(e.name)), 'network request');
                })().then(() => done('ok'), e => done(String(e)));
            """})
            assert result == "ok", result
            send("/url", {"url": omitted_tables(report).as_uri()})
            result = send("/execute/async", {"args": [], "script": r"""
                const done = arguments[0], get = s => document.querySelector(s);
                async function waitFor(predicate) {
                    const end = performance.now()+10000;
                    while (!predicate()) {
                        if (performance.now()>end) throw new Error(get('#notice').textContent);
                        await new Promise(r => setTimeout(r, 25));
                    }
                }
                (async () => {
                    await waitFor(() => !get("main").hidden);
                    const warning = get("#report-warning");
                    if (warning.hidden || !warning.textContent.includes("LiveInfo/Processes.json") ||
                        !warning.textContent.includes("SHA-256 mismatch") ||
                        !get("#result-state").classList.contains("integrity")) throw new Error("no integrity alert");
                    if (get("#hostname").textContent !== "HOST01" ||
                        !get(".dataset").textContent.includes("Unavailable") ||
                        !get("#provider-count").textContent.includes("1 of 3")) throw new Error("wrong table status");
                    if (!get("#alert-sources").textContent.includes("Unavailable")) throw new Error("missing scan treated as zero");
                    get('[title="Services · Success"]').click();
                    await waitFor(() => get(".dataset").textContent.includes("VerifiedService"));
                })().then(() => done("ok"), e => done(String(e)));
            """})
            assert result == "ok", result

            send("/url", {"url": alert_tables(report).as_uri()})
            result = send("/execute/async", {"args": [], "script": r"""
                const done = arguments[0], get = s => document.querySelector(s);
                const check = (ok, why) => { if (!ok) throw new Error(why); };
                const wait = ms => new Promise(resolve => setTimeout(resolve,ms));
                const rows = () => document.querySelectorAll("#alert-rows tbody tr").length;
                (async () => {
                    for (let i=0; i<300 && get("main").hidden; i++) await wait(30);
                    check(!get("main").hidden,get("#notice").textContent);
                    check(rows()===4 && get("#alert-count").textContent==="4","alert count");
                    get("#show-settings").click();
                    const settings = [...document.querySelectorAll("#drawer-body .setting")];
                    check(settings.length && settings.every(x=>x.textContent.endsWith(": "+x.querySelector("strong").textContent)),
                        "compact collection settings");
                    get("#close-drawer").click();
                    const headings=[...document.querySelectorAll("#alert-rows th")].map(x=>x.textContent);
                    check(headings[headings.findIndex(h=>h.includes("Quality"))+1].includes("Signed"),"signature column");
                    const signed = headings.findIndex(h=>h.includes("Signed"));
                    check(["OriginalFileName","Publisher","SHA256","ImpHash"].every((s,i)=>headings[i+signed+1].includes(s)),
                        "PE columns");
                    check(get("#alert-rows").textContent.includes("Genuine.exe") &&
                        get("#alert-rows").textContent.includes("1".repeat(32)),"PE metadata");
                    const panel = get("#alert-rows .grid");
                    check(panel.scrollWidth>panel.clientWidth && document.documentElement.scrollWidth<=window.innerWidth,
                        "scroll in the table only");
                    for (let i=0; i<100 && get(".columns-nav button:last-child").disabled; i++) await wait(20);
                    get(".columns-nav button:last-child").click();
                    check(panel.scrollLeft>0,"scroll to hashes");
                    get(".columns-nav button:first-child").click();
                    check(panel.scrollLeft===0,"scroll back to rules");
                    const tier = t => get("#show-tier-"+t);
                    check(headings.some(h=>h.includes("Forge tier")) &&
                        ["Core","Extended","Full"].every(t=>get("#alert-rows .tier-"+t) &&
                            tier(t.toLowerCase()).checked),"show all three tiers");
                    tier("full").click();
                    check(rows()===3 && !get("#alert-rows").textContent.includes("404") &&
                        get(".alert-ring strong").textContent==="3" && get("#alert-count").textContent==="4" &&
                        get("#forge-filters small").textContent.includes("1 hidden"),"hide Full additions only");
                    get("#hide-microsoft-signed").click();
                    check(rows()===2 && get("#alert-rows .tier-Core") &&
                        !get("#alert-rules").textContent.includes("MemoryRule"),"intersect signer and tier filters");
                    get("#hide-microsoft-signed").click();
                    get("#forge-filters button:first-of-type").click();
                    check(rows()===2 && get("#alert-rows").textContent.includes("Startup") &&
                        !tier("extended").checked && !tier("full").checked,"Core only retains persistence");
                    tier("core").click();
                    check(rows()===1 && get("#alert-rows").textContent.includes("Startup"),"hide every YARA tier");
                    get("#forge-filters button:last-of-type").click();
                    check(rows()===4,"show all tiers");
                    tier("extended").click();
                    get("#alert-tools .reset").click();
                    check(rows()===4 && tier("extended").checked,"reset tiers");
                    get("#hide-microsoft-signed").click();
                    check(rows()===3 && !get("#alert-rows").textContent.includes("PID 202") &&
                        get(".alert-ring strong").textContent==="3","hide Microsoft");
                    get("#hide-other-signed").click();
                    check(rows()===2 && get("#alert-rows").textContent.includes("404") &&
                        get("#alert-rows").textContent.includes("Startup") && get("#alert-count").textContent==="4" &&
                        get("#signer-filters small").textContent.includes("2 hidden"),"retain unknown and hunter rows");
                    get("#hide-microsoft-signed").click();
                    check(rows()===3 && !get("#alert-rules").textContent.includes("DiskRule"),"hide other publishers only");
                    get("#alert-tools .reset").click();
                    check(rows()===4 && !get("#signer-filters input:checked"),"reset signature filters");
                    check(get("#alert-rows td").textContent==="Critical","severity order");
                    get("#alert-rows .linktext").click();
                    const body = get("#drawer-body").textContent;
                    const link = get("#drawer-body a.web-reference");
                    check(link && link.href==="https://github.com/example/rules/blob/efe10/main.yar#L8-L21" &&
                        link.target==="_blank" && link.rel.includes("noreferrer") &&
                        [...document.querySelectorAll("#drawer-body a.web-reference")].every(n=>n.href===link.href),
                        "safe rule references");
                    check(body.includes("severity = critical") && body.includes("-9"),"rule rating");
                    check(get("#drawer-body .tier-Extended") && body.includes("Scanned package") &&
                        body.includes("Full"),"rule tier and scanned package");
                    check(body.includes("0xFEED") && body.includes("<img") && !get("img") && !window.injected,"safe details");
                    get("#close-drawer").click();
                    get("#alert-paths button").click();
                    check(rows()===3 && !get("#alert-rows").textContent.includes("404"),"cross-scan path, same host only");
                    get("#alert-sources button:nth-child(4)").click();
                    check(rows()===1 && get("#alert-rows").textContent.includes("T0000") &&
                        get("#forge-filters").hidden,"hunter records");
                    get("#alert-rows .linktext").click();
                    check(!get("img") && !window.injected,"unsafe persistence data");
                    get("#close-drawer").click();
                    get("#alert-tools .reset").click();
                    get("#alert-distribution button.sev-5").click();
                    check(rows()===1 && get("#alert-rows").textContent.includes("404"),"unrated filter");
                    get("#alert-distribution button.sev-5").click();
                    get("#alert-rules button").click();
                    check(rows()===2 && get("#alert-chips").textContent.includes("MemoryRule"),"rule filter");
                    get("#alert-chips button").click();
                    check(rows()===4,"clear chip");
                    const input = get("#alert-tools input");
                    const browse = n => get("#hunter-queues button:nth-of-type("+n+")").click();
                    browse(2);
                    check(rows()===6 && get("#alert-tools").textContent.includes("7 of 7 entries"),"only matching hashes, host and source group");
                    check(get("#alert-count").textContent==="4" && get(".alert-ring strong").textContent==="7","raw counts");
                    get("#alert-rows .linktext").click();
                    check(get("#drawer-title").textContent==="2 persistence entries","drill into group");
                    get("#drawer-body .linktext").click();
                    check(get("#drawer-body").textContent.includes("Unknown registration"),"triage reason");
                    get("#drawer-body button.jump").click();
                    check(get("#drawer-body").textContent.includes("Second entry"),"back to group");
                    get("#close-drawer").click();
                    get("#hunter-queues input").click();
                    check(rows()===7,"ungrouped");
                    get("#hunter-queues input").click();
                    input.value="second entry";
                    input.dispatchEvent(new Event("input"));
                    await wait(250);
                    check(rows()===1 && !get("#alert-rows").textContent.includes("2 entries"),"filter before grouping");
                    browse(3);
                    check(rows()===1 && get("#alert-rows").textContent.includes("Informational"),"inventory");
                    browse(4);
                    check(rows()===8 && get(".alert-ring strong").textContent==="9","all persistence records");
                    browse(1);
                    check(rows()===1 && get("#alert-rows").textContent.includes("Specific indicator"),"suspicious");
                    get("#alert-sources button:first-child").click();
                    check(rows()===4,"return to alerts");
                    input.value="ABC123";
                    input.dispatchEvent(new Event("input"));
                    await wait(250);
                    check(rows()===1 && get("#alert-rows").textContent.includes("DiskRule"),"hash search");
                    get("#alert-rows .linktext").click();
                    get("#drawer-body .view-manifest").click();
                    check(get("#drawer-title").textContent==="File or stream","manifest link");
                    check(!performance.getEntriesByType("resource").some(e => /^https?:/.test(e.name)),"network request");
                })().then(() => done("ok"), e => done(String(e)));
            """})
            assert result == "ok", result
            send("/url", {"url": alert_tables(report, offline=True).as_uri()})
            result = send("/execute/async", {"args": [], "script": r"""
                const done = arguments[0], get = s => document.querySelector(s);
                (async () => {
                    for (let i=0; i<300 && get("main").hidden; i++)
                        await new Promise(resolve => setTimeout(resolve,30));
                    get("#alert-paths button").click();
                    const rows = document.querySelectorAll("#alert-rows tbody tr");
                    if (rows.length !== 2 || get("#alert-rows").textContent.includes("MemoryRule"))
                        throw new Error("offline label should join file and hunter only");
                    rows[1].querySelector(".linktext").click();
                    const details = get("#drawer-body").textContent;
                    if (!details.includes("HOST01") || !details.includes("Acquisition17"))
                        throw new Error("missing SYSTEM name or source label");
                })().then(() => done("ok"), e => done(String(e)));
            """})
            assert result == "ok", result
            send("/url", {"url": alert_tables(report, review_only=True).as_uri()})
            result = send("/execute/async", {"args": [], "script": r"""
                const done = arguments[0];
                (async () => {
                    for (let i=0; i<300 && document.querySelector("main").hidden; i++)
                        await new Promise(resolve => setTimeout(resolve,30));
                    const get = s => document.querySelector(s);
                    if (!get("#alert-count").hidden || get("#alert-content").hidden ||
                        get("#alert-sources strong").textContent !== "0" ||
                        !get("#alert-tools").textContent.includes("7 of 7 entries") ||
                        !get("#hunter-queues button[aria-pressed=true]").textContent.includes("Needs review"))
                        throw new Error("review-only scan");
                })().then(() => done("ok"), e => done(String(e)));
            """})
            assert result == "ok", result
            for standalone, page in sigma:
                check_sigma(send, standalone, page)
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
 - Id: three
   Name: Also matches
   Category: Third
   Patterns: ['Windows/*.pf']
 - Id: one
   Name: '</script><img src=x onerror="window.injected=1">'
   Category: First
   Patterns: ['Windows/*.pf']
 - Id: two
   Name: Other
   Category: Second
   Patterns: ['Windows/*.txt']
""", encoding="utf-8")
        report = root / "summary.html"
        subprocess.run(
            [args.binary.resolve(), "collect", "-b", "-X", "-P", "-c", "HOST01",
             "-d", source, "-C", catalog, "-o", root / "case", "-H", report, "--reserve-mib", "0"],
            check=True,
        )
        exercise(report, root, sigma_reports(args.binary.resolve(), root))
    print("Standalone HTML summary opened and filtered successfully")


if __name__ == "__main__":
    main()
