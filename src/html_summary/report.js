function overview(run, context, system, artifacts, live) {
    const s = run.summary;
    const complete = s.Completeness === "CompleteWithinSelectedPrototypeScope";
    const result = complete ? "Complete" : s.Completeness === "PendingServerReadbackVerification" ? "Verification pending" : words(s.Completeness);
    document.title = system.name+" · Kumade collection";
    $("hostname").textContent = system.name;
    const integrity = context.omissions.some(item => item.unverified);
    const warning = context.omissions.length > 0;
    const label = integrity ? "Integrity warning" : warning ? "Report incomplete" : result;
    $("result-state").append(icon(complete && !warning ? "check" : "partial"),label);
    $("result-state").classList.toggle("warn",!complete || warning);
    $("result-state").classList.toggle("integrity",integrity);
    if (warning) {
        const notice = $("report-warning");
        notice.classList.toggle("integrity",integrity);
        notice.append(el("strong","",integrity ?
            "Some files could not be verified. Verify the collection before relying on these results." :
            "Some verified files could not be displayed. Review the original files."),
            el("ul","",...context.omissions.map(item => el("li","",item.file+" — "+item.reason))));
        notice.hidden = false;
    }
    $("hero-meta").append(...[["date",date(s.StartedUtc)],["clock",duration(s.StartedUtc,s.FinishedUtc)],["drive",system.origin]]
        .map(([id,value]) => el("span","",icon(id),value)));
    function issues() {
        const panel = $("discovery");
        panel.open = true;
        panel.scrollIntoView({block:"center"});
    }
    for (const [label,value,symbol,css,fn] of [
        ["Collected",count(s.Collected),"file","green",() => artifacts.files("Collected")],
        ["Bytes read",size(s.BytesAcquired),"drive","",() => artifacts.files("")],
        ["Partial",count(s.Partial),"partial","orange",() => artifacts.files("Partial")],
        ["Failed",count(s.Failed),"failed","red",() => artifacts.files("Failed")],
        ["Discovery errors",count(s.DiscoveryErrors),"search",s.DiscoveryErrors ? "red" : "",issues],
        ["Live datasets",count(live.available),"pulse",live.available < context.providers.length ? "red" : "green",() => $("live").scrollIntoView()]
    ]) {
        const tile = button("total",fn,el("span","total-icon "+css,icon(symbol)),
            el("span","",el("small","",label),el("strong","",value)));
        if (label === "Bytes read") tile.title = count(s.BytesAcquired)+" bytes read, including partial reads";
        $("totals").append(tile);
    }
    $("version").textContent = " · Kumade "+s.Version;
    const highlight = ["Live system inventory","RAM capture","Hunt persistence","Scan files with YARA","Process-memory YARA"];
    const short = ["Live inventory","RAM capture","Persistence hunt","File YARA scan","Process YARA scan"];
    highlight.forEach((prefix,i) => {
        const match = run.settings.find(([label]) => label.startsWith(prefix));
        if (match) $("toggles").append(setting(short[i],match[1]));
    });
    const states = () => el("div","states",...run.settings.map(row => setting(...row)));
    function categoryList() {
        const list = el("div","topic-settings");
        for (const cat of artifacts.categories) {
            const choices = el("div","states");
            for (const g of cat.choices) {
                const label = button("jump",() => { $("drawer").close(); artifacts.select(g); },g.label);
                choices.append(setting(label,g.state));
            }
            list.append(el("h3","",cat.label),choices);
        }
        return list;
    }
    function policyInfo() {
        const policy = context.policy;
        if (!policy) return null;
        const opts = policy.Options;
        const pairs = [
            ["Starting scope",opts.AllArtifacts ? "All compatible catalog entries across all sensitivity tags" : "Defaults or selected artifact IDs"],
            ...[["IncludeCategory","Included categories"],["ExcludeCategory","Excluded categories"],
                ["IncludeSensitivity","Included tags"],["ExcludeSensitivity","Excluded tags"]]
                .filter(([key]) => opts[key]?.length).map(([key,label]) => [label,opts[key].join(", ")]),
            ...(policy.FileYaraRules ? [["File YARA rules",policy.FileYaraRules]] : []),
            ...(policy.ProcessYaraRules ? [["Process YARA rules",policy.ProcessYaraRules]] : []),
            ...Object.entries(policy.Targets).map(([id,t]) => ["Target OS · "+id,
                [t.Product,t.Build && "build "+t.Build+(t.ThroughBuild ? "+" : ""),t.Origin].filter(Boolean).join(" · ")]),
            ...Object.entries(policy.Limits).map(([key,b]) => [key,size(b.ReservedBytes)+" of "+size(b.MaxBytes)+" reserved · "+count(b.Omitted)+" omitted"]),
            ["Policy omissions",count(policy.Omitted)]
        ];
        return el("div","",el("h3","","Collection policy"),facts(pairs));
    }
    $("show-settings").onclick = () => show("Collection settings",states(),policyInfo(),el("h3","","Artifact selection"),
        el("p","note","Each group can contain multiple selectors. Open a group for its definitions and source coverage. Explicit exclusions also block shared paths."),categoryList());

    const delivered = run.delivery;
    const box = $("run-details");
    box.append(el("div","run-grid",
        el("div","",el("h3","","Acquisition"),facts([
            ["Started",s.StartedUtc],["Finished",s.FinishedUtc],["Duration",duration(s.StartedUtc,s.FinishedUtc)],
            ["Completeness",pill(result)],["Sources",count(context.sources.length)],
            ["Planned files",count(context.planned)],["Estimated size",size(context.known)+" · "+count(context.unknown)+" unknown sizes"],
            ["Collected",count(s.Collected)],["Partial / failed",count(s.Partial)+" / "+count(s.Failed)],
            ["Files retried",count(s.RetriedFiles)+" · "+count(s.CollectedAfterRetry)+" collected after retry"],
            ["Discovery errors",count(s.DiscoveryErrors)],["Metadata errors",count(s.MetadataErrors)],
            ["Live inventory",count(context.providers.length)+" datasets · "+count(s.LiveInfoFailedProviders)+" failures"]
        ])),
        el("div","",el("h3","","Delivery"),facts([
            ["Results saved",el("code","",delivered.destination)],
            ["Delivered size",size(delivered.bytes)+" ("+count(delivered.bytes)+" B)"],
            ["Output files",delivered.files == null ? "Remote delivery" : count(delivered.files)],
            ["Source bytes read",count(s.BytesAcquired)+" B"],["Reduction",run.reduction],
            ["Kumade version",s.Version],["Run ID",s.RunId],["Catalog",run.builtin ? "Built-in" : "Custom"],
            ["Catalog SHA-256",el("code","",s.CatalogSha256)]
        ]),el("p","footnote","The chart shows source bytes read, including partial reads. Delivery size includes packaging and metadata. This separate report is outside the evidence seal."))));
    if (delivered.files == null) box.append(el("p","details","Remote delivery requires separate server-side readback verification. Keep the original delivery receipt."));
    const scans = el("div","run-grid");
    for (const [key,label] of [["persistence","Persistence hunt"],["unsigned","EXE signature scan"],["process","Process YARA scan"],
        ["files","File YARA scan"],["sigma","Sigma · IIS and HTTPERR"],["entropy","High-entropy scan"]]) {
        const scan = context.scans[key];
        if (key === "process" && context.omissions.some(item => item.file.endsWith("/YaraScan/Summary.json"))) {
            scans.append(el("div","",el("h3","",label),pill("Unavailable")));
            continue;
        }
        if (!scan && !(key === "process" && s.ProcessScanStatus)) continue;
        const display = new Map([["status","Status"],["alerts","Suspicious entries"],["needsReview","Needs review"],["inventory","Inventory"],["findings","Findings"],["severity","By severity"],["added","Files added"],
            ["detections","Detections"],["matches",key === "process" ? "Matched processes" : "Matched files"],["review","Signatures to review"],
            ["candidates","Candidates"],["scanned","Scanned"],["errors","Errors"],["incomplete","Incomplete"],["error","Error"]]);
        const summary = key === "process" ? {status:s.ProcessScanStatus,...scan} : scan;
        const pairs = Object.entries(summary).filter(([k,v]) => k !== "directory" && v != null && v !== "").map(([k,v]) =>
            [display.get(k) || words(k),typeof v === "object" ? fields(v) : typeof v === "number" ? count(v) : v]);
        scans.append(el("div","",el("h3","",label),facts(pairs)));
    }
    if (scans.childElementCount) box.append(scans);
    if (context.memory?.MemoryOutputFile) {
        box.append(fold("Live acquisition",fields(context.memory)));
    }
    const discovery = fold("Discovery issues ("+count(context.issues.length)+")",
        context.issues.length ? objectGrid(context.issues,["SourceId","Status","Path","Reason"]) : el("p","note","No discovery issues recorded."));
    discovery.id = "discovery";
    discovery.open = s.DiscoveryErrors > 0;
    if (s.FileErrorGroups.length) {
        const errors = fold("File errors by reason ("+count(s.FileErrorGroups.length)+")",objectGrid(s.FileErrorGroups,["Reason","Count","Example"]));
        errors.open = true;
        box.append(errors);
    }
    box.append(discovery,fold("Collection settings",states(),categoryList()),
        fold("Sources ("+count(context.sources.length)+")",...context.sources.map(x =>
            el("div","",el("h3","",x.id),facts([["Computer",x.computer],["Source",x.root],
                ["Mode",x.image ? "NTFS disk image" : x.snapshot ? "Volume shadow copy" : x.live ? "Live" : "Offline directory"],
                ["Metadata only",x.metadataOnly ? "Yes" : "No"]]),x.snapshot ? fields(x.snapshot) : null,x.image ? fields(x.image) : null))),
        fold("Coverage by source and artifact ("+count(context.coverage.length)+")",
            objectGrid(context.coverage,["SourceId","ArtifactId","Status","Planned","Acquired","Partial","Failed","NotPresent","Reason"])));
}

function controls() {
    const links = Array.from(document.querySelectorAll("nav a"));
    const sections = links.map(a => $(a.hash.slice(1)));
    let pending = false;
    function activeSection() {
        pending = false;
        let index = 0;
        const top = $("mast").offsetHeight+42;
        sections.forEach((s,i) => {if (s.getBoundingClientRect().top <= top) index=i;});
        if (Math.ceil(window.scrollY + innerHeight) >= document.documentElement.scrollHeight) index=links.length-1;
        links.forEach((link,i) => {
            link.classList.toggle("active",i === index);
            if (i === index) link.setAttribute("aria-current","location");
            else link.removeAttribute("aria-current");
        });
    }
    window.addEventListener("scroll",() => {
        if (!pending) requestAnimationFrame(activeSection);
        pending = true;
    },{passive:true});
    if (sections.some(s => location.hash === "#"+s.id)) $(location.hash.slice(1)).scrollIntoView();
    activeSection();
    $("close-drawer").onclick = () => $("drawer").close();
    $("drawer").onclick = e => { if (e.target === $("drawer")) $("drawer").close(); };
    $("theme").onclick = () => {
        const dark = document.documentElement.classList.toggle("dark");
        $("theme").replaceChildren(icon(dark ? "sun" : "moon"));
        $("theme").title = "Switch to "+(dark ? "light" : "dark")+" mode";
        $("theme").setAttribute("aria-label",$("theme").title);
    };
    $("printer").onclick = () => window.print();
}

try {
    if (!window.DecompressionStream) {
        $("notice").textContent = "Open this file in a current version of Edge, Chrome, Firefox or Safari with gzip decompression support.";
        return;
    }
    const run = await block("run",true);
    const context = await block("context",true);
    const rows = [];
    for (let i=0; i<run.chunks; i++) {
        const batch = await block("rows-"+i,true);
        rows.push(...batch);
        if (run.chunks > 1) $("notice").textContent = "Reading the manifest… "+count(rows.length)+" records";
    }
    let artifacts;
    if (run.sigmaOnly) {
        sigmaOverview(run,context);
    } else {
        const live = inventory(context);
        const system = await systemInfo(context,live);
        artifacts = explorer(run,context,rows);
        overview(run,context,system,artifacts,live);
    }
    await alertExplorer(run,context,rows,artifacts);
    $("notice").hidden = true;
    document.querySelector("main").hidden = false;
    controls();
} catch (error) {
    $("notice").textContent = "Could not open this report. Check that the file is complete and use a current browser. "+error.message;
    $("notice").hidden = false;
    document.querySelector("main").hidden = true;
}
