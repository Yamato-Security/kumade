// Use the collector's ratings and signed quality values. Keep alert counts
// independent of the number of sampled YARA strings or collected files.
async function alertExplorer(run, context, manifest, artifacts) {
    const levels = ["Critical","High","Medium","Low","Informational","Unrated"];
    const tierHints = new Map([
        ["Core","Core rules, including matches from wider scans"],
        ["Extended","Rules added in Extended, also available in Full"],
        ["Full","Rules available only in Full"],
        ["Custom","Local rules outside a recognized Forge package"],
        ["Unknown","Insufficient information to infer this rule’s tier"]
    ]);
    const tiers = [...tierHints.keys()];
    function tierBadge(tier) {
        const tag = el("span","forge-tag tier-"+tier,tier);
        tag.title = tierHints.get(tier);
        return tag;
    }
    const sigma = {key:"sigma",label:"Sigma · IIS",icon:"list"};
    const sources = run.sigmaOnly ? [sigma] : [
        {key:"files",label:"File YARA",icon:"file",option:"Scan files with YARA"},
        {key:"process",label:"Process YARA",icon:"pulse",option:"Process-memory YARA"},
        {key:"persistence",label:"Persistence Hunter",icon:"shield",option:"Hunt persistence"},
        sigma
    ];
    const all = [], paths = new Map();
    const filter = {source:null,level:null,rule:null,path:null,log:null};
    let needle = "";
    const badge = level => el("span","severity sev-"+levels.indexOf(level),level);
    const basename = p => p.split(/[\\/]/).pop() || p;
    const normal = p => p.replace(/\//g,"\\").replace(/^\\\\\?\\/,"");
    const absolute = p => /^[A-Za-z]:\\/.test(p);
    const totals = items => levels.map(l => items.filter(r => r.level === l).length);
    const settingFor = source => run.settings.find(([k]) => k.startsWith(source.option))?.[1];
    const files = new Map(context.sources.map(s => [s.id,s]));
    const sigmaScan = context.scans.sigma;
    function sigmaInfo(r) {
        const key = r.ReportRuleKey || r.RuleID;
        return Object.hasOwn(sigmaScan?.directory || {},key) ? sigmaScan.directory[key] : {};
    }
    const yara = s => s.key === "files" || s.key === "process";
    const observation = id => id && manifest.find(row => row.ObservationId === id);
    function sourceURL(source,r) {
        if (source === sigma) return sigmaInfo(r).url;
        if (source.key === "persistence") {
            const checks = context.scans.persistence?.directory;
            return checks && Object.hasOwn(checks,r.CheckID) ? checks[r.CheckID] : null;
        }
        if (!yara(source)) return null;
        let metadata;
        try { metadata = JSON.parse(r.Metadata); } catch { return null; }
        // A paper cited by a YARA rule is not necessarily the source of the rule.
        for (const key of ["source_url","rule_url","source","url","reference"]) {
            const href = safeWebURL(metadata?.[key]);
            if (href && (key === "source_url" || key === "rule_url" || /\.yar(a)?($|[?#])/i.test(href))) return href;
        }
        return null;
    }
    function ruleLink(a) {
        const link = webLink(a.url,a.source?.key === "persistence" ? "Open check ↗" : "Open rule ↗");
        if (link) link.classList.add("open-rule");
        return link;
    }
    function ruleLinks(a) {
        if (a.members?.length > 1) return null;
        const link = ruleLink(a);
        if (a.source !== sigma) return link;
        const {original,url} = sigmaInfo(a.r);
        const upstream = original !== url ? webLink(original,"Upstream ↗") : null;
        return upstream ? el("div","rule-links",link,upstream) : link;
    }
    // A live drive path can join different scans. An offline path is
    // meaningful only within the same source. Never join by basename.
    function target(source, r, computer) {
        const memory = source.key === "process";
        const hunter = source.key === "persistence";
        const id = hunter ? r.TargetSourceId : r.SourceId;
        const volume = files.get(id);
        const host = (computer || "").toLowerCase();
        const label = (volume?.computer || "").toLowerCase();
        // For offline inputs, the hunter can use the name from SYSTEM
        // while file scans use the collection's label for the source.
        const resolved = hunter && volume && !volume.live && !volume.snapshot
            ? context.scans.persistence?.computer : "";
        const expected = (resolved || label).toLowerCase();
        const root = normal(volume?.root || "");
        const relative = normal((hunter ? r.ResolvedPath : r.FilePath) || "");
        let location, key;
        if (source === sigma) {
            // Never join a user-supplied HTTP request path to a disk executable.
            location = r.SourceFile;
            key = ["sigma",computer,r.ObservationId,location];
        } else if (memory) {
            location = normal(r.ImagePath || r.ProcessName || "");
            if (computer && absolute(location)) key = ["live",host,location.toLowerCase()];
        } else if (id && label && expected === host && relative) {
            if (volume.live && !volume.snapshot && /^[a-z]:\\$/i.test(root)) {
                location = root+relative;
                key = ["live",host,location.toLowerCase()];
            } else {
                location = id+" / "+relative;
                key = ["source",label,id,relative.toLowerCase()];
            }
        }
        if (!key) {
            location = location || relative || r.Path || r.Value || "";
            key = [source.key,computer,id,location,r.PID,r.Path,r.Value];
        }
        const address = JSON.stringify(key);
        if (!paths.has(address)) paths.set(address,{location,computer,sources:new Set()});
        return paths.get(address);
    }

    function add(source,r) {
        const hunter = source.key === "persistence";
        const rank = String(hunter ? r.Severity : r.Level).toLowerCase();
        const level = rank === "info" ? "Informational" : levels.find(l => l.toLowerCase() === rank) || "Unrated";
        const name = hunter ? r.Technique || r.CheckID : source === sigma ? r.RuleTitle : r.Rule;
        const rule = JSON.stringify(hunter ? ["check",r.CheckID] : source === sigma ?
            ["sigma",r.ReportRuleKey || r.RuleID,r.RuleSource,name] : ["yara",r.Namespace,r.Rule]);
        const path = target(source,r,yara(source) ? r.Computer : r.Comp);
        const disposition = hunter ? r.Disposition : "Alert";
        if (disposition === "Alert") path.sources.add(source);
        const tier = !yara(source) ? null : tierHints.has(r.ForgeTier) ? r.ForgeTier : "Unknown";
        all.push({source,r,level,rule,name,path,disposition,tier,url:sourceURL(source,r)});
    }

    for (const s of sources) {
        const scan = context.scans[s.key];
        const id = "alerts-"+s.key;
        const table = $(id) ? await block(id,true) : null;
        const status = scan?.status ?? (s.key === "process" ? run.summary.ProcessScanStatus : null);
        if (s === sigma) {
            s.state = scan ? status : "Not run";
            s.hits = scan?.logs ? table?.length : null;
            if (table) for (const r of table) {
                // An internal key for ID-less rules must not appear in the evidence or search.
                if (r.ReportRuleKey) Object.defineProperty(r,"ReportRuleKey",{enumerable:false});
                add(s,r);
            }
            const matched = Object.keys(scan?.directory || {}).length;
            s.note = s.hits == null ? "" : count(matched)+(matched === 1 ? " matched rule" : " matched rules");
            continue;
        }
        const missing = !table && (scan || status || (s.key === "process" && context.omissions.some(o => o.file.endsWith("/YaraScan/Summary.json"))));
        s.state = status === "Failed" ? "Failed" : missing ? "Unavailable" : status ||
            (settingFor(s) === "Disabled" ? "Disabled" : "Not run");
        const hunter = s.key === "persistence";
        s.hits = status === "Failed" && !table?.length ? null :
            hunter ? table?.filter(r => r.Disposition === "Alert").length : table?.length;
        if (table) for (const r of table) add(s,r);
        s.note = s.hits == null ? "" : hunter ? "of "+count(scan.findings)+" entries" :
            count(scan.matches)+(s.key === "files" ? (scan.matches === 1 ? " file" : " files") :
                (scan.matches === 1 ? " process" : " processes"));
    }

    const sigmaGuide = () => [
        el("h3","","Sigma · IIS and HTTPERR"),
        el("p","note","Levels come from the Sigma rules. A request can match several rules. A correlation lists each participating request under its own source log and line. HTTPERR records cannot trigger IIS correlations."),
        el("p","note","Open rule shows the bundled YAML. Upstream opens the source it was based on. Local rules show their file name and any references. A hit alone does not establish that an attack succeeded. Review the response, nearby requests and host evidence.")
    ];
    $("alert-guide").onclick = () => run.sigmaOnly ? show("How to interpret alerts",...sigmaGuide()) : show("How to interpret alerts",
        ...sigmaGuide(),
        el("h3","","YARA matches"),
        el("p","note","Each rule match on a file or process counts once. Multiple string locations can explain one match. Security software can hold signatures or copies of suspicious content in memory. Check the path, process identity and surrounding activity."),
        el("p","note","Kumade uses a recognized severity or level from rule metadata first. Otherwise it groups scores from 0 to 100 into these triage levels. Quality is a separate rule metric and can be negative."),
        facts([["Critical","90–100"],["High","80–89"],["Medium","60–79"],["Low","40–59"],
            ["Informational","0–39"],["Unrated","No recognized level or usable score"]]),
        el("h3","","YARA Forge tiers"),
        el("p","note","Each tag shows the smallest package expected to include the rule. A Full scan can match all three tiers. Open a match to see the package actually scanned. Kumade uses the package date and rule metadata to infer the tier offline."),
        el("p","note","Start with Core for fewer false positives. Extended adds hunting rules and Full adds the broadest coverage. Tier and severity answer different questions. Any tier can produce a false positive or a genuine finding."),
        el("p","note","Custom identifies local rules outside a recognized Forge package. Unknown means the tier could not be determined. Tier filters affect only YARA. Choose All tiers to restore hidden matches."),
        el("h3","","Signed binaries"),
        el("p","note","Yes means the PE image matched a verified embedded signature or an authenticated Windows catalog entry. No means no match was found with the available catalogs. Unknown includes incomplete evidence. N/A means the file was not recognized as a PE image."),
        el("p","note","OriginalFileName comes from the PE version resource and can be changed by the author. Publisher comes from the signing certificate. SHA256 covers the complete file. ImpHash groups similar imports using YARA’s pe.imphash() convention. A shared ImpHash does not prove files are identical."),
        el("p","note","For memory hits these fields describe the process executable on disk at inspection time. They cannot authenticate loaded modules, injected code or the matching region of memory."),
        el("p","note","The Microsoft group requires a recognized Microsoft issuing key. Other signed requires an identified publisher and matching issuer. Unknown publishers stay visible. These checks do not establish trust or check revocation. A signed process can still contain malicious code."),
        el("p","note","The checkboxes affect only the YARA view. Counts at the top and the underlying evidence stay intact. Clear the checkboxes or use Reset filters to see all matches again."),
        el("h3","","Persistence Hunter"),
        el("p","note","Suspicious entries have a specific indicator, a profile block or corroborating evidence. Needs review contains unfamiliar entries without a specific warning. Inventory contains expected or lower-priority registrations. Only suspicious entries count towards alerts. Open a row to see the reason."),
        el("p","note","A registration alone does not prove execution. Expected settings do not establish that a file is trusted. A memory match by path alone cannot turn routine service registrations into alerts."),
        el("p","note","Group by target combines persistence entries only when computer, source, resolved path, SHA-256 and disposition agree. Open a group to inspect each registration. Counts and charts always use individual records."),
        el("h3","","Paths to review"),
        el("p","note","Paths seen by multiple scans come first, followed by the most frequent targets. Paths connect different scans on the same live host or within one offline source. A shared path does not establish identical file contents. Check hashes and times."),
        el("h3","","Scan coverage"),
        el("p","note","Partial scans can miss evidence. Failed, unavailable or disabled scans cannot establish an absence of matches. See Run details for coverage and errors."));
    const available = sources.some(s => s.hits != null && s.state !== "Failed");
    const alerts = all.filter(a => a.disposition === "Alert");
    const hunter = sources.find(s => s.key === "persistence");
    const entries = all.filter(a => a.source === hunter);
    const review = entries.filter(a => a.disposition === "Review");
    const inventory = entries.filter(a => a.disposition === "Inventory");
    const nav = $("alert-count");
    nav.hidden = !alerts.length;
    nav.textContent = count(alerts.length);
    const summary = $("alert-summary");
    const none = available ? "No alerts in the available results." : "No alert results available.";
    const counts = totals(alerts);
    summary.textContent = alerts.length ? levels.map((l,i) => l+" "+count(counts[i])).join("  ·  ") : none;
    if (entries.length) summary.append(el("div","","Persistence Hunter · "+count(hunter.hits)+
        " suspicious · "+count(review.length)+" to review · "+count(inventory.length)+" inventory"));
    let view = alerts.length ? alerts : review.length ? review : inventory;
    const isAlerts = () => view === alerts;
    const noun = () => isAlerts() ? "alerts" : "entries";
    const sourceBox = $("alert-sources");
    const metric = (item, title, symbol, hits, subtitle, state) => {
        const tile = button("alert-source",() => {
            if (isAlerts()) return toggle("source",item);
            view = alerts;
            reset(null,item);
        },
            el("span","metric-label",icon(symbol),title),
            el("span","metric-line",el("strong","",hits == null ? "—" : count(hits)),el("small","",subtitle)),
            state && el("span","scan-state "+color(state),state));
        tile.disabled = !hits;
        sourceBox.append(tile);
        return tile;
    };
    const total = metric(null,"All alerts","layers",available || alerts.length ? alerts.length : null,
        alerts.length ? count(new Set(alerts.map(a => a.rule)).size)+" rules & checks" : "Available results");
    for (const s of sources) s.tile = metric(s,s === hunter ? "Suspicious persistence" : s.label,s.icon,s.hits,s.note,s.state);
    sigmaCoverage(sigmaScan,run.sigmaOnly);
    if (!all.length) return;
    $("alert-content").hidden = false;
    summary.className = "alert-print";
    const search = searchField("Search rules, paths, IPs, PIDs or hashes",v => {needle = v; render();});
    const controls = $("hunter-queues");
    const grouping = el("input");
    grouping.type = "checkbox";
    grouping.checked = true;
    grouping.onchange = () => render();
    const queues = [];
    if (entries.length) {
        controls.hidden = false;
        controls.append(el("strong","",icon("shield"),"Persistence Hunter"));
        for (const [name,rows] of [["Suspicious",alerts],["Needs review",review],
            ["Inventory",inventory],["All entries",entries]]) {
            const n = rows === alerts ? hunter.hits : rows.length;
            const b = button("",() => {
                view = rows;
                reset(null,isAlerts() ? hunter : null);
            },name,el("span","",count(n)));
            b.disabled = !n;
            queues.push([b,rows]);
            controls.append(b);
        }
        controls.append(el("label","",grouping,"Group by target"));
    }
    function reset(path = null, source = null) {
        needle = search.querySelector("input").value = "";
        Object.assign(filter,{source,level:null,rule:null,path,log:null});
        render();
    }
    function toggle(key, value) {
        filter[key] = filter[key] === value ? null : value;
        if (key === "source") filter.log = null;
        render();
    }
    // Apply these filters only to YARA hits with explicit, recognized
    // publisher evidence. Never infer a publisher from a path or description.
    const signedGroup = a => yara(a.source) && a.r.Signed === "Yes" ? a.r.SignerGroup : null;
    const signerTools = $("signer-filters");
    const hasYara = alerts.some(a => yara(a.source));
    const signerFilters = new Map();
    const signerNote = el("small","");
    if (hasYara) {
        signerTools.append(el("strong","","Signatures"));
        for (const [key,label] of [["Microsoft","Hide Microsoft-signed"],["Other","Hide other signed"]]) {
            const input = el("input");
            input.type = "checkbox";
            input.id = "hide-"+key.toLowerCase()+"-signed";
            input.autocomplete = "off";
            input.checked = false;
            input.onchange = () => render();
            signerFilters.set(key,input);
            signerTools.append(el("label","",input,label));
        }
        signerTools.append(signerNote);
    }
    const tierTools = $("forge-filters");
    const tierFilters = new Map();
    const tierNote = el("small","");
    function selectTiers(only = null) {
        for (const [tier,{input}] of tierFilters) input.checked = !only || only === tier;
    }
    if (hasYara) {
        tierTools.append(el("strong","","YARA Forge tier"));
        for (const tier of tiers) {
            if (!alerts.some(a => a.tier === tier)) continue;
            const input = el("input"), hits = el("span");
            input.type = "checkbox";
            input.id = "show-tier-"+tier.toLowerCase();
            input.autocomplete = "off";
            input.checked = true;
            input.onchange = () => render();
            tierFilters.set(tier,{input,hits});
            const label = el("label","forge-tag tier-"+tier,input,tier,hits);
            label.title = tierHints.get(tier);
            tierTools.append(label);
        }
        if (tierFilters.has("Core") && tierFilters.size > 1) {
            tierTools.append(button("jump",() => { selectTiers("Core"); render(); },"Core only"));
        }
        tierTools.append(button("jump",() => { selectTiers(); render(); },"All tiers"),tierNote);
    }
    function clearYaraFilters() {
        selectTiers();
        for (const input of signerFilters.values()) input.checked = false;
    }
    const result = el("span","muted");
    result.setAttribute("role","status");
    const severity = el("select"), logType = el("select");
    severity.id = "alert-level";
    severity.setAttribute("aria-label","Filter by level");
    severity.onchange = () => {filter.level = severity.value || null; render();};
    logType.id = "sigma-log-type";
    logType.setAttribute("aria-label","Filter Sigma by log type");
    selectOptions(logType,"All log types",[["IIS","IIS"],["HTTPERR","HTTPERR"]]);
    logType.onchange = () => {filter.log = logType.value || null; render();};
    $("alert-tools").append(search,severity,logType,result,button("reset",() => { clearYaraFilters(); reset(); },"Reset filters"));

    function distribution(rows) {
        const legend = el("div","alert-key");
        const ring = el("div","alert-ring",el("div","",el("strong","",count(rows.length)),el("span","",noun())));
        const parts = [], arcs = [];
        let start = 0;
        totals(rows).forEach((n,i) => {
            const l = levels[i];
            if (n) {
                const end = start + n / rows.length * 100;
                parts.push("var(--sev"+i+") "+start+"% "+end+"%");
                arcs.push({end,level:l,hits:n});
                start = end;
            }
            if (l === "Unrated" && !n && !counts[i]) return;
            const b = button("sev-"+i, () => toggle("level",l),
                el("span","dot"),l,el("strong","",count(n)));
            b.setAttribute("aria-pressed",filter.level === l);
            b.disabled = !n && filter.level !== l;
            legend.append(b);
        });
        if (parts.length) {
            ring.style.background = "conic-gradient("+parts.join(",")+")";
            // The adjacent legend exposes every segment as a keyboard button.
            const segmentAt = event => {
                const box = ring.getBoundingClientRect();
                const angle = Math.atan2(event.clientX-box.left-box.width/2, box.top+box.height/2-event.clientY);
                return arcs.find(arc => arc.end > (angle/(2*Math.PI)*100+100)%100);
            };
            ring.onmousemove = event => {
                const arc = event.target === ring && segmentAt(event);
                ring.title = arc ? arc.level+" · "+count(arc.hits) : "";
            };
            ring.onclick = event => {
                const arc = event.target === ring && segmentAt(event);
                if (arc) toggle("level",arc.level);
            };
        }
        $("alert-distribution").replaceChildren(ring,legend);
    }

    function rankings(rows) {
        const rules = new Map(), targets = new Map();
        for (const a of rows) {
            if (!rules.has(a.rule)) rules.set(a.rule,{name:a.name,hits:0,rule:a.rule});
            rules.get(a.rule).hits++;
            if (!targets.has(a.path)) targets.set(a.path,{path:a.path,hits:0,sources:new Set()});
            const item = targets.get(a.path);
            item.hits++;
            item.sources.add(a.source);
        }
        const top = [...rules.values()].sort((a,b) => b.hits-a.hits || by(a.name,b.name)).slice(0,5);
        const list = $("alert-rules");
        list.replaceChildren();
        for (const item of top) {
            const bar = el("span","value");
            bar.style.width = 100*item.hits/top[0].hits+"%";
            const b = button("rule-bar",() => toggle("rule",item.rule),el("span","ellipsis",item.name),
                el("strong","",count(item.hits)),el("span","rule-track",bar));
            b.title = item.name;
            b.setAttribute("aria-pressed",filter.rule === item.rule);
            list.append(b);
        }
        const ranked = [...targets.values()].sort((a,b) => b.sources.size-a.sources.size || b.hits-a.hits ||
            by(a.path.location,b.path.location)).slice(0,3);
        const box = $("alert-paths");
        box.replaceChildren();
        for (const {path,hits,sources} of ranked) {
            const b = button("path-pivot",() => toggle("path",path),
                el("span","ellipsis",basename(path.location)),el("strong","",count(hits)),
                el("small","",...[...sources].map(s => el("span","",icon(s.icon),s.label))));
            b.title = path.computer+" · "+path.location;
            b.setAttribute("aria-pressed",filter.path === path);
            box.append(b);
        }
        if (!rows.length) for (const panel of [list,box]) panel.append(el("p","note","No matching "+noun()));
    }

    function inspect({r,source,name,path,level,tier}, back = null) {
        const hunter = source.key === "persistence";
        const process = source.key === "process";
        const pairs = [["Level",badge(level)],["Source",source.label],["Computer",yara(source) ? r.Computer : r.Comp],
            [source === sigma ? "Log file" : "Target",path.location]];
        const parts = [];
        if (source === sigma) {
            sigmaDetails(r,sigmaInfo(r),parts,pairs);
            const row = observation(r.ObservationId);
            if (row && artifacts) parts.push(button("jump view-manifest",() => artifacts.fileDetail(row),
                icon("file"),"View log in manifest",icon("arrow")));
        } else if (hunter) {
            const check = ruleLink({source,url:sourceURL(source,r)});
            if (check) pairs.push(["Check definition",check]);
            const label = files.get(r.TargetSourceId)?.computer;
            if (label && label.toLowerCase() !== r.Comp?.toLowerCase()) pairs.push(["Source label",label]);
            const technique = /^(T\d{4})(?:\.(\d{3}))?$/.exec(r.MitreID);
            const mitre = technique && webLink("https://attack.mitre.org/techniques/"+technique[1]+"/"+
                (technique[2] ? technique[2]+"/" : ""),r.MitreID+" ↗");
            pairs.push(["Triage",triageLabel(r.Disposition)],["Reason",r.TriageReason],
                ["Profile severity",r.ProfileSeverity],["Target source",r.TargetSourceId],
                ["Check",r.CheckID],["MITRE ATT&CK",mitre || r.MitreID],["Location",r.Path],
                ["Value",r.Value],["Source file",r.SourceFile],["Record status",r.RecordStatus],
                ["SHA-256",r.SHA256],["Signer status",r.SignerStatus]);
            parts.push(el("p","note text",webReferences(r.Description)));
            if (r.References) pairs.push(["References",r.References]);
            if (r.PolicyReason) parts.push(el("p","note text",webReferences(r.PolicyReason)));
        } else {
            const rule = ruleLink({url:sourceURL(source,r)});
            if (rule) pairs.push(["Original rule",rule]);
            pairs.push(["Forge tier",tierBadge(tier)],["Scanned package",r.ScanPackage || "Unknown"],
                ["Score",r.Score],["Quality",r.Quality],["Signed",r.Signed || "Unknown"],
                ["OriginalFileName",r.OriginalFileName],["Publisher",r.Publisher],
                ["SHA256",r.SHA256],["ImpHash",r.ImpHash],["Publisher group",r.SignerGroup || "Unknown"],
                ["Signature evidence",r.SignatureEvidence || "No signature information"],
                ["Checked",process ? "Executable on disk at scan time" : "File bytes scanned by YARA"],
                ["Namespace",r.Namespace],
                ["Tags",r.Tags],["Scan status",r.ScanStatus]);
            if (process) {
                if (/^svchost\.exe$/i.test(r.ProcessName)) {
                    parts.push(el("p","note","Windows can host several services in this process. Identify the services for this PID before attributing the match. Security software may hold detection signatures in memory."));
                }
                pairs.push(["Process",r.ProcessName],["PID",r.PID],["Created",r.ProcessCreatedUtc],
                    ["Scanned",r.CollectedUtc]);
            } else {
                pairs.push(["Source ID",r.SourceId],["Size",size(r.Size)],
                    ["Collection",r.CollectionStatus],["Acquired SHA-256",r.AcquiredSHA256],
                    ["Acquired hash matches",r.HashMatchesAnalysis]);
                const row = observation(r.ObservationId);
                if (row) parts.push(button("jump view-manifest",() => artifacts.fileDetail(row),
                    icon("file"),"View file in manifest",icon("arrow")));
            }
            // These two CSV cells are serialized JSON. Treat even rule metadata
            // as untrusted text and keep the original cells in the full record.
            try {
                const meta = JSON.parse(r.Metadata);
                const entries = Object.entries(meta).map(([k,v]) => [k,typeof v === "string" ? v : JSON.stringify(v)]);
                // Explain e.g. an author's Critical severity on a score of 75
                // without recomputing a rating in the browser.
                const declared = entries.find(([k,v]) => /^(severity|level)$/i.test(k) &&
                    (v.trim().toLowerCase() === level.toLowerCase() ||
                        (level === "Informational" && v.trim().toLowerCase() === "info")));
                pairs.splice(1,0,["Level based on",level === "Unrated" ? "No recognized level or score" :
                    declared ? "Rule metadata · "+declared[0]+" = "+declared[1] : "Kumade score range"]);
                if (typeof meta.description === "string") parts.push(el("p","note text",webReferences(meta.description)));
                if (entries.length) parts.push(fold("Rule metadata",facts(entries)));
            } catch { /* raw value is available in the full record */ }
            try {
                const samples = JSON.parse(r.MatchLocations);
                if (samples.length) {
                    const table = el("div");
                    const position = process ? "Address" : "Offset";
                    grid(table,samples,["Pattern",position,"Length","XorKey"].map(k => [words(k),v => v[k]]),
                        {title:"Sampled YARA match locations"});
                    parts.push(fold("Sampled match locations ("+count(samples.length)+")",table));
                }
            } catch { /* raw value is available in the full record */ }
        }
        const hits = view.filter(a => a.path === path).length;
        const pivot = hits > 1 ? jump("Show all "+count(hits)+" "+noun()+" for this target",() => {
            $("drawer").close();
            clearYaraFilters();
            reset(path);
            $("alerts").scrollIntoView();
        }) : null;
        show(name,back && button("jump",back,"Back to registrations"),pivot,facts(pairs),...parts,fold("Full record",fields(r)));
    }

    const triageLabel = d => d === "Review" ? "Needs review" : d === "Alert" ? "Suspicious" : "Inventory";
    // Group *after* filtering so each count and drill-down describes the
    // selected evidence. Do not group missing files or unmatched hashes.
    function groupRows(rows) {
        if (!grouping.checked) return rows;
        const groups = new Map(), result = [];
        for (const a of rows) {
            const r = a.r;
            if (a.source !== hunter || !r.Comp || !r.TargetSourceId || !r.ResolvedPath ||
                r.ResolutionStatus !== "collected" || !/^[a-f0-9]{64}$/i.test(r.SHA256)) {
                result.push(a);
                continue;
            }
            const key = JSON.stringify([r.Comp.toLowerCase(),r.TargetSourceId,normal(r.ResolvedPath).toLowerCase(),
                r.SHA256.toLowerCase(),a.disposition]);
            if (!groups.has(key)) {
                const item = {...a,members:[]};
                groups.set(key,item);
                result.push(item);
            }
            const item = groups.get(key);
            item.members.push(a);
            if (levels.indexOf(a.level) < levels.indexOf(item.level)) item.level = a.level;
        }
        return result;
    }

    function openRow(a) {
        if (!(a.members?.length > 1)) return inspect(a);
        const box = el("div");
        const back = () => show(count(a.members.length)+" persistence entries",
            facts([["Target",a.path.location],["Computer",a.r.Comp],["Source ID",a.r.TargetSourceId],
                ["SHA-256",a.r.SHA256],["Triage",triageLabel(a.disposition)]]),
            el("p","note","Open a registration to inspect the original evidence and triage reason."),box);
        grid(box,a.members,[
            ["Level",x => levels.indexOf(x.level),(_,x) => badge(x.level)],
            ["Check",x => x.name],
            ["Registration",x => x.r.Path, v => el("div","wrap-text",v)],
            ["Value",x => x.r.Value, v => el("div","wrap-text",v)]
        ],{open:x => inspect(x,back),title:"Persistence registrations"});
        back();
    }

    const order = {index:0,sign:1}, hunterOrder = {index:0,sign:1}, sigmaOrder = {index:0,sign:1};
    const columns = [
        ["Level",a => levels.indexOf(a.level),(_,a) => badge(a.level)],
        ["Rule or check",a => a.members?.length > 1 ? count(a.members.length)+" entries" : a.name,
            (name,a) => el("div","wrap-text",webReferences(name),ruleLinks(a),a.members?.length > 1 ?
                el("small","",[...new Set(a.members.map(x => x.name))].join(", ")) :
                a.r.MitreID && el("small","",a.r.MitreID))],
        ["Source",a => a.source.label,(v,a) => el("span","source-label",icon(a.source.icon),v)],
        ["Target",a => a.path.location,(v,a) => el("div","wrap-text",
            (a.r.ProcessName || basename(v))+(a.r.PID ? " · PID "+a.r.PID : ""),
            el("small","path",webReferences(v)))],
        ["Forge tier",a => a.tier ? tiers.indexOf(a.tier) : null,(_,a) => a.tier ? tierBadge(a.tier) : "—"],
        ...["Score","Quality"].map(k => [k,a => a.r[k] ? Number(a.r[k]) : null,null,"num"]),
        ["Signed",a => yara(a.source) ? a.r.Signed || "Unknown" : null],
        ...["OriginalFileName","Publisher"].map(k => [k,a => a.r[k],v => el("div","wrap-text",text(v))]),
        ...["SHA256","ImpHash"].map(k => [k,a => a.r[k],null,"digest"])
    ];
    const sigmaColumns = [
        columns[0],["Rule",...columns[1].slice(1)],["Time (UTC)",a => a.r.Timestamp,v => text(v).replace("T"," ").replace(/Z$/,"")],
        ["Client IP",a => a.r.ClientIP],["Method",a => a.r.Method],
        ["URI stem",a => a.r.URIStem,v => el("div","wrap-text",webReferences(v))],
        ["Status",a => a.r.Status],["Log type",a => a.r.LogType],
        ["Site",a => a.r.Site || a.r.SiteID],["Server IP",a => a.r.ServerIP],
        ["Computer",a => a.r.Comp],["Log file",a => a.r.SourceFile,v => {
            const label = el("div","path",basename(v));
            label.title = v;
            return label;
        }],
        ["Line",a => a.r.SourceLine,null,"num"],["Rule ID",a => a.r.RuleID,null,"digest"]
    ];
    const hunterColumns = [columns[0],columns[1],columns[3],
        ["Triage",a => triageLabel(a.disposition)],
        ["Reason",a => a.members?.length > 1 ? [...new Set(a.members.map(x => x.r.TriageReason))].join(" ") :
            a.r.TriageReason,v => el("div","wrap-text",v)]];
    alerts.sort((a,b) => b.path.sources.size-a.path.sources.size ||
        sources.indexOf(a.source)-sources.indexOf(b.source) || by(a.name,b.name));
    const tableBox = $("alert-rows");
    const columnsNav = el("div","columns-nav");
    const slide = direction => {
        const node = tableBox.querySelector(".grid");
        if (node) {
            const target = node.querySelector("th:nth-child(4)");
            const pinned = getComputedStyle(target).left === "0px" ? target.offsetWidth : 0;
            node.scrollLeft += direction * Math.max(140,node.clientWidth-pinned-48);
            updateScroll();
        }
    };
    const left = button("",() => slide(-1),"←");
    const right = button("",() => slide(1),"→");
    left.setAttribute("aria-label","Scroll columns left");
    right.setAttribute("aria-label","Scroll columns right");
    columnsNav.append("Columns",left,right);
    $("alert-tools").append(columnsNav);
    function updateScroll() {
        const node = tableBox.querySelector(".grid");
        const end = node && node.scrollWidth - node.clientWidth;
        columnsNav.hidden = !node || end < 2;
        left.disabled = !node || node.scrollLeft < 1;
        right.disabled = !node || node.scrollLeft >= end-1;
    }
    const resize = new ResizeObserver(updateScroll);
    function render() {
        total.setAttribute("aria-pressed",isAlerts() && !filter.source);
        for (const source of sources) source.tile.setAttribute("aria-pressed",isAlerts() && filter.source === source);
        for (const [b,rows] of queues) b.setAttribute("aria-pressed",rows === view && (!isAlerts() || filter.source === hunter));
        const focus = document.activeElement;
        const group = focus.closest(".alert-chart");
        const sigmaOnly = isAlerts() && (run.sigmaOnly || filter.source === sigma ||
            (!filter.source && alerts.length && alerts.every(a => a.source === sigma)));
        const hint = sigmaOnly ? "Search rules, IPs, URIs or log files" : "Search rules, paths, IPs, PIDs or hashes";
        const input = search.querySelector("input");
        input.placeholder = hint;
        input.setAttribute("aria-label",hint);
        logType.hidden = !sigmaOnly;
        logType.value = filter.log || "";
        const matches = view.filter(a => (!filter.source || filter.source === a.source) &&
            (!filter.log || a.r.LogType === filter.log) && (!filter.rule || filter.rule === a.rule) &&
            (!filter.path || filter.path === a.path) &&
            (!needle || matchesAny([a.source.label,a.path.location,a.level,...Object.values(a.r)],needle)));
        tierTools.hidden = signerTools.hidden = !hasYara || !isAlerts() || filter.source === hunter || sigmaOnly;
        // Count the available matches even when a tier is unchecked.
        let hiddenSigned = 0, hiddenTiers = 0;
        for (const item of tierFilters.values()) item.count = 0;
        const byLevel = matches.filter(a => {
            if (!a.tier) return true;
            if (signerFilters.get(signedGroup(a))?.checked) {
                hiddenSigned++;
                return false;
            }
            const item = tierFilters.get(a.tier);
            item.count++;
            if (item.input.checked) return true;
            hiddenTiers++;
            return false;
        });
        const availableLevels = totals(byLevel);
        selectOptions(severity,"All levels",levels.map((name,i) =>
            [name,name+" ("+count(availableLevels[i])+")"]).filter(([name],i) => availableLevels[i] || name === filter.level));
        severity.value = filter.level || "";
        const rows = filter.level ? byLevel.filter(a => a.level === filter.level) : byLevel;
        for (const item of tierFilters.values()) item.hits.textContent = count(item.count);
        signerNote.textContent = [...signerFilters.values()].some(input => input.checked) ?
            count(hiddenSigned)+" hidden · A signed image can host malicious code." :
            "Process signatures apply to the image on disk.";
        tierNote.textContent = hiddenTiers ? count(hiddenTiers)+" hidden by tier" :
            "Smallest expected package for each rule.";
        const chips = $("alert-chips");
        chips.replaceChildren();
        for (const [key,label] of [["source",filter.source?.label],["level",filter.level],["log",filter.log],
            ["rule",filter.rule && all.find(a => a.rule === filter.rule).name],["path",filter.path?.location]]) {
            if (label) chips.append(button("chip",() => toggle(key,null),label,icon("close")));
        }
        const display = groupRows(rows);
        result.textContent = count(rows.length)+" of "+count(view.length)+" "+noun()+
            (display.length < rows.length ? " · "+count(display.length)+" rows" : "");
        distribution(rows);
        rankings(rows);
        if (group) {
            const items = Array.from(group.querySelectorAll("button"));
            const same = items.find(b => b.title ? b.title === focus.title : b.className === focus.className);
            (same || items[0] || search.querySelector("input")).focus({preventScroll:true});
        }
        const hunterOnly = !isAlerts() || filter.source === hunter;
        document.querySelector("#alerts .pivots h3").textContent = sigmaOnly ? "Logs to review" : "Paths to review";
        tableBox.classList.toggle("sigma",Boolean(sigmaOnly));
        const previous = tableBox.querySelector(".grid");
        const offset = previous && tableBox.classList.contains("hunter") === hunterOnly ? previous.scrollLeft : 0;
        tableBox.classList.toggle("hunter",hunterOnly);
        resize.disconnect();
        grid(tableBox,display,hunterOnly ? hunterColumns : sigmaOnly ? sigmaColumns : columns,
            {open:openRow,order:hunterOnly ? hunterOrder : sigmaOnly ? sigmaOrder : order,
                title:hunterOnly ? "Persistence Hunter" : sigmaOnly ? "Sigma alerts" : "Alerts"});
        const node = tableBox.querySelector(".grid");
        if (node) {
            node.scrollLeft = offset;
            node.onscroll = updateScroll;
            resize.observe(node);
            resize.observe(node.querySelector("table"));
        }
        updateScroll();
    }
    render();
}
