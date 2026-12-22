// Use the collector's ratings and signed quality values. Keep alert counts
// independent of the number of sampled YARA strings or collected files.
async function alertExplorer(run, context, manifest, artifacts) {
    const levels = ["Critical","High","Medium","Low","Informational","Unrated"];
    const sources = [
        {key:"files",label:"File YARA",icon:"file",option:"Scan files with YARA"},
        {key:"process",label:"Process YARA",icon:"pulse",option:"Process-memory YARA"},
        {key:"persistence",label:"Persistence Hunter",icon:"shield",option:"Hunt persistence"}
    ];
    const all = [], paths = new Map();
    const filter = {source:null,level:null,rule:null,path:null};
    let needle = "";
    const badge = level => el("span","severity sev-"+levels.indexOf(level),level);
    const basename = p => p.split(/[\\/]/).pop() || p;
    const normal = p => p.replace(/\//g,"\\").replace(/^\\\\\?\\/,"");
    const absolute = p => /^[A-Za-z]:\\/.test(p);
    const totals = items => levels.map(l => items.filter(r => r.level === l).length);
    const settingFor = source => run.settings.find(([k]) => k.startsWith(source.option))?.[1];
    const files = new Map(context.sources.map(s => [s.id,s]));
    const liveHosts = new Set(context.sources.filter(s => s.live && !s.snapshot).map(s => s.computer));

    // Only join exact, case-insensitive drive paths on the same live host.
    // Never infer that two bare names, offline roots or snapshots are identical.
    function target(source, r) {
        if (source.key === "process") return normal(r.ImagePath || r.ProcessName || "");
        if (source.key === "files") {
            const volume = files.get(r.SourceId);
            const root = normal(volume?.root || "");
            if (volume?.live && !volume.snapshot && absolute(root)) {
                return root.replace(/\\?$/,"\\")+normal(r.FilePath);
            }
            return r.SourceId+" / "+r.FilePath;
        }
        const value = normal(r.Value || "").replace(/^"([^"]+)"$/,"$1");
        const resolved = normal(r.ResolvedPath || "");
        return absolute(value) && resolved && value.slice(3).toLowerCase() === resolved.toLowerCase()
            ? value : resolved || r.Path || r.Value || "";
    }

    function add(source,r) {
        const hunter = source.key === "persistence";
        const rank = String(hunter ? r.Severity : r.Level).toLowerCase();
        const level = levels.find(l => l.toLowerCase() === rank) || "Unrated";
        const name = hunter ? r.Technique || r.CheckID : r.Rule;
        const rule = JSON.stringify(hunter ? ["check",r.CheckID] : ["yara",r.Namespace,r.Rule]);
        const computer = hunter ? r.Comp : r.Computer;
        const location = target(source,r);
        const shared = computer && absolute(location) &&
            (source.key === "process" || (source.key === "files" && files.get(r.SourceId)?.live) ||
                (hunter && liveHosts.has(computer)));
        const key = JSON.stringify([shared ? "" : source.key,computer,location.toLowerCase(),
            !shared && source.key === "process" ? r.PID : null]);
        if (!paths.has(key)) paths.set(key,{location,computer,sources:new Set(),hits:0});
        const path = paths.get(key);
        path.hits++;
        path.sources.add(source);
        all.push({source,r,level,rule,name,path});
    }

    for (const s of sources) {
        const scan = context.scans[s.key];
        const id = "alerts-"+s.key;
        const table = $(id) ? await block(id,true) : null;
        const status = scan?.status ?? (s.key === "process" ? run.summary.ProcessScanStatus : null);
        const missing = !table && (scan || status || (s.key === "process" && context.omissions.some(o => o.file.endsWith("/YaraScan/Summary.json"))));
        s.state = status === "Failed" ? "Failed" : missing ? "Unavailable" : status ||
            (settingFor(s) === "Disabled" ? "Disabled" : "Not run");
        s.hits = status === "Failed" && !table?.length ? null : table?.length;
        if (table) for (const r of table) add(s,r);
        s.note = s.hits == null ? "" : s.key === "persistence" ? "of "+count(scan.findings)+" findings" :
            count(scan.matches)+(s.key === "files" ? (scan.matches === 1 ? " file" : " files") :
                (scan.matches === 1 ? " process" : " processes"));
    }

    $("alert-guide").onclick = () => show("How to interpret alerts",
        el("h3","","YARA matches"),
        el("p","note","Each rule match on a file or process counts once. Multiple string locations can explain one match. Security software can hold signatures or copies of suspicious content in memory. Check the path, process identity and surrounding activity."),
        el("p","note","Kumade uses a recognized severity or level from rule metadata first. Otherwise it groups scores from 0 to 100 into these triage levels. Quality is a separate rule metric and can be negative."),
        facts([["Critical","90–100"],["High","80–89"],["Medium","60–79"],["Low","40–59"],
            ["Informational","0–39"],["Unrated","No recognized level or usable score"]]),
        el("h3","","Persistence Hunter"),
        el("p","note","Each Medium or High persistence finding is an alert. The full Persistence.csv also contains lower-priority findings. A startup entry can be legitimate and does not prove execution."),
        el("h3","","Paths to review"),
        el("p","note","Paths seen by multiple scans come first, followed by the most frequent targets. Only matching absolute paths on the same live host connect different scans. A shared path does not establish identical file contents. Check hashes and times."),
        el("h3","","Scan coverage"),
        el("p","note","Partial scans can miss evidence. Failed, unavailable or disabled scans cannot establish an absence of matches. See Run details for coverage and errors."));
    const available = sources.some(s => s.hits != null && s.state !== "Failed");
    const nav = $("alert-count");
    nav.hidden = !all.length;
    nav.textContent = count(all.length);
    const summary = $("alert-summary");
    const none = available ? "No alerts in the available results." : "No alert results available.";
    const counts = totals(all);
    summary.textContent = all.length ? levels.map((l,i) => l+" "+count(counts[i])).join("  ·  ") : none;
    const sourceBox = $("alert-sources");
    const metric = (item, title, symbol, hits, subtitle, state) => {
        const tile = button("alert-source",() => toggle("source",item),
            el("span","metric-label",icon(symbol),title),
            el("span","metric-line",el("strong","",hits == null ? "—" : count(hits)),el("small","",subtitle)),
            state && el("span","scan-state "+color(state),state));
        tile.disabled = !hits;
        sourceBox.append(tile);
        return tile;
    };
    const total = metric(null,"All alerts","layers",available || all.length ? all.length : null,
        all.length ? count(new Set(all.map(a => a.rule)).size)+" rules & checks" : "Available results");
    for (const s of sources) s.tile = metric(s,s.label,s.icon,s.hits,s.note,s.state);
    if (!all.length) return;
    $("alert-content").hidden = false;
    summary.className = "alert-print";
    const search = searchField("Search rules, paths, PIDs, hashes or metadata",v => {needle = v; render();});
    function reset(path = null) {
        needle = search.querySelector("input").value = "";
        Object.assign(filter,{source:null,level:null,rule:null,path});
        render();
    }
    function toggle(key, value) {
        filter[key] = filter[key] === value ? null : value;
        render();
    }
    const result = el("span","muted");
    result.setAttribute("role","status");
    $("alert-tools").append(search,result,button("reset",() => reset(),"Reset filters"));

    function distribution(rows) {
        const legend = el("div","alert-key");
        const ring = el("div","alert-ring",el("div","",el("strong","",count(rows.length)),el("span","","alerts")));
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
        if (!rows.length) for (const panel of [list,box]) panel.append(el("p","note","No matching alerts"));
    }

    function inspect({r,source,name,path,level}) {
        const hunter = source.key === "persistence";
        const process = source.key === "process";
        const pairs = [["Level",badge(level)],["Source",source.label],["Computer",path.computer],
            ["Target",path.location]];
        const parts = [];
        if (hunter) {
            pairs.push(["Check",r.CheckID],["MITRE ATT&CK",r.MitreID],["Location",r.Path],
                ["Value",r.Value],["Source file",r.SourceFile],["Record status",r.RecordStatus],
                ["SHA-256",r.SHA256],["Signer status",r.SignerStatus]);
            parts.push(el("p","note text",r.Description));
            if (r.PolicyReason) parts.push(el("p","note text",r.PolicyReason));
        } else {
            pairs.push(["Score",r.Score],["Quality",r.Quality],["Namespace",r.Namespace],
                ["Tags",r.Tags],["Scan status",r.ScanStatus]);
            if (process) {
                pairs.push(["Process",r.ProcessName],["PID",r.PID],["Created",r.ProcessCreatedUtc],
                    ["Scanned",r.CollectedUtc]);
            } else {
                pairs.push(["Source ID",r.SourceId],["Size",size(r.Size)],["SHA-256",r.SHA256],
                    ["Collection",r.CollectionStatus],["Acquired SHA-256",r.AcquiredSHA256],
                    ["Acquired hash matches",r.HashMatchesAnalysis]);
                const row = r.ObservationId && manifest.find(f => f.ObservationId === r.ObservationId);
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
                if (typeof meta.description === "string") parts.push(el("p","note text",meta.description));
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
        const pivot = path.hits > 1 ? jump("Show all "+count(path.hits)+" alerts for this target",() => {
            $("drawer").close();
            reset(path);
            $("alerts").scrollIntoView();
        }) : null;
        show(name,pivot,facts(pairs),...parts,fold("Full record",fields(r)));
    }

    const order = {index:0,sign:1};
    const columns = [
        ["Level",a => levels.indexOf(a.level),(_,a) => badge(a.level)],
        ["Rule or check",a => a.name,(name,a) => el("div","wrap-text",name,
            a.r.MitreID && el("small","",a.r.MitreID))],
        ["Source",a => a.source.label,(v,a) => el("span","source-label",icon(a.source.icon),v)],
        ["Target",a => a.path.location,(v,a) => el("div","wrap-text",
            (a.r.ProcessName || basename(v))+(a.r.PID ? " · PID "+a.r.PID : ""),
            el("small","path",v))],
        ...["Score","Quality"].map(k => [k,a => a.r[k] ? Number(a.r[k]) : null,null,"num"])
    ];
    all.sort((a,b) => b.path.sources.size-a.path.sources.size ||
        sources.indexOf(a.source)-sources.indexOf(b.source) || by(a.name,b.name));
    function render() {
        total.setAttribute("aria-pressed",!filter.source);
        for (const source of sources) source.tile.setAttribute("aria-pressed",filter.source === source);
        const focus = document.activeElement;
        const group = focus.closest(".alert-chart");
        const rows = all.filter(a => (!filter.source || filter.source === a.source) &&
            (!filter.level || filter.level === a.level) && (!filter.rule || filter.rule === a.rule) &&
            (!filter.path || filter.path === a.path) &&
            (!needle || matchesAny([a.source.label,a.path.location,a.level,...Object.values(a.r)],needle)));
        const chips = $("alert-chips");
        chips.replaceChildren();
        for (const [key,label] of [["source",filter.source?.label],["level",filter.level],
            ["rule",filter.rule && all.find(a => a.rule === filter.rule).name],["path",filter.path?.location]]) {
            if (label) chips.append(button("chip",() => toggle(key,null),label,icon("close")));
        }
        result.textContent = count(rows.length)+" of "+count(all.length)+" alerts";
        distribution(rows);
        rankings(rows);
        if (group) {
            const items = Array.from(group.querySelectorAll("button"));
            const same = items.find(b => b.title ? b.title === focus.title : b.className === focus.className);
            (same || items[0] || search.querySelector("input")).focus({preventScroll:true});
        }
        grid($("alert-rows"),rows,columns,{open:inspect,order,title:"Alerts"});
    }
    render();
}
