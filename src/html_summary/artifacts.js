// Keep every matching ID. Attribute bytes to a default definition first,
// then to an opt-in definition, then a late scan. Break ties by stable ID
// so reordering a catalogue cannot change the chart.
function artifactIndex(run, context, rows) {
    const selected = new Set(run.selected);
    const families = new Map(), categories = new Map(), choices = new Map();
    for (const group of run.categories) {
        group.members = [];
        group.ids.forEach(id => choices.set(id,group));
    }
    function add(def) {
        const {Id,Name,Category} = def;
        const extra = !choices.has(Id);
        const group = choices.get(Id) || {
            label:Category, topic:additionalArtifacts.get(Id)?.[2] || Category, members:[], cautions:[], extra:true
        };
        const label = group.topic;
        const tags = extra ? ["PotentiallyMalicious"] : group.cautions.length ?
            group.cautions.map(tag => tag === "Potentially malicious" ? "PotentiallyMalicious" : tag) : ["Default"];
        if (!categories.has(label)) {
            categories.set(label,{label,short:label,choices:new Set(),tone:0});
        }
        const cat = categories.get(label);
        const note = (run.builtin || extra) && (notes.get(Id.replace(/^windows\./,"")) || typeNotes.get(Category));
        const item = {
            def,id:Id,name:Name,cat,group,tags,scope:run.scope?.[Id] || {},rank:extra ? 2 : group.option ? 1 : 0,
            enabled:extra || selected.has(Id),coverage:[],matches:[],
            note:note || "Custom catalog entry. Check the selectors and matched paths to establish what this collection includes.",
            patterns:[...def.Patterns,...def.ProfilePatterns.map(p => "<Profile>/" + p),...def.RawPaths]
        };
        cat.choices.add(group);
        group.members.push(item);
        families.set(Id,item);
    }
    run.catalog.forEach(add);
    for (const row of rows) {
        if (!row.matches?.length) row.matches = row.ArtifactIds.split(";").filter(Boolean);
        if (!row.matches.length) row.matches = ["unknown"];
        if (row.matches.length > 1) row.matches = [...new Set(row.matches)];
        let primary;
        for (const id of row.matches) {
            if (!families.has(id)) {
                const [Name,Category] = additionalArtifacts.get(id) ?? [id,"Additional files"];
                add({Id:id,Name,Category,Patterns:[],RawPaths:[],ProfilePatterns:[]});
            }
            const a = families.get(id);
            a.matches.push(row);
            if (!primary || a.rank < primary.rank || (a.rank === primary.rank && id < primary.id)) primary = a;
        }
        row.primaryId = primary.id;
    }
    for (const c of context.coverage) families.get(c.ArtifactId)?.coverage.push(c);
    for (const c of categories.values()) {
        for (const group of c.choices) {
            const enabled = group.members.filter(a => a.enabled);
            group.state = !enabled.length ? "Disabled" :
                enabled.length < group.members.length ? count(enabled.length)+" of "+count(group.members.length)+" enabled" :
                enabled.some(a => a.matches.length || a.coverage.some(r => ["Unknown","Partial"].includes(r.Status))) ? "Enabled" : "Skipped";
        }
    }
    return {families,categories};
}

function explorer(run, context, rows) {
    const {families,categories} = artifactIndex(run,context,rows);
    const groups = [...families.values()];
    const all = [...categories.values()].sort((a,b) => by(a.label,b.label));
    all.forEach((c,i) => c.tone = 1+i%8);
    const shared = $("shared-matches");
    let choice = null;
    const filters = new Set(), sources = new Set([...context.sources.map(s => s.id),...rows.map(r => r.SourceId)]);
    let metric = "bytes", expanded = false, mode = "groups", artifact = null;
    const sortGroup = {index:5,sign:-1}, sortFile = {index:3,sign:-1};
    const input = $("artifact-search"), source = $("source"), state = $("state"), category = $("category");
    const go = () => $("artifacts").scrollIntoView();
    const activeSource = row => !source.value || row.SourceId === source.value;
    const mainGroup = row => families.get(row.primaryId);
    const inSelection = row => {
        if (choice) return row.matches.some(id => families.get(id).group === choice);
        if (!filters.size) return true;
        return shared.checked ? row.matches.some(id => filters.has(families.get(id).cat)) : filters.has(mainGroup(row).cat);
    };

    // Count once per topic even if several definitions in it match. A
    // selection of multiple topics always uses the union of the records.
    function measure() {
        for (const c of all) c.bytes = c.files = c.attempts = 0;
        function add(c,r) {
            c.bytes += r.BytesRead;
            c.files += Number(success(r));
            c.attempts++;
        }
        for (const r of rows) {
            if (!activeSource(r)) continue;
            if (!shared.checked || r.matches.length === 1) add(mainGroup(r).cat,r);
            else for (const c of new Set(r.matches.map(id => families.get(id).cat))) add(c,r);
        }
    }
    const stateName = a => !a.enabled ? "Disabled" :
        a.coverage.some(r => activeSource(r) && ["Partial","Unknown"].includes(r.Status)) ? "Incomplete" :
        a.matches.some(activeSource) ? "Enabled" : "Skipped";
    function sizeColumn(items, get, category) {
        const max = items.reduce((n,r) => Math.max(n,get(r)),0);
        return (n,r) => {
            if (!n) return size(n);
            const fill = el("span","value");
            fill.style.width = (100*n/max)+"%";
            fill.style.backgroundColor = "var(--bar"+(category(r).tone || 1)+")";
            const cell = el("div","cell-size",size(n),el("span","rail",fill));
            cell.title = count(n)+" bytes read · "+(100*n/max).toFixed(1)+"% of the largest visible result";
            return cell;
        };
    }
    const groupsForSource = a => !source.value ? a.matches : a.matches.filter(activeSource);
    const sum = items => items.reduce((n,r) => n+r.BytesRead,0);

    const hint = $("chart-hint"), originalHint = hint.textContent;
    function chart() {
        const list = all.filter(c => c.attempts).sort((a,b) => b[metric]-a[metric]);
        const max = list[0]?.[metric] || 1;
        const area = $("bars");
        segment("metric",metric,key => {metric = key; chart();});
        area.replaceChildren();
        if (!list.length) {
            area.append(empty("No file records","Check the selected artifacts and discovery issues in the run details."));
        } else {
            area.append(el("div","scale",...["Category","","Files","Size"].map(s => el("span","",s))));
        }
        area.dataset.more = list.length > 8;
        for (const c of expanded ? list : list.slice(0,8)) {
            const fill = el("span","value");
            fill.style.width = (100*c[metric]/max)+"%";
            if (c[metric]) fill.style.minWidth = "3px";
            const row = button("bar" + (filters.size ? " dimmed" : ""),() => {
                toggle(c);
                const replacement = Array.from(area.querySelectorAll("button")).find(b => b.title === row.title);
                replacement?.focus({preventScroll:true});
            },el("span","bar-title",c.short),el("span","rail",fill),el("span","number",count(c.files)),el("span","amount",size(c.bytes)));
            row.style.setProperty("--tone","var(--bar"+c.tone+")");
            row.setAttribute("aria-pressed",filters.has(c));
            row.title = c.label+" · "+count(c.files)+" collected · "+count(c.bytes)+" bytes read";
            area.append(row);
        }
        const actions = el("div","actions");
        if (filters.size) {
            let files = 0, bytes = 0;
            for (const r of rows) {
                if (!activeSource(r) || !inSelection(r)) continue;
                files += Number(success(r));
                bytes += r.BytesRead;
            }
            hint.replaceChildren(jump(count(files)+" collected · "+size(bytes)+" · View selection",go));
            actions.append(button("jump",() => {filters.clear();refresh();},"Clear categories"));
        } else hint.textContent = shared.checked ?
            "Each category includes shared files. Selecting several counts each file once." : originalHint;
        actions.append(jump(filters.size ? "View selection" : "Explore artifacts",go));
        const more = list.length > 8 ? button("jump",() => {expanded=!expanded;chart();},
            expanded ? "Show fewer" : "All "+count(list.length)+" categories",icon("next")) :
            el("span","muted",count(list.length)+" categories");
        more.setAttribute("aria-expanded",expanded);
        $("chart-actions").replaceChildren(more,actions);
    }

    function fileDetail(r) {
        const pairs = [
            ["Source",r.SourceId],["Computer",r.Computer],["Source path",r.SourcePath],
            ["Counted under",mainGroup(r).cat.label],["Stream",r.StreamName],["Output path",r.RelativeOutputPath],["Method",r.Method],
            ["Result",pill(r.Status)],["Reason",r.Reason],["Bytes read",count(r.BytesRead)+" ("+size(r.BytesRead)+")"],
            ["Logical size",r.LogicalSize == null ? null : count(r.LogicalSize)+" B"],["Read retries",r.SourceReadRetries],
            ["SHA-256",el("code","",text(r["SHA-256"]))],["Verified",r.Verified ? "Yes" : "No"],
            ["Changed during read",r.ChangedDuringRead ? "Yes" : "No"],["Started",r.StartedUtc],["Finished",r.FinishedUtc],
            ["Created",r.CreatedUtc],["Modified",r.ModifiedUtc],["Accessed",r.AccessedUtc],
            ["File ID",r.SourceFileId],["Observation ID",r.ObservationId]
        ];
        show("File or stream",facts(pairs),el("h3","","Matched artifacts"),
            ...r.matches.map(id => jump(families.get(id).name,() => groupDetail(families.get(id)))),
            el("p","footnote","Verification refers to the stored bytes. A live read can span multiple changes to the source."));
    }
    function focusFamily(a) {
        $("drawer").close();
        artifact = a;
        choice = null;
        input.value = "";
        filters.clear();
        setMode("files");
        go();
    }
    function groupDetail(a) {
        const d = a.def;
        const list = groupsForSource(a);
        const coverage = a.coverage.filter(activeSource);
        const selectors = [];
        for (const [title,items] of [
            ["Volume-relative patterns",d.Patterns],["Profile roots",d.ProfileRoots],["Profile-relative patterns",d.ProfilePatterns],
            ["Raw NTFS paths",d.RawPaths],["Excluded paths",d.ExcludePatterns]
        ]) {
            if (items?.length) selectors.push(el("h3","",title),el("ul","",...items.map(i => el("li","",i))));
        }
        const primary = list.filter(r => mainGroup(r) === a);
        const flag = a.group.option;
        show(a.name,el("p","details",a.note),facts([
            ["Artifact ID",el("code","",a.id)],["Category",a.cat.label],["Selection",a.enabled ? pill("Enabled") : pill("Disabled")],
            ["Selection group",a.group.label],
            ...(a.scope.selector ? [["Category selector",el("code","",a.scope.selector)]] : []),
            ["Source OS",a.scope.os || "No OS restriction"],
            ["Usual acquisition stage",a.scope.stage ? "Disk stage "+a.scope.stage : "After the catalog"],
            ["Collection option",flag ? el("code","",flag) : a.group.extra ? "Additional acquisition" : "On by default"],
            ["Sensitivity tags",a.tags.join(" · ")],
            ["Source",source.value || "All sources"],
            ["Collected",count(list.filter(success).length)+" of "+count(list.length)+" matching records"],
            ["Bytes read",count(sum(list))+" ("+size(sum(list))+")"],
            ["Assigned to this artifact",count(primary.filter(success).length)+" files · "+size(sum(primary))],
            ["Shared with other artifacts",count(list.filter(r => r.matches.length > 1).length)+" records"],
            ["Partial / failed",count(list.filter(r => r.Status === "Partial").length)+" / "+count(list.filter(r => r.Status === "Failed").length)]
        ]), list.length && el("div","actions",button("primary",() => focusFamily(a),"View all "+count(list.length)+" records",icon("arrow"))),
            list.length && el("h3","",list.length > 3 ? "Example source paths" : "Source paths"),
            ...list.slice(0,3).map(r => el("p","location",r.SourcePath+(r.StreamName ? " · "+r.StreamName : ""))),
            coverage.length && el("h3","","Coverage by source"),
            ...coverage.map(r => fold(r.SourceId+" · "+words(r.Status),fields(r))),
            ...selectors);
    }

    function chips() {
        const list = $("chips");
        list.replaceChildren();
        for (const c of filters) list.append(button("chip",() => toggle(c),c.short,icon("close")));
        if (choice) list.append(button("chip",() => {choice=null; render();},choice.label,icon("close")));
        if (artifact) list.append(button("chip",() => {artifact=null; render();},artifact.name,icon("close")));
        $("reset").disabled = !(artifact || choice || filters.size || source.value || input.value || state.value);
    }
    function render() {
        chips();
        const needle = input.value.trim().toLowerCase();
        const eligible = a => choice ? a.group === choice : !filters.size || filters.has(a.cat);
        const hits = a => matchesAny([a.name,a.id,a.scope.selector,a.scope.os,a.cat.label,a.group.label,a.group.option,...a.group.cautions,...a.tags,a.note],needle) ||
            matchesAny(a.patterns,needle);
        const hitRows = r => matchesAny([r.SourcePath,r.relative,r.StreamName,r.RelativeOutputPath,r["SHA-256"],r.Reason,r.SourceId],needle);
        if (mode === "groups") {
            const matches = [];
            for (const a of groups) {
                if (!eligible(a)) continue;
                const status = stateName(a);
                if (state.value && status !== state.value) continue;
                const list = groupsForSource(a);
                if (needle && !hits(a) && !list.some(hitRows)) continue;
                const example = (needle && list.find(hitRows)) || list[0];
                matches.push({a,status,location:example?.relative || example?.SourcePath || a.patterns[0] || "—",files:list.filter(success).length,bytes:sum(list)});
            }
            grid($("art-table"),matches,[
                ["Artifact",r => r.a.name,(s,r) => el("div","wrap-text",s,el("small","",r.a.scope.selector || r.a.cat.short))],
                ["State",r => r.status,pill],
                ["Selection",r => r.a.group.option || (r.a.group.extra ? "Additional" : "On by default"),
                    (v,r) => el("div","wrap-text",v,el("small","","Tags: "+r.a.tags.join(", ")))],
                ["Location",r => r.location,(v,r) => el("div","path",v,el("small","",r.a.matches.some(activeSource) ? "Example path" : "Catalog pattern"))],
                ["Files",r => r.files,count,"num"],
                ["Size",r => r.bytes,sizeColumn(matches,r => r.bytes,r => r.a.cat),"num"],
                ["What it records",r => r.a.note,v => el("div","wrap-text",v)]
            ],{open:r => groupDetail(r.a),title:"Artifact families",order:sortGroup});
            $("scope-note").textContent = "Select an artifact for paths, coverage and file details. Families include shared matches. The chart assigns shared records to a default artifact first, then an optional artifact, then a scan. The artifact ID breaks ties. Skipped means no record was acquired or planned for this source.";
        } else {
            const hitIds = needle ? new Set(groups.filter(hits).map(a => a.id)) : null;
            const matches = (artifact?.matches || rows).filter(r => activeSource(r) && inSelection(r) &&
                (!state.value || (state.value === "Collected" ? success(r) : r.Status === state.value)) &&
                (!needle || hitRows(r) || r.matches.some(id => hitIds.has(id))));
            grid($("art-table"),matches,[
                ["Source path",r => r.SourcePath,(v,r) => el("div","wrap-text",v+(r.StreamName ? " · "+r.StreamName : ""),el("small","",r.SourceId))],
                ["Artifact",r => mainGroup(r).name,(v,r) => el("div","",v,r.matches.length>1 ? el("small","","+"+(r.matches.length-1)+" more") : "")],
                ["Status",r => r.Status,pill],
                ["Bytes read",r => r.BytesRead,sizeColumn(matches,r => r.BytesRead,r => mainGroup(r).cat),"num"],
                ["Modified (UTC)",r => r.ModifiedUtc,date],["Result / output",r => r.Reason || r.RelativeOutputPath,v => el("div","path",text(v))]
            ],{open:fileDetail,title:"Files and streams",order:sortFile});
            $("scope-note").textContent = count(matches.filter(success).length)+" collected · "+count(sum(matches))+" bytes read. Select a row for exact paths, hashes, timestamps and other matches.";
        }
    }
    function refresh() { chart(); render(); }
    function toggle(c) {
        if (filters.has(c)) filters.delete(c);
        else filters.add(c);
        artifact = choice = null;
        refresh();
    }
    function setMode(next, status = "") {
        mode = next;
        if (mode === "groups") artifact = null;
        const values = mode === "groups" ? ["Enabled","Disabled","Skipped","Incomplete"] :
            ["Collected","Acquired","Transferred","Partial","Failed","NotPresent"];
        selectOptions(state,"All states",values.map(v => [v,words(v)]));
        state.value = status;
        segment("mode",mode,m => setMode(m));
        refresh();
    }
    function reset() {
        artifact = choice = null;
        filters.clear();
        input.value = source.value = state.value = "";
        measure();
    }
    selectOptions(source,"All sources",[...sources].map(s => [s,s]));
    selectOptions(category,"Filter categories",all.map((c,i) => [String(i),c.short]));
    category.onchange = () => {
        if (category.value) toggle(all[+category.value]);
        category.value = "";
    };
    shared.onchange = source.onchange = () => {measure(); refresh();};
    state.onchange = render;
    input.oninput = debounce(render);
    $("reset").onclick = () => {reset(); refresh();};
    measure();
    setMode("groups");
    return {
        categories:all, fileDetail,
        files(status) { reset(); setMode("files",status); go(); },
        select(group) { reset(); choice = group; setMode("groups"); go(); }
    };
}
