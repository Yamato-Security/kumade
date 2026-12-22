// Keep the live tables separate. A large firewall inventory need not be
// expanded just to inspect the processes or a few connections.
function inventory(context) {
    const entries = context.providers;
    const index = new Map(entries.map((e,i) => [e.Provider,i]));
    const omissions = new Map(context.omissions.map(item => [item.file,item]));
    const available = entries.filter(e => !omissions.has(e.OutputFile));
    const names = [...index.keys()];
    const container = $("providers");
    const list = el("div"), dataset = el("div","dataset");
    let current = "", request = 0, query = "";

    async function read(name) {
        if (!index.has(name) || omissions.has(entries[index.get(name)].OutputFile)) return [[],[]];
        return block("live-"+index.get(name));
    }

    async function objects(name) {
        const [keys,rows] = await read(name);
        return rows.map(row => Object.fromEntries(keys.map((k,i) => [k,row[i]])));
    }

    function menu() {
        list.replaceChildren();
        const priorities = ["Processes","TcpConnections","UdpEndpoints","DnsCache","IpAddresses","Services","LocalUsers","LogonSessions"];
        const order = [...priorities.filter(n => index.has(n)),...names.filter(n => !priorities.includes(n))];
        for (const name of order) {
            const entry = entries[index.get(name)];
            const omitted = omissions.get(entry.OutputFile);
            const status = omitted ? "Unavailable" : entry.Status;
            if (!matchesAny([name,words(name),status],query)) continue;
            const title = el("i","",words(name));
            if (!["Success","Empty"].includes(status)) title.className = color(status);
            const option = button("",() => activate(name),title,el("span",omitted ? "red" : "",omitted ? status : count(entry.Rows)));
            option.title = entry.Provider+" · "+status;
            option.setAttribute("aria-pressed",name === current);
            list.append(option);
        }
        if (!list.childElementCount) list.append(el("p","note","No datasets match this search."));
    }

    function inspect(name, keys, row) {
        const value = k => row[keys.indexOf(k)];
        const pid = name === "Processes" ? value("ProcessId") : value("OwningProcess");
        const pivots = el("div","actions");
        if (pid && /^\d+$/.test(pid)) {
            const targets = name === "Processes" ? ["TcpConnections","UdpEndpoints"] : ["Processes"];
            for (const target of targets.filter(n => available.some(e => e.Provider === n))) {
                pivots.append(button("secondary",() => {
                    $("drawer").close();
                    query = menuSearch.querySelector("input").value = "";
                    activate(target,pid);
                },words(target)+" · PID "+pid,icon("arrow")));
            }
        }
        show(words(name),facts(keys.map((k,i) => [k,row[i]])),pivots.childElementCount ? pivots : null);
    }

    async function activate(name, pid = "") {
        const own = ++request;
        current = name;
        const entry = entries[index.get(name)];
        menu();
        const b = list.querySelector('[aria-pressed="true"]');
        if (b) list.scrollTop = b.getBoundingClientRect().top-list.getBoundingClientRect().top+list.scrollTop-48;
        const omitted = omissions.get(entry.OutputFile);
        if (omitted) {
            dataset.replaceChildren(el("h3","",words(name),pill("Unavailable")),
                empty(omitted.reason,omitted.file+(omitted.unverified ?
                    " was excluded. Verify the original collection before using this dataset." :
                    " was verified. Review the original file for the data.")));
            return;
        }
        dataset.replaceChildren(el("p","muted","Opening "+words(name)+"…"));
        try {
            const [keys,rows] = await read(name);
            if (own !== request) return;
            const target = name === "Processes" ? "ProcessId" : "OwningProcess";
            const pane = el("div"), filters = el("div","filters"), order = {};
            const heading = el("div","card-head",el("h3","",words(name),pill(entry.Status)),
                jump("Dataset details",() => show(words(name),fields(entry))));
            const subtitle = el("p","note",count(entry.Rows)+" rows · "+date(entry.StartedUtc)+" · "+size(entry.Bytes));
            dataset.replaceChildren(heading,subtitle);
            if (entry.Message) dataset.append(el("p","footnote text",entry.Message));
            if (!rows.length) {
                dataset.append(empty("No rows returned","Check the dataset status and collection time for context."));
                return;
            }
            const first = {
                Processes:["Name","ProcessId","ParentProcessId","Owner","ExecutablePath","CommandLine","CreationTimeUtc"],
                TcpConnections:["RemoteAddress","RemotePort","State","ProcessName","OwningProcess","LocalAddress","LocalPort"],
                UdpEndpoints:["LocalAddress","LocalPort","ProcessName","OwningProcess"],
                Services:["Name","State","StartMode","PathName"],
                LocalUsers:["Name","Domain","Disabled","Sid"]
            }[name] || [];
            const names = [...new Set([...first.filter(k => keys.includes(k)),...keys.slice(3),...keys.slice(0,3)])];
            const columns = names.map(k => [k,r => r[keys.indexOf(k)]]);
            const field = el("select");
            field.setAttribute("aria-label","Live data column");
            selectOptions(field,"All fields",names.map(n => [n,n]));
            function render() {
                const needle = search.querySelector("input").value.trim().toLowerCase();
                const ix = keys.indexOf(field.value);
                const filtered = rows.filter(r => (!pid || r[keys.indexOf(target)] === pid) &&
                    (ix < 0 ? matchesAny(r,needle) : includes(r[ix],needle)));
                grid(pane,filtered,columns,{live:true,title:words(name),open:row => inspect(name,keys,row),order});
            }
            const search = searchField("Search "+words(name).toLowerCase(),render);
            field.onchange = render;
            filters.append(search,field,button("reset",() => {
                if (pid) return activate(name);
                field.value = search.querySelector("input").value = "";
                render();
            },"Reset filters"));
            if (pid) filters.append(button("chip",() => activate(name),"PID "+pid,icon("close")));
            dataset.append(filters,pane);
            if (pid) dataset.append(el("p","footnote","This view matches the PID across different capture times. Check creation times for PID reuse."));
            render();
        } catch {
            if (own === request) dataset.replaceChildren(empty("Cannot read this dataset","Check the original LiveInfo files and their integrity."));
        }
    }

    const menuSearch = searchField("Find a dataset",value => {query = value; menu();});
    const countRows = available.reduce((n,e) => n+e.Rows,0);
    const totals = available.length === entries.length ? count(entries.length)+" datasets" :
        count(available.length)+" of "+count(entries.length)+" datasets available";
    $("provider-count").textContent = totals+" · "+count(countRows)+" rows";
    if (!entries.length) {
        container.append(empty("No live inventory recorded",context.sources.some(s => s.live) ?
            "Check the run settings and any collection errors." :
            "This was an offline collection. Running processes, sessions and network sockets require a live Windows capture."));
    } else {
        container.append(el("div","provider-list",menuSearch,list),dataset);
        activate(index.has("Processes") ? "Processes" : names[0]);
    }
    return {objects,available:available.length};
}

async function systemInfo(context, live) {
    const [hosts,systems,builds,zones,disks,users,profiles] = await Promise.all(
        ["HostInfo","OperatingSystem","OsBuild","TimeZone","LogicalDisks","LocalUsers","UserProfiles"].map(live.objects));
    const source = context.sources.find(s => s.host?.software?.version || s.host?.system?.name) || context.sources[0];
    const host = hosts[0] || {}, os = systems[0] || {}, build = builds[0] || {};
    const system = source?.host?.system || {}, software = source?.host?.software || {};
    const v = software.version || {};
    const name = host.Name || system.name || source?.computer || "Unknown computer";
    const isLive = context.sources.some(s => s.live);
    const image = context.sources.some(s => s.image);
    const origin = isLive ? "Live Windows" : image ? "Offline image" : "Offline directory";
    const fs = [...new Set(disks.map(d => d.FileSystem).filter(Boolean))].join(", ") || (image ? "NTFS" : "");
    const buildNumber = [os.BuildNumber || build.CurrentBuildNumber || v.build,build.Ubr || v.update].filter(n => n != null && n !== "").join(".");
    const product = (os.Caption || build.ProductName || v.product || "").replace(/^Microsoft /,"");
    const release = build.DisplayVersion || v.release;
    const installed = os.InstallTimeUtc || build.InstallTimeUtc || v.installed;
    const tz = zones[0]?.Id || system.timezone;
    const diskInfo = disks.find(d => d.DeviceId === os.SystemDrive) || disks.find(d => d.FileSystem);
    const diskLabel = diskInfo ? [diskInfo.DeviceId,diskInfo.FileSystem,diskInfo.Size ? size(diskInfo.Size) : ""].filter(Boolean).join(" · ") :
        source?.image ? [source.image.DriveLetter ? source.image.DriveLetter+":" : "",fs,size(source.image.Length)].filter(Boolean).join(" · ") : fs;
    const person = host.UserName || software.lastUser;
    const profileCount = profiles.length || software.profiles?.length;
    const label = source?.computer;
    facts([
        ["OS",[product,release].filter(Boolean).join(" ") || "Unknown"],
        ["Build",buildNumber || "Unknown"],["Installed",installed ? date(installed) : "Unknown"],
        ["File system",diskLabel || "Unknown"],
        [person ? (host.UserName ? "Current user" : "Last user") : "Profiles",person || (profileCount ? count(profileCount) : "Unknown")],
        [label && label !== name ? "Run label" : "Time zone",label && label !== name ? label : tz || "Unknown"]
    ],$("machine"));
    $("host-more").onclick = () => {
        const parts = [
            facts([["Computer",name],["Collection label",label],["Input",origin],["Source",source?.id],
                ["Domain",host.Domain || system.domain],["OS",product],["Release",release],["Build",buildNumber],
                ["Installed (UTC)",installed],["Booted (UTC)",os.BootTimeUtc],["Last shutdown",system.shutdown],
                ["Time zone",tz],["Architecture",os.OsArchitecture || system.architecture || host.SystemType],
                ["Hardware",[host.Manufacturer,host.Model].filter(Boolean).join(" ")],
                ["Logical CPUs",host.NumberOfLogicalProcessors],["RAM",size(host.TotalPhysicalMemory)],
                ["File systems",fs],["Current user",host.UserName],["Last recorded user",software.lastUser]]),
            el("p","footnote","The installation time describes the recorded Windows installation. An upgrade can change it. Unknown fields were unavailable in the collected evidence.")
        ];
        if (disks.length) parts.push(el("h3","","Logical drives"),objectGrid(disks,["DeviceId","VolumeName","FileSystem","Size","FreeSpace"]));
        if (users.length) parts.push(el("h3","","Local accounts"),objectGrid(users,["Name","Domain","Disabled","Sid"]));
        if (profiles.length) parts.push(el("h3","","Profiles"),objectGrid(profiles,["LocalPath","Sid","LastUseTimeUtc"]));
        for (const s of context.sources) {
            parts.push(el("h3","",s.id),facts([["Source",s.root],["Collection label",s.computer],["Metadata only",s.metadataOnly ? "Yes" : "No"]]));
            if (s.image) parts.push(fold("NTFS volume",fields(s.image)));
            if (s.snapshot) parts.push(fold("Volume shadow copy",fields(s.snapshot)));
            if (s.host?.system) parts.push(fold("SYSTEM hive",fields(s.host.system)));
            if (s.host?.software) {
                const {profiles,...rest} = s.host.software;
                parts.push(fold("SOFTWARE hive",fields(rest)));
                if (profiles?.length) parts.push(el("h3","","Registered profiles"),objectGrid(profiles,["path","sid"]));
            }
        }
        show("System and users",...parts);
    };
    return {name,origin};
}
