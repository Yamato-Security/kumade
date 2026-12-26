// Sigma levels come directly from the rule. HTTP status and repetition do
// not change them. Preserve the log line even when its timestamp is absent.
function sigmaOverview(run, context) {
    const s = context.scans.sigma;
    const summary = run.summary;
    document.title = "Kumade · Sigma scan";
    document.querySelector(".eyebrow").textContent = "Sigma scan";
    $("hostname").textContent = "IIS & HTTPERR";
    $("result-state").append(icon(s.status === "Success" ? "check" : "partial"),s.status);
    $("result-state").classList.toggle("warn",s.status !== "Success");
    $("hero-meta").append(el("span","",icon("date"),date(summary.StartedUtc)),
        el("span","",icon("clock"),duration(summary.StartedUtc,summary.FinishedUtc)));
    $("version").textContent = " · Kumade "+summary.Version;
    document.querySelector(".overview-grid").remove();
    document.querySelector("nav a[href='#artifacts']").remove();
    document.querySelector("nav a[href='#live']").remove();
    $("artifacts").remove();
    $("live").remove();
    document.querySelector(".skip").href = "#alerts";
    document.querySelector(".skip").textContent = "Skip to alerts";
    document.querySelector("footer div:nth-child(2)").remove();
    $("alert-sources").hidden = true;
    $("alerts-heading").replaceChildren(icon("shield"),"Sigma alerts");
    document.querySelector("#alerts .footnote").textContent =
        "One alert per rule and matching log line. A correlation can cover multiple requests. Click a rule link to view its source.";
    for (const [name,n,symbol] of [
        ["Logs scanned",s.logs,"file"],["IIS requests",s.requests,"layers"],
        ["HTTPERR records",s.httpErrors,"pulse"],["Loaded rules",s.rules,"list"],
        ["Matched rules",s.status === "Unavailable" ? null : Object.keys(s.directory).length,"shield"],["Alerts",s.detections,"chart"]
    ]) $("totals").append(el("div","total",el("span","total-icon blue",icon(symbol)),
        el("span","",el("small","",name),el("strong","",n == null ? "—" : count(n)))));
    $("run-details").append(facts([["Started",summary.StartedUtc],["Finished",summary.FinishedUtc],
        ["Scan status",s.status],["Malformed rows",count(s.malformed)],["Unreadable logs",count(s.unreadable)],
        ["Unsupported logs",count(s.unsupported)],["Discovery errors",count(s.issues)]]));
}

// Use the links supplied by the exact package, even when an underlying
// implementation is a script rather than a standalone Sigma rule.
function sigmaDetails(row, info, parts, pairs) {
    const rule = webLink(info.url,"Open bundled YAML ↗");
    const original = info.original !== info.url && webLink(info.original,"Open upstream detection ↗");
    if (rule) pairs.push(["Rule file",rule]);
    if (original) pairs.push(["Original source",original]);
    if (!rule) pairs.push(["Rule source",row.RuleSource]);
    pairs.push(["Rule ID",row.RuleID],["Author",row.RuleAuthor],
        ["Log type",row.LogType],["Log line",row.SourceLine],["Timestamp",row.Timestamp],
        ["Client IP",row.ClientIP],["Server IP",row.ServerIP],["Site",row.Site || row.SiteID],
        ["Method",row.Method],["URI stem",row.URIStem],["URI query",row.URIQuery],
        ["HTTP status",row.Status],["Substatus",row.Substatus],["Win32 status",row.Win32Status],
        ["User agent",row.UserAgent]);
    if (info.description) parts.push(el("p","note text",webReferences(info.description)));
    if (info.correlation) parts.push(el("p","note","This line participated in a correlation. Select this rule in the chart or search for its ID to review the other requests."));
    if (row.LogType === "HTTPERR") {
        pairs.push(["Logged URI",row.LoggedURI],["HTTP.sys reason",row.ErrorReason],["Request queue",row.QueueName]);
        parts.push(el("p","note","HTTP.sys may have rejected this request before it reached IIS. Check the original logged URI."));
    }
    if (info.references?.length) parts.push(fold("Rule references",el("ul","rule-references",
        ...info.references.map(url => el("li","",webReferences(url))))));
}

function sigmaCoverage(scan, standalone) {
    const box = $("sigma-summary");
    if (!scan) return;
    const warning = scan.warning || [
        [scan.malformed,"malformed rows"],[scan.unreadable,"unreadable or incomplete logs"],
        [scan.unsupported,"unsupported logs"],[scan.issues,"discovery errors"]
    ].filter(([n]) => n).map(([n,t]) => count(n)+" "+t).join(" · ");
    if (!standalone && scan.logs != null) {
        box.append(el("strong","",icon("list"),"Sigma summary"));
        for (const [label,n] of [["Logs",scan.logs],["IIS requests",scan.requests],
            ["HTTPERR records",scan.httpErrors],["Rules loaded",scan.rules],["Matches",scan.detections]]) {
            box.append(el("span","",label," ",el("b","",count(n))));
        }
    }
    if (warning) box.append(el("span","sigma-warning","Coverage limited · "+warning));
    if (scan.correlationWarning) box.append(el("span","sigma-warning",scan.correlationWarning));
    box.hidden = !box.childElementCount;
}
