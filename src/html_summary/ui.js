// Render untrusted evidence as text. Only explicit web references become links.
const $ = id => document.getElementById(id);
const count = n => Number(n).toLocaleString("en-US");
const text = value => (value === "" || value == null) ? "—" : String(value);
const words = name => name.replace(/([a-z])([A-Z])/g, "$1 $2")
    .replace(/\b(Tcp|Udp|Ip|Smb|Dns|Os|Wmi|Ui|Bios|Utc|Pid|Ntlm|Rdp|Id)\b/g, s => s.toUpperCase());
const includes = (value, needle) => String(value ?? "").toLowerCase().includes(needle);
const matchesAny = (values, needle) => !needle || values.some(v => includes(v, needle));
const success = row => row.Status === "Acquired" || row.Status === "Transferred";
const date = s => s ? s.replace(/^(\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)(\.\d+)?Z$/, "$1 $2 UTC") : "Unknown";

function size(n) {
    if (n == null || n === "" || !Number.isFinite(+n)) return "—";
    if (n < 1024) return count(n) + " B";
    const unit = Math.min(6, Math.floor(Math.log2(n) / 10));
    return (+n / 1024 ** unit).toFixed(1) + " " + ["B","KiB","MiB","GiB","TiB","PiB","EiB"][unit];
}

function duration(from, to) {
    let s = Math.max(0, Math.round((Date.parse(to) - Date.parse(from)) / 1000));
    if (!Number.isFinite(s)) return "Unknown";
    if (s === 0) return "< 1s";
    return [s >= 3600 && Math.floor(s / 3600) + "h", s >= 60 && Math.floor(s / 60) % 60 + "m", s % 60 + "s"].filter(Boolean).join(" ");
}

function el(tag, css = "", ...children) {
    const node = document.createElement(tag);
    if (css) node.className = css;
    node.append(...children.filter(c => c != null));
    return node;
}

function icon(id) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    const use = document.createElementNS(ns, "use");
    use.setAttribute("href", "#" + id);
    svg.setAttribute("aria-hidden", "true");
    svg.append(use);
    return svg;
}

function button(css, fn, ...children) {
    const b = el("button", css, ...children);
    b.type = "button";
    b.addEventListener("click", fn);
    return b;
}

function color(value) {
    if (["Enabled","Complete","Success","Acquired"].includes(value)) return "green";
    if (["Disabled","Failed","Excluded","Error","Unavailable"].includes(value)) return "red";
    if (["Skipped","Pending","Unsupported","Unknown","Partial","Incomplete","NotPresent"].includes(value)) return "orange";
    return "blue";
}
const pill = value => el("span", "tag " + color(value), words(value));
const empty = (heading, message) => el("div","empty",el("strong","",heading),el("p","",message));
const jump = (name, fn) => button("jump", fn, name, icon("arrow"));
const setting = (name, value) => el("div","setting",name,": ",el("strong",color(value),value));

// Never let evidence select a browser scheme, executable, file or target.
// Opening an external source is always a separate user action.
function safeWebURL(raw) {
    if (typeof raw !== "string" || raw.length > 8192 ||
        !/^https?:\/\/[^/\\]/i.test(raw) || /[\s<>"\\\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/.test(raw)) return null;
    let url;
    try { url = new URL(raw); } catch { return null; }
    if (!["http:","https:"].includes(url.protocol) || !url.hostname || url.username || url.password) return null;
    // YARA Forge can export a duplicate slash before the GitHub blob path.
    if (url.hostname === "github.com")
        url.pathname = url.pathname.replace(/^(\/[^/]+\/[^/]+)\/\/+blob\//, "$1/blob/");
    return url.href;
}

function webLink(raw, label) {
    const href = safeWebURL(raw);
    if (!href) return null;
    const link = el("a","web-reference",label || raw);
    link.href = href;
    link.target = "_blank";
    link.rel = "noopener noreferrer nofollow";
    link.referrerPolicy = "no-referrer";
    link.title = href;
    if (label) link.setAttribute("aria-label",label+" (opens in a new tab)");
    return link;
}

// Keep the original reference visible and never interpret the input as markup.
function webReferences(value) {
    if (typeof value !== "string" || !/https?:\/\//i.test(value)) return text(value);
    const out = document.createDocumentFragment();
    let start = 0;
    for (const m of value.matchAll(/https?:\/\/(?:(?![,;]https?:\/\/)[^\s<>"'|\x00-\x1f])+/gi)) {
        if (m.index && !/[\s([={|,;"']/.test(value[m.index-1])) continue;
        let raw = m[0].replace(/[.,;!\]}]+$/, "");
        if (raw.endsWith(")") && !raw.includes("(")) raw = raw.slice(0,-1);
        const link = webLink(raw);
        if (!link) continue;
        out.append(value.slice(start,m.index),link);
        start = m.index+raw.length;
    }
    if (!start) return value;
    out.append(value.slice(start));
    return out;
}

function facts(pairs, node = el("dl")) {
    for (const [name, value] of pairs) {
        const dd = el("dd","text",value instanceof Node ? value : webReferences(value));
        dd.title = dd.textContent;
        node.append(el("dt","",name),dd);
    }
    return node;
}

function fields(object) {
    return facts(Object.entries(object).map(([k,v]) => [words(k), v && typeof v === "object"
        ? (Array.isArray(v) ? v.join("\n") : fields(v)) : v]));
}

function fold(title, ...children) {
    return el("details","",el("summary","",title),...children);
}

function show(title, ...children) {
    $("drawer-title").textContent = title;
    $("drawer-body").replaceChildren(...children.filter(Boolean));
    $("drawer-body").scrollTop = 0;
    if (!$("drawer").open) $("drawer").showModal();
    $("close-drawer").focus({preventScroll:true});
}

function selectOptions(select, label, entries) {
    select.replaceChildren(new Option(label,""),...entries.map(([v,t]) => new Option(t,v)));
}

function debounce(fn) {
    let timer;
    return () => {
        clearTimeout(timer);
        timer = setTimeout(fn,120);
    };
}

function searchField(label, changed) {
    const input = el("input");
    input.type = "search";
    input.placeholder = label;
    input.setAttribute("aria-label",label);
    input.spellcheck = false;
    input.addEventListener("input",debounce(() => changed(input.value.trim().toLowerCase())));
    return el("label","search",icon("search"),input);
}

function segment(id, key, onChange) {
    for (const b of $(id).querySelectorAll("button")) {
        b.setAttribute("aria-pressed", b.dataset.key === key);
        b.onclick = () => onChange(b.dataset.key);
    }
}

const collator = new Intl.Collator("en", {numeric:true,sensitivity:"base"});
const by = (a,b) => typeof a === "number" && typeof b === "number" ? a - b : collator.compare(a ?? "", b ?? "");

// Columns are [label, sort key, optional cell renderer, optional class].
// Retain the entire filtered result for sorting, with a bounded DOM window.
function grid(host, data, columns, {open, live, title = "Results", order = {}} = {}) {
    const limit = 75;
    const pages = Math.ceil(data.length / limit);
    let page = 0;
    let rows = data;
    if (!data.length) {
        host.replaceChildren(empty("No matching records","Try a different search or clear the filters."));
        return;
    }
    const head = el("tr"), body = el("tbody");
    const table = el("table","",el("thead","",head),body);
    const view = el("div","grid" + (live ? " live-table" : ""),table);
    table.setAttribute("aria-label",title);
    view.tabIndex = 0;
    const pager = el("div","pager");
    host.replaceChildren(view,pager);

    function draw() {
        const start = page * limit;
        const end = Math.min(rows.length,start + limit);
        body.replaceChildren();
        for (let i = start; i < end; i++) {
            const row = rows[i], tr = el("tr",open ? "actionable" : "");
            const inspect = () => open(row);
            if (open) tr.onclick = ev => {
                if (!ev.target.closest("button,a") && !window.getSelection().toString()) inspect();
            };
            columns.forEach(([,get,format,css],index) => {
                const value = get(row);
                const content = format ? format(value,row) : webReferences(value);
                const cell = el("td",css);
                if (!index && open) {
                    if (content instanceof Node && (content.matches?.("a") || content.querySelector?.("a"))) {
                        cell.append(content,button("linktext",inspect,"Details"));
                    } else cell.append(button("linktext",inspect,content));
                } else {
                    cell.append(live ? el("div","",content) : content);
                }
                if (live) cell.title = text(value);
                tr.append(cell);
            });
            body.append(tr);
        }
        view.scrollTop = 0;
        const label = el("span","",count(start+1)+"–"+count(end)+" of "+count(rows.length));
        label.setAttribute("role","status");
        pager.replaceChildren(label);
        if (pages === 1) return;
        const go = (name, n) => {
            const b = button("",() => {page = n; draw();},name);
            b.disabled = n < 0 || n >= pages || page === n;
            pager.append(b);
        };
        go("First",0);
        go("Previous",page-1);
        pager.append(el("span","",count(page+1)+" / "+count(pages)));
        go("Next",page+1);
        go("Last",pages-1);
    }

    function sort() {
        if (order.index != null) {
            const get = columns[order.index][1];
            rows = [...data].sort((a,b) => order.sign * by(get(a),get(b)));
        }
        Array.from(head.children).forEach((th,index) => th.setAttribute("aria-sort",
            index !== order.index ? "none" : order.sign === 1 ? "ascending" : "descending"));
        page = 0;
        draw();
    }
    columns.forEach(([label,, ,css],index) => {
        const sortButton = button("",() => {
            order.sign = order.index === index ? -order.sign : css === "num" ? -1 : 1;
            order.index = index;
            sort();
        },label);
        const th = el("th",css,sortButton);
        th.scope = "col";
        head.append(th);
    });
    sort();
}

function objectGrid(rows, keys) {
    const host = el("div");
    const search = searchField("Filter rows",needle => render(rows.filter(r => matchesAny(Object.values(r),needle))));
    const box = el("div","",search,host);
    const render = items => grid(host,items,keys.map(k => [words(k),r => r[k]]),{open:r => show("Record details",fields(r))});
    render(rows);
    return box;
}

// Decode sealed data blocks on demand. No network or file system APIs are needed.
async function block(id, release = false) {
    const node = $(id);
    const data = node.textContent.trim();
    const bytes = Uint8Array.fromBase64 ? Uint8Array.fromBase64(data) : Uint8Array.from(atob(data),c => c.charCodeAt(0));
    const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"));
    const value = await new Response(stream).json();
    if (release) node.remove();
    return value;
}
