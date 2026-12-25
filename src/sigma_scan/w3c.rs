// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5
//! IIS W3C access records and HTTP.sys error records, ported from Juntei's IIS parser. Lines arrive in
//! pieces from any Kumade reader (native, raw NTFS or disk image), so the parser
//! keeps its header state between calls instead of owning a reader.

use anyhow::Result;
use chrono::{DateTime, NaiveDateTime, SecondsFormat, Utc};
use regex::Regex;
use serde_json::{Map, Value};
use sigma_rust::Event;
use std::{collections::HashSet, io, sync::LazyLock};

pub(super) const MAX_LINE: usize = 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Service {
    Web,
    /// FTP, SMTP and NNTP sites write the same W3C format.
    Other,
}

pub(super) fn site_service(name: &str) -> Option<Service> {
    for (prefix, service) in [
        ("W3SVC", Service::Web),
        ("FTPSVC", Service::Other),
        ("MSFTPSVC", Service::Other),
        ("SMTPSVC", Service::Other),
        ("NNTPSVC", Service::Other),
    ] {
        if let Some((kind, id)) = name.split_at_checked(prefix.len())
            && kind.eq_ignore_ascii_case(prefix)
            && id.bytes().all(|b| b.is_ascii_digit())
        {
            return Some(service);
        }
    }
    None
}

#[derive(Default)]
pub(super) struct Stats {
    pub requests: u64,
    pub http_errors: u64,
    pub rejected: u64,
    /// FTP, SMTP and NNTP indicators seen in headers or individual records.
    pub non_web: u64,
}

/// Normalize a W3C declaration before using it for discovery or row parsing.
pub(super) fn columns(fields: &str) -> Vec<String> {
    let header: Vec<_> = fields.split_ascii_whitespace().map(field_name).collect();
    let keys: HashSet<_> = header.iter().map(String::as_str).collect();
    // HTTP.sys declares a combined URI. The client IP is optional in the
    // reduced HTTP API 1.0 layout. Never guess from a filename or row width.
    let supported = if keys.contains("s-reason") {
        !keys.contains("cs-uri-stem")
            && !keys.contains("cs-uri-query")
            && ["date", "time", "cs-method", "cs-uri", "sc-status"]
                .iter()
                .all(|key| keys.contains(key))
    } else {
        keys.contains("cs-uri-stem")
    };
    if supported && keys.len() == header.len() {
        header
    } else {
        Vec::new()
    }
}

/// Accept a supported field layout even if more columns follow the sniff buffer.
fn declares_fields(prefix: &[u8]) -> bool {
    let prefix = prefix.strip_prefix(b"\xef\xbb\xbf").unwrap_or(prefix);
    prefix.strip_prefix(b"#Fields:").is_some_and(|fields| {
        let (fields, _) = encoding_rs::WINDOWS_1252.decode_without_bom_handling(fields);
        !columns(&fields).is_empty()
    })
}

fn non_web_protocol(name: &str) -> bool {
    ["FTP", "FTPS", "SMTP", "ESMTP", "SMTPS", "NNTP", "NNTPS"]
        .iter()
        .any(|p| name.eq_ignore_ascii_case(p))
}

fn registered_http_method(method: &str) -> bool {
    // https://www.iana.org/assignments/http-methods/
    const HTTP_METHODS: &[&str] = &[
        "ACL",
        "BASELINE-CONTROL",
        "BIND",
        "CHECKIN",
        "CHECKOUT",
        "CONNECT",
        "COPY",
        "DELETE",
        "GET",
        "HEAD",
        "LABEL",
        "LINK",
        "LOCK",
        "MERGE",
        "MKACTIVITY",
        "MKCALENDAR",
        "MKCOL",
        "MKREDIRECTREF",
        "MKWORKSPACE",
        "MOVE",
        "OPTIONS",
        "ORDERPATCH",
        "PATCH",
        "POST",
        "PRI",
        "PROPFIND",
        "PROPPATCH",
        "PUT",
        "QUERY",
        "REBIND",
        "REPORT",
        "SEARCH",
        "TRACE",
        "UNBIND",
        "UNCHECKOUT",
        "UNLINK",
        "UNLOCK",
        "UPDATE",
        "UPDATEREDIRECTREF",
        "VERSION-CONTROL",
    ];
    HTTP_METHODS.contains(&method)
}

fn is_non_web_request(record: &Record<'_>, web_folder: bool, ftp_columns: bool) -> bool {
    if let Some(service) = site_service(record.get("s-sitename")) {
        return service != Service::Web;
    }
    let version = record.get("cs-version");
    let protocol = version.split('/').next().unwrap_or_default();
    if non_web_protocol(protocol) {
        return true;
    }
    // HTTP.sys can log a missing or unrecognized verb before a site sees it.
    if web_folder || record.is_http_error() || protocol.eq_ignore_ascii_case("HTTP") {
        return false;
    }
    let method = record.get("cs-method");
    if ftp_columns {
        // IIS web sites can use x-session and x-fullpath as custom fields. Where the
        // service and protocol are absent, retain registered HTTP methods (case-sensitive).
        // Other verbs under the paired FTP columns still include vendor FTP extensions.
        return !registered_http_method(method);
    }
    // IIS 6 FTP puts the connection ID before each method, as in `[2]sent` for a download and
    // `[2]created` for an upload. HTTP methods never start with a bracket.
    if method
        .strip_prefix('[')
        .and_then(|s| s.split_once(']'))
        .is_some_and(|(id, _)| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
    {
        return true;
    }
    // HTTP allows extension methods, so a method missing from these lists stays a web request.
    const FTP_COMMANDS: &[&str] = &[
        "ABOR", "ACCT", "ALLO", "APPE", "AUTH", "CCC", "CDUP", "CLNT", "CWD", "DELE", "EPRT",
        "EPSV", "FEAT", "HELP", "HOST", "LANG", "LIST", "MDTM", "MFMT", "MKD", "MLSD", "MLST",
        "MODE", "NLST", "NOOP", "OPTS", "PASS", "PASV", "PBSZ", "PORT", "PROT", "PWD", "QUIT",
        "REIN", "REST", "RETR", "RMD", "RNFR", "RNTO", "SITE", "SIZE", "SMNT", "STAT", "STOR",
        "STOU", "STRU", "SYST", "TYPE", "USER", "XCUP", "XCWD", "XMKD", "XPWD", "XRMD",
    ];
    const IIS_FTP_EVENTS: &[&str] = &[
        "ControlChannelOpened",
        "ControlChannelClosed",
        "DataChannelOpened",
        "DataChannelClosed",
    ];
    // Recognizable commands also occur in relocated logs without service or protocol fields.
    const SMTP_COMMANDS: &[&str] = &[
        "ATRN", "BDAT", "DATA", "EHLO", "ETRN", "EXPN", "HELO", "MAIL", "RCPT", "RSET", "STARTTLS",
        "TURN", "VRFY", "XEXCH50",
    ];
    // HEAD and POST also belong to HTTP, so neither identifies NNTP by itself.
    const NNTP_COMMANDS: &[&str] = &[
        "ARTICLE",
        "AUTHINFO",
        "BODY",
        "CAPABILITIES",
        "CHECK",
        "DATE",
        "GROUP",
        "HDR",
        "IHAVE",
        "LAST",
        "LISTGROUP",
        "NEWGROUPS",
        "NEWNEWS",
        "NEXT",
        "OVER",
        "TAKETHIS",
        "XHDR",
        "XOVER",
    ];
    FTP_COMMANDS
        .iter()
        .chain(IIS_FTP_EVENTS)
        .chain(SMTP_COMMANDS)
        .chain(NNTP_COMMANDS)
        .any(|cmd| method.eq_ignore_ascii_case(cmd))
}

fn hex(bytes: &[u8]) -> Option<u32> {
    bytes
        .iter()
        .try_fold(0, |v, b| char::from(*b).to_digit(16).map(|n| v * 16 + n))
}

fn decoded_path(path: &str) -> String {
    let mut current = path.replace('+', " ").into_bytes();
    for _ in 0..4 {
        if !current.contains(&b'%') {
            break;
        }
        let mut next = Vec::with_capacity(current.len());
        let mut i = 0;
        while i < current.len() {
            if current[i] == b'%' {
                if current
                    .get(i + 1)
                    .is_some_and(|c| c.eq_ignore_ascii_case(&b'u'))
                    && let Some(c) = current
                        .get(i + 2..i + 6)
                        .and_then(hex)
                        .and_then(char::from_u32)
                {
                    next.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                    i += 6;
                    continue;
                }
                if let Some(b) = current.get(i + 1..i + 3).and_then(hex) {
                    next.push(b as u8);
                    i += 3;
                    continue;
                }
            }
            next.push(current[i]);
            i += 1;
        }
        if next == current {
            break;
        }
        current = next;
    }
    String::from_utf8_lossy(&current).into_owned()
}

/// The page a request names, spelled the way ASP.NET URL authorization reads it. Path
/// equivalence (CVE-2026-105519) reaches a protected page through another spelling, so a
/// correlation can group a refused request and a later 200 by this field. Adapted from
/// `ConvertTo-NormalPath` in IIS2heal's Find-IISCompromise.ps1 (MIT, Axon Consulting
/// Services), applied to the decoded path so that encoded separators are covered too.
/// 8.3 short names cannot be mapped without the file system and are left as they are.
fn canonical_path(decoded: &str) -> String {
    // Cookieless tokens such as (S(...)), (F(...)) or (X(A)): one letter, then a group.
    static COOKIELESS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\([a-z]\([^()]*\)\)/?").expect("valid regex"));
    let lower = decoded
        .to_lowercase()
        .replace('\\', "/")
        .replace("::$data", "");
    let path = COOKIELESS.replace_all(&lower, "");
    let mut out = String::with_capacity(path.len() + 1);
    for segment in path.split('/') {
        // Path parameters after ';', then trailing dots and spaces (IIS logs spaces as '+').
        let segment = segment.split(';').next().unwrap_or_default();
        let trimmed = segment.trim_end_matches(['.', ' ', '+']);
        let segment = if trimmed.is_empty() { segment } else { trimmed };
        if !segment.is_empty() {
            out.push('/');
            out.push_str(segment);
        }
    }
    if out.is_empty() || path.ends_with('/') {
        out.push('/');
    }
    out
}

fn field_name(s: &str) -> String {
    let name = s.to_ascii_lowercase();
    match name.as_str() {
        "cs(user-agent)" => "cs-user-agent".into(),
        "cs(referer)" | "cs(referrer)" | "cs-referrer" => "cs-referer".into(),
        _ => name,
    }
}

pub(super) struct Record<'a> {
    pub fields: Map<String, Value>,
    pub raw: &'a str,
    pub line: u64,
    pub ansi_c1: bool,
}
impl Record<'_> {
    pub fn get(&self, s: &str) -> &str {
        self.fields.get(s).and_then(Value::as_str).unwrap_or("")
    }
    pub fn is_http_error(&self) -> bool {
        self.fields.contains_key("s-reason")
    }

    fn log_type(&self) -> &'static str {
        if self.is_http_error() {
            "HTTPERR"
        } else {
            "IIS"
        }
    }

    // Split once on the literal delimiter. Never decode before splitting and
    // keep the original cs-uri (including a trailing '?') for Sigma.
    fn error_uri(&self) -> (Option<&str>, Option<&str>) {
        match self.fields.get("cs-uri").and_then(Value::as_str) {
            Some(uri) => match uri.split_once('?') {
                Some((path, query)) => (Some(path), Some(query)),
                None => (Some(uri), None),
            },
            None => (None, None),
        }
    }

    pub fn add_log_fields(&self, row: &mut Map<String, Value>) {
        row.insert("LogType".into(), self.log_type().into());
        if self.is_http_error() {
            let (stem, query) = self.error_uri();
            row.insert("URIStem".into(), stem.into());
            row.insert("URIQuery".into(), query.into());
            for (out, key) in [
                ("ErrorReason", "s-reason"),
                ("QueueName", "s-queuename"),
                ("SiteID", "s-siteid"),
                ("StreamID", "streamid"),
                ("ClientPort", "c-port"),
                ("HTTPVersion", "cs-version"),
                // HTTP.sys may already have decoded a question mark in the path.
                // Preserve the whole logged value alongside the best-effort split.
                ("LoggedURI", "cs-uri"),
            ] {
                row.insert(
                    out.into(),
                    self.fields.get(key).cloned().unwrap_or_default(),
                );
            }
        }
    }

    pub fn datetime(&self) -> Option<DateTime<Utc>> {
        NaiveDateTime::parse_from_str(
            &format!("{} {}", self.get("date"), self.get("time")),
            "%Y-%m-%d %H:%M:%S%.f",
        )
        .ok()
        .map(|v| v.and_utc())
    }
    pub fn timestamp(&self) -> Option<String> {
        self.datetime()
            .map(|v| v.to_rfc3339_opts(SecondsFormat::AutoSi, true))
    }
    pub fn event(&self) -> Event {
        let mut event = Event::new();
        for (key, v) in &self.fields {
            if v.is_null() {
                // A W3C dash is an explicit null (e.g. ReGeorg's two header checks).
                // A column absent from #Fields stays absent from the Sigma event.
                event.insert(key, None);
            } else if let Some(s) = v.as_str() {
                if matches!(
                    key.as_str(),
                    "sc-status"
                        | "sc-substatus"
                        | "sc-win32-status"
                        | "s-port"
                        | "c-port"
                        | "time-taken"
                ) && let Ok(n) = s.parse::<i64>()
                {
                    event.insert(key, n);
                } else {
                    event.insert(key, s);
                }
            }
        }
        event.insert("IISLogType", self.log_type());
        event.insert("IISRawRequest", self.raw);
        let stem = if self.is_http_error() {
            let (Some(stem), query) = self.error_uri() else {
                // Timeouts and malformed requests can have no URI at all.
                return event;
            };
            event.insert("cs-uri-stem", stem);
            if let Some(query) = query {
                event.insert("cs-uri-query", query);
            }
            let uri = self.get("cs-uri");
            event.insert("IISDecodedURI", decoded_path(uri));
            event.insert("c-uri", uri);
            stem
        } else {
            let stem = self.get("cs-uri-stem");
            let query = self.get("cs-uri-query");
            let uri = if query.is_empty() {
                stem.into()
            } else {
                format!("{stem}?{query}")
            };
            // Attack payloads are usually in the query, percent-encoded, sometimes twice.
            event.insert("IISDecodedURI", decoded_path(&uri));
            event.insert("c-uri", uri);
            stem
        };
        // A dash in a declared cs-username column is distinct from an absent
        // column. Neither tells us about authentication inside the application.
        if self.fields.get("cs-username") == Some(&Value::Null) {
            event.insert("IISUsernameDash", true);
        }
        let decoded = decoded_path(stem);
        event.insert("IISCanonicalPath", canonical_path(&decoded));
        event.insert("IISDecodedPath", decoded);
        // In legacy IIS text the byte 0x85 may represent either a typographic
        // ellipsis in Windows ANSI or a C1 next-line marker. Offer the latter
        // interpretation to the structural signature; keep the logged text intact.
        if self.ansi_c1 && stem.contains('…') {
            event.insert(
                "IISAnsiControlPath",
                decoded_path(&stem.replace('…', "\u{0085}")),
            );
        }
        // Some IIS collectors transcode UTF-8 bytes as Windows-1252 and then save UTF-8.
        // Make a second view only when the inverse conversion succeeds losslessly.
        if !stem.is_ascii() {
            let (bytes, _, had_errors) = encoding_rs::WINDOWS_1252.encode(stem);
            if !had_errors
                && let Ok(recovered) = std::str::from_utf8(&bytes)
                && recovered != stem
            {
                event.insert("IISRecoveredPath", decoded_path(recovered));
            }
        }
        event
    }
}

/// Header state of one log file.
pub(super) struct Parser {
    encoding: &'static encoding_rs::Encoding,
    web_folder: bool,
    header: Vec<String>,
    line: u64,
    web_header: bool,
    non_web_software: bool,
    ftp_columns: bool,
    saw_record: bool,
    records: u64,
}

impl Parser {
    pub fn new(encoding: &'static encoding_rs::Encoding, web_folder: bool) -> Self {
        Self {
            encoding,
            web_folder,
            header: Vec::new(),
            line: 0,
            web_header: false,
            non_web_software: false,
            ftp_columns: false,
            saw_record: false,
            records: 0,
        }
    }

    /// Site requests and HTTP.sys errors read from this file.
    pub fn records(&self) -> u64 {
        self.records
    }

    /// Whether the file is an IIS web log: it held a web request, or declared web fields
    /// and has no records yet.
    pub fn is_web_log(&self) -> bool {
        self.records > 0 || self.web_header && !self.saw_record
    }

    /// One line without its `\n`. `valid` is false for a line longer than [`MAX_LINE`].
    pub fn line(
        &mut self,
        buf: &[u8],
        valid: bool,
        stats: &mut Stats,
        consume: &mut dyn FnMut(Record<'_>) -> Result<()>,
    ) -> Result<()> {
        self.line += 1;
        if !valid {
            stats.rejected += 1;
            if buf
                .strip_prefix(b"\xef\xbb\xbf")
                .unwrap_or(buf)
                .starts_with(b"#")
            {
                self.header.clear();
            }
            return Ok(());
        }
        let bytes = buf.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(buf);
        let (raw, ansi_c1) = match std::str::from_utf8(bytes) {
            Ok(s) => (std::borrow::Cow::Borrowed(s), false),
            Err(_) => (
                self.encoding.decode_without_bom_handling(bytes).0,
                self.encoding == encoding_rs::WINDOWS_1252
                    || self.encoding == encoding_rs::WINDOWS_1257,
            ),
        };
        let raw = raw.trim_end_matches('\r');
        if let Some(software) = raw.strip_prefix("#Software:") {
            self.non_web_software = software
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|word| non_web_protocol(word) || site_service(word) == Some(Service::Other));
            self.header.clear();
            return Ok(());
        }
        if let Some(fields) = raw.strip_prefix("#Fields:") {
            self.header = columns(fields);
            self.ftp_columns = self.header.iter().any(|s| s == "x-session")
                && self.header.iter().any(|s| s == "x-fullpath");
            if self.non_web_software {
                self.header.clear();
            }
            if self.non_web_software || self.ftp_columns && !self.web_folder {
                stats.non_web += 1;
            }
            self.web_header |= !self.header.is_empty() && (self.web_folder || !self.ftp_columns);
            return Ok(());
        }
        if raw.is_empty() || raw.starts_with('#') {
            return Ok(());
        }
        if self.header.is_empty() {
            if self.web_header && !self.non_web_software {
                stats.rejected += 1;
            }
            return Ok(());
        }
        let mut parts = raw.split_ascii_whitespace();
        let mut fields = Map::new();
        for key in &self.header {
            let Some(value) = parts.next() else { break };
            fields.insert(
                key.clone(),
                if value == "-" {
                    Value::Null
                } else {
                    Value::String(value.into())
                },
            );
        }
        if fields.len() != self.header.len() || parts.next().is_some() {
            stats.rejected += 1;
            return Ok(());
        }
        let record = Record {
            fields,
            raw,
            line: self.line,
            ansi_c1,
        };
        self.saw_record = true;
        if is_non_web_request(&record, self.web_folder, self.ftp_columns) {
            stats.non_web += 1;
            return Ok(());
        }
        if record.is_http_error() {
            stats.http_errors += 1;
        } else {
            stats.requests += 1;
        }
        self.records += 1;
        consume(record)
    }
}

/// Splits written bytes into lines for `on_line(line, valid)`. A corrupt file without
/// newlines must not cause an unbounded allocation, so a longer line is passed truncated
/// and marked invalid.
pub(super) struct Lines<F: FnMut(&[u8], bool) -> Result<()>> {
    pending: Vec<u8>,
    /// Bytes from the current line's start to the end of the discovery prefix.
    probe_remaining: Option<usize>,
    oversized: bool,
    on_line: F,
    /// The first error from `on_line`. The reader only sees a generic I/O error.
    failed: Option<anyhow::Error>,
}

impl<F: FnMut(&[u8], bool) -> Result<()>> Lines<F> {
    pub fn new(on_line: F) -> Self {
        Self {
            pending: Vec::new(),
            probe_remaining: None,
            oversized: false,
            on_line,
            failed: None,
        }
    }

    /// Stop on unrelated content even if the file has no newline. A field
    /// header that straddles the limit must already identify a supported layout in
    /// the prefix. Pass the entire accepted line to the parser as usual.
    pub fn require_field_header(&mut self, bytes: usize) {
        assert!((1..=MAX_LINE).contains(&bytes) && self.pending.is_empty());
        self.probe_remaining = Some(bytes);
    }

    fn emit(&mut self) -> io::Result<()> {
        let result = (self.on_line)(&self.pending, !self.oversized);
        self.pending.clear();
        self.oversized = false;
        result.map_err(|e| {
            self.failed = Some(e);
            io::Error::other("Could not record the scan results")
        })
    }

    /// Return the original callback error from any line. A buffered final line
    /// is complete only at a clean EOF, never after a failed read.
    pub fn finish(mut self, at_eof: bool) -> Result<()> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        if at_eof && (!self.pending.is_empty() || self.oversized) {
            (self.on_line)(&self.pending, !self.oversized)?;
        }
        Ok(())
    }
}

impl<F: FnMut(&[u8], bool) -> Result<()>> io::Write for Lines<F> {
    fn write(&mut self, mut bytes: &[u8]) -> io::Result<usize> {
        if self.failed.is_some() {
            return Err(io::Error::other("Could not record the scan results"));
        }
        let written = bytes.len();
        while !bytes.is_empty() {
            // Stop at the prefix boundary even inside a line. If it is
            // accepted the next iteration resumes on that same line.
            let chunk = match self.probe_remaining {
                Some(left) => &bytes[..bytes.len().min(left - self.pending.len())],
                None => bytes,
            };
            let end = chunk.iter().position(|c| *c == b'\n');
            let n = end.unwrap_or(chunk.len());
            if !self.oversized {
                // Keep the start of an oversized line, which shows whether it was a header.
                let room = MAX_LINE - self.pending.len();
                self.pending.extend_from_slice(&bytes[..n.min(room)]);
                self.oversized = n > room;
            }
            if let Some(left) = self.probe_remaining
                && (end.is_some() || self.pending.len() == left)
            {
                let used = self.pending.len() + usize::from(end.is_some());
                if declares_fields(&self.pending) {
                    self.probe_remaining = None;
                } else if used == left {
                    self.failed = Some(super::UnsupportedFormat.into());
                    return Err(io::Error::other(super::UnsupportedFormat));
                } else {
                    self.probe_remaining = Some(left - used);
                }
            }
            bytes = &bytes[(n + usize::from(end.is_some())).min(bytes.len())..];
            if end.is_some() {
                self.emit()?;
            }
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn parse(text: &[u8], web_folder: bool) -> (Vec<(u64, String)>, Stats, bool) {
        let whole = parse_in_chunks(text, web_folder, text.len().max(1));
        // Split writes at every byte to exercise lines that span calls.
        let bytewise = parse_in_chunks(text, web_folder, 1);
        assert_eq!(whole.0, bytewise.0);
        assert_eq!(
            (whole.1.requests, whole.1.rejected, whole.1.non_web, whole.2),
            (
                bytewise.1.requests,
                bytewise.1.rejected,
                bytewise.1.non_web,
                bytewise.2
            )
        );
        whole
    }

    fn parse_in_chunks(
        text: &[u8],
        web_folder: bool,
        chunk: usize,
    ) -> (Vec<(u64, String)>, Stats, bool) {
        let mut parser = Parser::new(encoding_rs::WINDOWS_1252, web_folder);
        let mut stats = Stats::default();
        let mut rows = Vec::new();
        let mut lines = Lines::new(|line, valid| {
            parser.line(line, valid, &mut stats, &mut |r| {
                rows.push((r.line, r.get("cs-uri-stem").to_owned()));
                Ok(())
            })
        });
        for piece in text.chunks(chunk) {
            lines.write_all(piece).unwrap();
        }
        lines.finish(true).unwrap();
        let web = parser.is_web_log();
        (rows, stats, web)
    }

    #[test]
    fn field_probe_is_bounded_even_without_newlines_and_preserves_split_headers() {
        let mut lines = Lines::new(|_, _| panic!("unexpected line"));
        lines.require_field_header(4096);
        lines.write_all(&[b'x'; 4095]).unwrap();
        assert!(lines.write_all(b"x").is_err());
        assert!(
            lines
                .finish(false)
                .unwrap_err()
                .is::<super::super::UnsupportedFormat>()
        );

        let prefix = b"#Version: 1.0\r\n#Fields: cs-uri-stem";
        let mut output = Vec::new();
        let mut lines = Lines::new(|line, _| {
            output.push(line.to_vec());
            Ok(())
        });
        lines.require_field_header(prefix.len());
        for byte in prefix {
            lines.write_all(&[*byte]).unwrap();
        }
        lines.write_all(b" sc-status\n/page 200").unwrap();
        lines.finish(true).unwrap();
        assert_eq!(output[1], b"#Fields: cs-uri-stem sc-status");
        assert_eq!(output[2], b"/page 200");
    }

    #[test]
    fn finish_propagates_callback_errors_and_discards_truncated_reads() {
        for data in [&b"before newline\n"[..], b"at eof"] {
            let mut lines = Lines::new(|_, _| anyhow::bail!("output failed"));
            let read = lines.write_all(data);
            assert_eq!(read.is_err(), data.ends_with(b"\n"));
            assert_eq!(
                lines.finish(read.is_ok()).unwrap_err().to_string(),
                "output failed"
            );
        }
        let mut seen = Vec::new();
        let mut lines = Lines::new(|line, _| {
            seen.push(line.to_vec());
            Ok(())
        });
        lines.write_all(b"complete\ntruncated").unwrap();
        lines.finish(false).unwrap();
        assert_eq!(seen, [b"complete"]);
    }

    #[test]
    fn follows_field_declarations_rotation_and_a_final_line_without_newline() {
        let log = b"\xef\xbb\xbf#Software: Microsoft Internet Information Services 10.0\r\n\
#Fields: date time cs-method cs-uri-stem cs-uri-query sc-status\r\n\
2026-12-10 01:02:03 GET /a.aspx - 200\r\n\
#Fields: date time cs-uri-stem cs-method sc-status\r\n\
2026-12-10 01:02:04 /b.aspx POST 500\r\n\
2026-12-10 01:02:05 /c.aspx GET";
        let (rows, stats, web) = parse(log, true);
        assert_eq!(rows, [(3, "/a.aspx".into()), (5, "/b.aspx".into())]);
        assert_eq!((stats.requests, stats.rejected), (2, 1));
        assert!(web);
    }

    #[test]
    fn oversized_lines_are_rejected_and_an_oversized_header_resets_the_layout() {
        let mut log = b"#Fields: date time cs-method cs-uri-stem sc-status\n".to_vec();
        log.extend(vec![b'x'; MAX_LINE + 1]);
        log.extend(b"\n2026-12-10 01:02:03 GET /kept 200\n#");
        log.extend(vec![b'F'; MAX_LINE + 1]);
        log.extend(b"\n2026-12-10 01:02:03 GET /dropped 200\n");
        let (rows, stats, _) = parse(&log, true);
        assert_eq!(rows, [(3, "/kept".into())]);
        // Both oversized lines, and the row that no longer has a layout.
        assert_eq!(stats.rejected, 3);
    }

    #[test]
    fn ftp_is_excluded_and_declared_httperr_layouts_are_recognized() {
        let ftp = b"#Software: Microsoft Internet Information Services 10.0\n\
#Fields: date time c-ip cs-username s-ip s-port cs-method cs-uri-stem sc-status x-session x-fullpath\n\
2026-12-10 01:02:03 10.0.0.5 - 10.0.0.1 21 USER bob 331 abc /\n";
        let (rows, stats, web) = parse(ftp, false);
        assert!(rows.is_empty() && !web);
        assert_eq!(stats.non_web, 2);
        let httperr = b"#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason s-queuename\n";
        assert!(parse(httperr, false).2);
    }

    #[test]
    fn canonical_paths_join_equivalent_spellings_of_a_page() {
        let plain = "/admin/report.aspx";
        for spelling in [
            "/Admin/Report.aspx",
            "/admin\\report.aspx",
            "/admin%5creport.aspx",
            "/(S(abc123))/admin/report.aspx",
            "/admin/(F(t0ken))report.aspx",
            "/admin/report.aspx;.css",
            "/admin;x=1/report.aspx",
            "/admin./report.aspx",
            "/admin+/report.aspx",
            "/admin/report.aspx%2e",
            "/admin/report.aspx::$DATA",
            "//admin///report.aspx",
            "admin/report.aspx",
        ] {
            assert_eq!(canonical_path(&decoded_path(spelling)), plain, "{spelling}");
        }
        assert_eq!(canonical_path(&decoded_path("/admin/")), "/admin/");
        assert_eq!(canonical_path(""), "/");
        // Dot-only segments, other parentheses and 8.3 names keep their spelling.
        assert_eq!(canonical_path("/x/.../y.aspx"), "/x/.../y.aspx");
        assert_eq!(
            canonical_path("/f(1)/ADMIN~1/a.aspx"),
            "/f(1)/admin~1/a.aspx"
        );
    }

    #[test]
    fn events_carry_typed_status_joined_uri_and_decoded_paths() {
        let mut parser = Parser::new(encoding_rs::WINDOWS_1252, true);
        let mut stats = Stats::default();
        let mut events = Vec::new();
        for line in [
            &b"#Fields: date time cs-uri-stem cs-uri-query sc-status"[..],
            b"2026-12-10 01:02:03 /a%252e%u0061spx q=1 404",
        ] {
            parser
                .line(line, true, &mut stats, &mut |r| {
                    events.push((r.event(), r.timestamp()));
                    Ok(())
                })
                .unwrap();
        }
        let (event, timestamp) = &events[0];
        assert_eq!(timestamp.as_deref(), Some("2026-12-10T01:02:03Z"));
        assert_eq!(event.get("sc-status").unwrap().value_to_string(), "404");
        assert_eq!(
            event.get("c-uri").unwrap().value_to_string(),
            "/a%252e%u0061spx?q=1"
        );
        assert_eq!(
            event.get("IISDecodedPath").unwrap().value_to_string(),
            "/a.aspx"
        );
        assert_eq!(
            event.get("IISDecodedURI").unwrap().value_to_string(),
            "/a.aspx?q=1"
        );
    }
}
