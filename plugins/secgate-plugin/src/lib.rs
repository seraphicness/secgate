//! The plugin side of the secgate plugin protocol, version 1. Standard library only.
//!
//! A plugin is a separate program. The host (secgate, `internal/plugin`) starts it with the single argument
//! `run`, in an empty directory, with a cleared environment, and talks to it through standard input and
//! output in frames: a 4-byte big-endian length followed by that many bytes of one JSON object.
//!
//! ```text
//! plugin → host   hello    {"type":"hello","protocol":1,"plugin":"<name>","version":"<version>"}
//! host → plugin   request  {"type":"request","protocol":1,"plugin":"<name>","checks":[…],"files":N,"maxFindings":M}
//! host → plugin   file     {"type":"file","path":"<repository-relative>","size":S,"content":"<base64>"}   × N
//! host → plugin   end      {"type":"end"}
//! plugin → host   finding  {"type":"finding","check","id","severity","title","path","offset","length",
//!                           "description","remediation","evidence","confidence","cwe"}                 × any
//! plugin → host   gap      {"type":"gap","check","id","path","reason"}                                  × any
//! plugin → host   done     {"type":"done","files":N}
//! plugin → host   error    {"type":"error","message":"…"}    instead of done, then exit code 1
//! ```
//!
//! The plugin announces itself before it reads anything, so that the host can refuse a plugin of another
//! protocol version or another name. Findings and gaps together never exceed `maxFindings`: when a plugin
//! reports more, [`Report`] replaces the rest by one gap. `done` names how many files were examined; the host
//! refuses an answer in which that number is not the number it sent. Nothing a plugin writes is trusted by the
//! host: it validates every message and refuses the whole answer when one is out of line. A plugin cannot set
//! the outcome of a check, the kind of a finding, its fingerprint or anything else that steers the gate.
//!
//! `<plugin> info` writes the hello message alone and exits.

#![forbid(unsafe_code)]

pub mod base64;
pub mod json;

use std::io::{self, Read, Write};

use json::Value;

/// The protocol version this crate speaks.
pub const PROTOCOL: i64 = 1;

/// The largest message the host sends: a file frame for a file of the host's read limit (8 MiB) in base64,
/// with room for the rest of the message.
pub const MAX_INPUT_FRAME: usize = 12 << 20;

/// The largest message the host accepts from a plugin.
pub const MAX_OUTPUT_FRAME: usize = 64 << 10;

/// Bounds of the text of a finding, in characters, as the host enforces them.
pub const MAX_TITLE: usize = 300;
pub const MAX_DESCRIPTION: usize = 2000;
pub const MAX_REMEDIATION: usize = 1200;
pub const MAX_EVIDENCE: usize = 800;
pub const MAX_REASON: usize = 500;

/// Reads one frame. `Ok(None)` is a clean end of input before a frame starts; a frame cut short, an empty
/// frame and a frame above `max` are errors.
pub fn read_frame<R: Read>(r: &mut R, max: usize) -> io::Result<Option<Vec<u8>>> {
    let mut head = [0u8; 4];
    let mut got = 0;
    while got < head.len() {
        match r.read(&mut head[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "frame header cut short",
                ))
            }
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let n = u32::from_be_bytes(head) as usize;
    if n == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "empty frame"));
    }
    if n > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut body = vec![0u8; n];
    r.read_exact(&mut body)?;
    Ok(Some(body))
}

/// Writes one frame.
pub fn write_frame<W: Write>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.is_empty() || payload.len() > MAX_OUTPUT_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame size out of bounds",
        ));
    }
    w.write_all(&(payload.len() as u32).to_be_bytes())?;
    w.write_all(payload)
}

/// The five steps of secgate's severity scale.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Info => "info",
        }
    }
}

/// How sure the plugin is of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confidence {
    High,
    Medium,
    Low,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::High => "high",
            Confidence::Medium => "medium",
            Confidence::Low => "low",
        }
    }
}

/// One problem in one file. `offset` and `length` point at the bytes that are the problem; the host hashes
/// them for a stable identity, so they must lie inside the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub check: String,
    pub id: String,
    pub severity: Severity,
    pub title: String,
    pub path: String,
    pub offset: u64,
    pub length: u64,
    pub description: String,
    pub remediation: String,
    /// Must never contain the secret itself: describe it (format, size, position).
    pub evidence: String,
    pub confidence: Confidence,
    pub cwe: Vec<String>,
}

/// Something the plugin was to examine and could not. `id` starts with "gap.".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gap {
    pub check: String,
    pub id: String,
    pub path: Option<String>,
    pub reason: String,
}

/// A file of the examined tree, as the host sent it.
pub struct File<'a> {
    pub path: &'a str,
    pub content: &'a [u8],
}

/// Collects what a plugin reports about one file, within the limit the host set.
pub struct Report<'r> {
    events: Vec<String>,
    checks: &'r [String],
    max: usize,
    reported: usize,
    limited: bool,
}

/// The gap that stands for findings beyond the host's limit.
pub const GAP_FINDING_LIMIT: &str = "gap.finding-limit";

impl Report<'_> {
    /// The checks the host asked for.
    pub fn checks(&self) -> &[String] {
        self.checks
    }

    fn room(&mut self, check: &str, path: Option<&str>) -> bool {
        if self.limited {
            return false;
        }
        if self.reported + 1 < self.max {
            return true;
        }
        // The last place is the gap that says the rest was not reported.
        self.limited = true;
        let gap = Gap {
            check: check.to_string(),
            id: GAP_FINDING_LIMIT.to_string(),
            path: path.map(str::to_string),
            reason: format!(
                "보고할 수 있는 문제 수({}개)를 넘어서 나머지는 보고하지 않았어요.",
                self.max
            ),
        };
        self.events.push(gap_json(&gap));
        self.reported += 1;
        false
    }

    /// Reports a finding.
    pub fn finding(&mut self, f: Finding) {
        if self.room(&f.check, Some(&f.path)) {
            self.events.push(finding_json(&f));
            self.reported += 1;
        }
    }

    /// Reports a gap.
    pub fn gap(&mut self, g: Gap) {
        if self.room(&g.check, g.path.as_deref()) {
            self.events.push(gap_json(&g));
            self.reported += 1;
        }
    }
}

/// A plugin: a name, a version and what it does with one file.
pub trait Plugin {
    /// The name the host expects (lowercase letters, digits and dashes).
    fn name(&self) -> &str;
    /// The plugin's version (letters, digits, '.', '+', '-').
    fn version(&self) -> &str;
    /// Examines one file and reports what it found. It must not panic and must bound its own work.
    fn examine(&mut self, file: &File<'_>, report: &mut Report<'_>);
}

/// Makes text acceptable to the host: at most `max` characters, no control characters (line breaks only
/// when `multiline`), none of the invisible formatting characters the host refuses. The host remains the
/// judge; this only keeps a plugin's own text from failing a run.
pub fn clean_text(s: &str, max: usize, multiline: bool) -> String {
    s.chars()
        .map(|c| {
            if (multiline && c == '\n') || !forbidden(c) {
                c
            } else {
                '?'
            }
        })
        .take(max)
        .collect()
}

fn forbidden(c: char) -> bool {
    let u = c as u32;
    c.is_control()
        || matches!(u,
            0xAD | 0x600..=0x605 | 0x61C | 0x6DD | 0x70F | 0x890..=0x891 | 0x8E2 | 0x180E
            | 0x200B..=0x200F | 0x2028..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F | 0xFEFF
            | 0xFFF9..=0xFFFB | 0x110BD | 0x110CD | 0x13430..=0x1343F | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A | 0xE0001 | 0xE0020..=0xE007F)
}

fn hello_json(name: &str, version: &str) -> String {
    let mut s = String::from("{\"type\":\"hello\",\"protocol\":1,\"plugin\":");
    json::write_str(&mut s, name);
    s.push_str(",\"version\":");
    json::write_str(&mut s, version);
    s.push('}');
    s
}

fn finding_json(f: &Finding) -> String {
    let mut s = String::from("{\"type\":\"finding\",\"check\":");
    json::write_str(&mut s, &f.check);
    s.push_str(",\"id\":");
    json::write_str(&mut s, &f.id);
    s.push_str(",\"severity\":\"");
    s.push_str(f.severity.as_str());
    s.push_str("\",\"title\":");
    json::write_str(&mut s, &clean_text(&f.title, MAX_TITLE, false));
    s.push_str(",\"path\":");
    json::write_str(&mut s, &f.path);
    s.push_str(&format!(",\"offset\":{},\"length\":{}", f.offset, f.length));
    s.push_str(",\"description\":");
    json::write_str(&mut s, &clean_text(&f.description, MAX_DESCRIPTION, true));
    s.push_str(",\"remediation\":");
    json::write_str(&mut s, &clean_text(&f.remediation, MAX_REMEDIATION, true));
    s.push_str(",\"evidence\":");
    json::write_str(&mut s, &clean_text(&f.evidence, MAX_EVIDENCE, false));
    s.push_str(",\"confidence\":\"");
    s.push_str(f.confidence.as_str());
    s.push_str("\",\"cwe\":[");
    for (i, c) in f.cwe.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        json::write_str(&mut s, c);
    }
    s.push_str("]}");
    s
}

fn gap_json(g: &Gap) -> String {
    let mut s = String::from("{\"type\":\"gap\",\"check\":");
    json::write_str(&mut s, &g.check);
    s.push_str(",\"id\":");
    json::write_str(&mut s, &g.id);
    s.push_str(",\"path\":");
    json::write_str(&mut s, g.path.as_deref().unwrap_or(""));
    s.push_str(",\"reason\":");
    json::write_str(&mut s, &clean_text(&g.reason, MAX_REASON, false));
    s.push('}');
    s
}

fn error_json(message: &str) -> String {
    let mut s = String::from("{\"type\":\"error\",\"message\":");
    json::write_str(&mut s, &clean_text(message, MAX_REASON, false));
    s.push('}');
    s
}

/// Reads a frame that must be there and must be one JSON object with exactly the given keys.
fn read_message<R: Read>(
    input: &mut R,
    max: usize,
    want: &str,
    keys: &[&str],
) -> Result<Value, String> {
    let frame = read_frame(input, max)
        .map_err(|e| format!("reading the {want} message: {e}"))?
        .ok_or_else(|| format!("input ended before the {want} message"))?;
    let v = json::parse(&frame).map_err(|e| format!("{want} message: {e}"))?;
    if v.get("type").and_then(Value::as_str) != Some(want) {
        return Err(format!("expected a {want} message"));
    }
    let mut got = v.keys();
    got.sort_unstable();
    let mut expected = keys.to_vec();
    expected.sort_unstable();
    if got != expected {
        return Err(format!("{want} message: unexpected set of keys"));
    }
    Ok(v)
}

/// Runs the protocol: `args` are the program's arguments without the program name.
pub fn serve<P: Plugin, R: Read, W: Write>(
    plugin: &mut P,
    args: &[String],
    mut input: R,
    mut output: W,
) -> Result<(), String> {
    let hello = hello_json(plugin.name(), plugin.version());
    match args {
        [a] if a == "info" => {
            write_frame(&mut output, hello.as_bytes()).map_err(|e| e.to_string())?;
            return output.flush().map_err(|e| e.to_string());
        }
        [a] if a == "run" => {}
        _ => return Err("usage: <plugin> run | <plugin> info".to_string()),
    }
    write_frame(&mut output, hello.as_bytes()).map_err(|e| e.to_string())?;
    let result = exchange(plugin, &mut input, &mut output);
    if let Err(message) = &result {
        // Best effort: the exit code says the run failed even if this cannot be written.
        let _ = write_frame(&mut output, error_json(message).as_bytes());
    }
    let flushed = output.flush().map_err(|e| e.to_string());
    result.and(flushed)
}

fn exchange<P: Plugin, R: Read, W: Write>(
    plugin: &mut P,
    input: &mut R,
    output: &mut W,
) -> Result<(), String> {
    let req = read_message(
        input,
        MAX_OUTPUT_FRAME,
        "request",
        &[
            "type",
            "protocol",
            "plugin",
            "checks",
            "files",
            "maxFindings",
        ],
    )?;
    if req.get("protocol").and_then(Value::as_int) != Some(PROTOCOL) {
        return Err(format!(
            "unsupported protocol version (this plugin speaks {PROTOCOL})"
        ));
    }
    if req.get("plugin").and_then(Value::as_str) != Some(plugin.name()) {
        return Err("the host asked for another plugin".to_string());
    }
    let checks: Vec<String> = req
        .get("checks")
        .and_then(Value::as_array)
        .ok_or("checks must be an array")?
        .iter()
        .map(|c| {
            c.as_str()
                .map(str::to_string)
                .ok_or("checks must be strings")
        })
        .collect::<Result<_, _>>()?;
    if checks.is_empty() {
        return Err("no checks requested".to_string());
    }
    let files = req
        .get("files")
        .and_then(Value::as_int)
        .filter(|&n| n >= 0)
        .ok_or("files must be a count")?;
    let max = req
        .get("maxFindings")
        .and_then(Value::as_int)
        .filter(|&n| n >= 1)
        .ok_or("maxFindings must be at least 1")?;
    let mut report = Report {
        events: Vec::new(),
        checks: &checks,
        max: usize::try_from(max).unwrap_or(usize::MAX),
        reported: 0,
        limited: false,
    };
    for _ in 0..files {
        let msg = read_message(
            input,
            MAX_INPUT_FRAME,
            "file",
            &["type", "path", "size", "content"],
        )?;
        let path = msg
            .get("path")
            .and_then(Value::as_str)
            .filter(|p| !p.is_empty())
            .ok_or("file path missing")?;
        let content = msg
            .get("content")
            .and_then(Value::as_str)
            .and_then(|c| base64::decode(c.as_bytes()))
            .ok_or("file content is not base64")?;
        if msg.get("size").and_then(Value::as_int) != i64::try_from(content.len()).ok() {
            return Err("file size does not match its content".to_string());
        }
        plugin.examine(
            &File {
                path,
                content: &content,
            },
            &mut report,
        );
        for event in report.events.drain(..) {
            write_frame(output, event.as_bytes()).map_err(|e| e.to_string())?;
        }
    }
    read_message(input, MAX_OUTPUT_FRAME, "end", &["type"])?;
    let mut extra = [0u8; 1];
    match input.read(&mut extra) {
        Ok(0) => {}
        Ok(_) => return Err("input continues after the end message".to_string()),
        Err(e) => return Err(e.to_string()),
    }
    let done = format!("{{\"type\":\"done\",\"files\":{files}}}");
    write_frame(output, done.as_bytes()).map_err(|e| e.to_string())
}

/// The `main` of a plugin: serves the protocol on standard input and output and turns the outcome into an
/// exit code (0 on success, 1 on failure, with a line on standard error).
pub fn main<P: Plugin>(mut plugin: P) -> std::process::ExitCode {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let stdin = io::stdin().lock();
    let stdout = io::stdout().lock();
    match serve(
        &mut plugin,
        &args,
        io::BufReader::new(stdin),
        io::BufWriter::new(stdout),
    ) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{}: {}", plugin.name(), clean_text(&e, MAX_REASON, false));
            std::process::ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests;
