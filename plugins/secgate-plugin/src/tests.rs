use super::*;

/// A plugin that reports one finding per file whose content starts with "BAD", and `extra` findings more.
struct Toy {
    extra: usize,
}

impl Plugin for Toy {
    fn name(&self) -> &str {
        "toy"
    }
    fn version(&self) -> &str {
        "1.2.3"
    }
    fn examine(&mut self, file: &File<'_>, report: &mut Report<'_>) {
        if file.content.starts_with(b"BAD") {
            for _ in 0..=self.extra {
                report.finding(Finding {
                    check: report.checks()[0].clone(),
                    id: "toy.bad".into(),
                    severity: Severity::High,
                    title: "bad\u{202e}file\n".into(),
                    path: file.path.into(),
                    offset: 0,
                    length: 3,
                    description: "line\nline".into(),
                    remediation: String::new(),
                    evidence: "BAD".into(),
                    confidence: Confidence::High,
                    cwe: vec!["CWE-1".into()],
                });
            }
        }
    }
}

fn frame(out: &mut Vec<u8>, json: &str) {
    out.extend_from_slice(&(json.len() as u32).to_be_bytes());
    out.extend_from_slice(json.as_bytes());
}

fn request(files: &[(&str, &[u8])], max: usize) -> Vec<u8> {
    let mut out = Vec::new();
    frame(
        &mut out,
        &format!(
            r#"{{"type":"request","protocol":1,"plugin":"toy","checks":["x.y"],"files":{},"maxFindings":{max}}}"#,
            files.len()
        ),
    );
    for (path, content) in files {
        frame(
            &mut out,
            &format!(
                r#"{{"type":"file","path":"{path}","size":{},"content":"{}"}}"#,
                content.len(),
                base64::encode(content)
            ),
        );
    }
    frame(&mut out, r#"{"type":"end"}"#);
    out
}

fn messages(mut out: &[u8]) -> Vec<Value> {
    let mut list = Vec::new();
    while let Some(f) = read_frame(&mut out, MAX_OUTPUT_FRAME).unwrap() {
        list.push(json::parse(&f).unwrap());
    }
    list
}

fn run(input: &[u8], extra: usize) -> (Result<(), String>, Vec<Value>) {
    let mut out = Vec::new();
    let r = serve(&mut Toy { extra }, &["run".to_string()], input, &mut out);
    (r, messages(&out))
}

fn kind(v: &Value) -> &str {
    v.get("type").and_then(Value::as_str).unwrap()
}

#[test]
fn full_exchange() {
    let (r, msgs) = run(
        &request(&[("a.bin", b"BAD stuff"), ("b.bin", b"fine")], 10),
        0,
    );
    r.unwrap();
    let kinds: Vec<&str> = msgs.iter().map(kind).collect();
    assert_eq!(kinds, ["hello", "finding", "done"]);
    assert_eq!(msgs[0].get("protocol").unwrap().as_int(), Some(1));
    assert_eq!(msgs[0].get("plugin").unwrap().as_str(), Some("toy"));
    assert_eq!(msgs[2].get("files").unwrap().as_int(), Some(2));
    let f = &msgs[1];
    assert_eq!(f.get("path").unwrap().as_str(), Some("a.bin"));
    // Text the host would refuse is cleaned: the bidirectional control and the line break in a title.
    assert_eq!(f.get("title").unwrap().as_str(), Some("bad?file?"));
    assert_eq!(f.get("description").unwrap().as_str(), Some("line\nline"));
}

#[test]
fn info_writes_hello_only() {
    let mut out = Vec::new();
    serve(
        &mut Toy { extra: 0 },
        &["info".to_string()],
        &b""[..],
        &mut out,
    )
    .unwrap();
    let msgs = messages(&out);
    assert_eq!(msgs.len(), 1);
    assert_eq!(kind(&msgs[0]), "hello");
}

#[test]
fn refuses_other_arguments() {
    for args in [
        vec![],
        vec!["run".to_string(), "x".to_string()],
        vec!["--help".to_string()],
    ] {
        let mut out = Vec::new();
        assert!(serve(&mut Toy { extra: 0 }, &args, &b""[..], &mut out).is_err());
        assert!(out.is_empty());
    }
}

#[test]
fn finding_limit_becomes_a_gap() {
    let (r, msgs) = run(&request(&[("a.bin", b"BAD")], 3), 10);
    r.unwrap();
    let kinds: Vec<&str> = msgs.iter().map(kind).collect();
    assert_eq!(kinds, ["hello", "finding", "finding", "gap", "done"]);
    assert_eq!(msgs[3].get("id").unwrap().as_str(), Some(GAP_FINDING_LIMIT));
    // Exactly at the limit there is no gap: the limit counts every message.
    let (_, msgs) = run(&request(&[("a.bin", b"BAD")], 2), 0);
    let kinds: Vec<&str> = msgs.iter().map(kind).collect();
    assert_eq!(kinds, ["hello", "finding", "done"]);
    let (_, msgs) = run(&request(&[("a.bin", b"BAD")], 1), 0);
    let kinds: Vec<&str> = msgs.iter().map(kind).collect();
    assert_eq!(kinds, ["hello", "gap", "done"]);
}

#[test]
fn refuses_broken_input() {
    let good = request(&[("a.bin", b"BAD")], 10);
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut wrong_version = Vec::new();
    frame(
        &mut wrong_version,
        r#"{"type":"request","protocol":2,"plugin":"toy","checks":["x.y"],"files":0,"maxFindings":1}"#,
    );
    frame(&mut wrong_version, r#"{"type":"end"}"#);
    cases.push(("wrong version", wrong_version));
    let mut wrong_name = Vec::new();
    frame(
        &mut wrong_name,
        r#"{"type":"request","protocol":1,"plugin":"other","checks":["x.y"],"files":0,"maxFindings":1}"#,
    );
    frame(&mut wrong_name, r#"{"type":"end"}"#);
    cases.push(("wrong name", wrong_name));
    let mut unknown_key = Vec::new();
    frame(
        &mut unknown_key,
        r#"{"type":"request","protocol":1,"plugin":"toy","checks":["x.y"],"files":0,"maxFindings":1,"x":1}"#,
    );
    frame(&mut unknown_key, r#"{"type":"end"}"#);
    cases.push(("unknown key", unknown_key));
    let mut size = Vec::new();
    frame(
        &mut size,
        r#"{"type":"request","protocol":1,"plugin":"toy","checks":["x.y"],"files":1,"maxFindings":1}"#,
    );
    frame(
        &mut size,
        r#"{"type":"file","path":"a","size":2,"content":"QkFE"}"#,
    );
    frame(&mut size, r#"{"type":"end"}"#);
    cases.push(("size mismatch", size));
    let mut b64 = Vec::new();
    frame(
        &mut b64,
        r#"{"type":"request","protocol":1,"plugin":"toy","checks":["x.y"],"files":1,"maxFindings":1}"#,
    );
    frame(
        &mut b64,
        r#"{"type":"file","path":"a","size":3,"content":"QkF"}"#,
    );
    frame(&mut b64, r#"{"type":"end"}"#);
    cases.push(("bad base64", b64));
    let mut extra = good.clone();
    extra.push(0);
    cases.push(("data after end", extra));
    cases.push(("cut short", good[..good.len() - 3].to_vec()));
    cases.push(("missing end", good[..good.len() - 18].to_vec()));
    cases.push(("empty", Vec::new()));
    let mut zero = good.clone();
    zero.splice(0..4, [0, 0, 0, 0]);
    cases.push(("zero length", zero));
    for (name, input) in cases {
        let (r, msgs) = run(&input, 0);
        assert!(r.is_err(), "{name}: accepted");
        assert_eq!(kind(&msgs[0]), "hello", "{name}");
        assert_eq!(kind(msgs.last().unwrap()), "error", "{name}");
        assert!(
            msgs.iter().all(|m| kind(m) != "done"),
            "{name}: done after an error"
        );
    }
}

/// Property: whatever the input, serve never panics and never says done unless it read a valid end.
#[test]
fn noise_never_panics() {
    let good = request(&[("a.bin", b"BAD stuff"), ("b", b"")], 10);
    let mut s = 0xDEAD_BEEF_u64;
    for _ in 0..3000 {
        let mut input = good.clone();
        for _ in 0..3 {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let at = (s >> 33) as usize % input.len();
            input[at] = (s >> 13) as u8;
        }
        let (r, msgs) = run(&input, 0);
        let said_done = msgs.iter().any(|m| kind(m) == "done");
        assert_eq!(r.is_ok(), said_done);
    }
}

#[test]
fn clean_text_bounds() {
    assert_eq!(clean_text("abc", 2, false), "ab");
    assert_eq!(clean_text("a\u{1b}[31m", 10, false), "a?[31m");
    assert_eq!(clean_text("a\nb", 10, false), "a?b");
    assert_eq!(clean_text("a\nb", 10, true), "a\nb");
    assert_eq!(clean_text("\u{feff}\u{200b}\u{2066}", 10, true), "???");
}
