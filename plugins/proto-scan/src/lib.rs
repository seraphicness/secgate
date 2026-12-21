//! proto-scan: a secgate plugin that looks for private keys built into binary files — executables, libraries,
//! firmware images, data blobs, key stores.
//!
//! What is recognised, anywhere in a file:
//!
//! - PEM blocks of private keys (`-----BEGIN … PRIVATE KEY-----` … `-----END … PRIVATE KEY-----`, for the
//!   labels in [`PRIVATE_LABELS`]) whose content is what the label promises: the DER structure of that key
//!   type, the OpenSSH key magic, an OpenPGP packet, or — for legacy encrypted PEM (`Proc-Type: 4,ENCRYPTED`)
//!   — any content at all. A block with a private-key label and an end marker whose content is not what the
//!   label promises cannot be called either harmless or a key: it is reported as a gap. Markers with a NUL
//!   byte between them are not one block but separate strings of a program (a PEM library's constants).
//! - DER private keys (see [`der`]): PKCS#8 (plain and encrypted), PKCS#1 RSA, SEC 1 EC, OpenSSL DSA, and
//!   PKCS#12 key stores.
//!
//! Certificates and public keys are not reported: they are public. Recognition is structural, never by
//! entropy or by name, so a random byte string is not reported and a key is reported whatever the file is
//! called.
//!
//! Bounds: one file is at most what the host sends (8 MiB); a PEM block is looked for at most [`MAX_PEM`] bytes
//! after its begin marker; a DER structure is at most [`der::MAX_DER`] bytes; at most [`MAX_PER_FILE`] keys
//! are reported per file, after which one gap stands for the rest. The work per file is linear in its size
//! (times a small constant for each candidate position).
//!
//! What is not recognised (pinned by tests named `known_gap_*`): keys inside compressed data (zip, jar, apk,
//! compressed sections, packed executables); text in UTF-16 (Windows resources); a key split into pieces or
//! assembled at run time; raw key bytes with no structure around them (a 32-byte Ed25519 seed, an AES key);
//! keys encoded with indefinite lengths (BER); PEM blocks longer than [`MAX_PEM`]; key formats not listed
//! (PuTTY, JWK, Java KeyStore's own format).

#![forbid(unsafe_code)]

pub mod der;

use secgate_plugin::{Confidence, File, Finding, Gap, Plugin, Report, Severity};

/// The longest PEM block looked for, from begin marker to end marker.
pub const MAX_PEM: usize = 64 << 10;

/// The most keys reported for one file.
pub const MAX_PER_FILE: usize = 64;

/// The PEM labels of private keys.
pub const PRIVATE_LABELS: &[&str] = &[
    "PRIVATE KEY",
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "DSA PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "OPENSSH PRIVATE KEY",
    "PGP PRIVATE KEY BLOCK",
];

const BEGIN: &[u8] = b"-----BEGIN ";
const DASHES: &[u8] = b"-----";

/// What one hit is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HitKind {
    /// A PEM private key; `encrypted` when the key itself is encrypted.
    Pem { label: String, encrypted: bool },
    /// A PEM block with a private-key label whose content could not be confirmed.
    PemUnverified { label: String },
    /// A DER structure.
    Der(der::Kind),
}

/// A key found in a file, with its position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub kind: HitKind,
    pub offset: usize,
    pub length: usize,
}

/// Finds the private keys in `data`. `limited` is true when more than [`MAX_PER_FILE`] were there.
pub fn scan(data: &[u8]) -> (Vec<Hit>, bool) {
    let mut hits = pem_hits(data);
    let mut covered: Vec<(usize, usize)> = hits
        .iter()
        .map(|h| (h.offset, h.offset + h.length))
        .collect();
    let mut i = 0;
    while i < data.len() {
        if data[i] != 0x30 {
            i += 1;
            continue;
        }
        if let Some(&(_, end)) = covered.iter().find(|&&(s, e)| s <= i && i < e) {
            i = end;
            continue;
        }
        if let Some((kind, len)) = der::recognise(&data[i..]) {
            hits.push(Hit {
                kind: HitKind::Der(kind),
                offset: i,
                length: len,
            });
            covered.push((i, i + len));
            if hits.len() > MAX_PER_FILE {
                break;
            }
            i += len;
            continue;
        }
        i += 1;
    }
    hits.sort_by_key(|h| h.offset);
    let limited = hits.len() > MAX_PER_FILE;
    hits.truncate(MAX_PER_FILE);
    (hits, limited)
}

fn find(hay: &[u8], needle: &[u8], from: usize, to: usize) -> Option<usize> {
    let to = to.min(hay.len());
    if from >= to || to - from < needle.len() {
        return None;
    }
    hay[from..to]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

fn pem_hits(data: &[u8]) -> Vec<Hit> {
    let mut hits = Vec::new();
    // For each label, the last range searched in vain for its end marker. A later search that starts inside
    // that range resumes where it ended, so that a file full of begin markers costs linear time, not quadratic.
    let mut searched: Vec<Option<(usize, usize)>> = vec![None; PRIVATE_LABELS.len()];
    let mut i = 0;
    while let Some(at) = find(data, BEGIN, i, data.len()) {
        i = at + 1;
        let label_start = at + BEGIN.len();
        let Some(label_end) = find(data, DASHES, label_start, label_start + 40) else {
            continue;
        };
        let label = &data[label_start..label_end];
        let Some(n) = PRIVATE_LABELS.iter().position(|l| l.as_bytes() == label) else {
            continue;
        };
        let name = PRIVATE_LABELS[n];
        let body_start = label_end + DASHES.len();
        let end_marker = [b"-----END ".as_slice(), label, DASHES].concat();
        let limit = at + MAX_PEM;
        let mut from = body_start;
        if let Some((s, e)) = searched[n] {
            if s <= body_start && body_start < e {
                from = from.max(e.saturating_sub(end_marker.len() - 1));
            }
        }
        let Some(end_at) = find(data, &end_marker, from, limit) else {
            searched[n] = Some((body_start, limit.min(data.len())));
            continue; // a begin marker alone is a constant of a PEM library, not a key
        };
        let end = end_at + end_marker.len();
        if data[body_start..end_at].contains(&0) {
            // Strings of a program end with a NUL byte. A NUL between the markers means they are two separate
            // strings — the constants of a PEM library — and not one block.
            continue;
        }
        let kind = match pem_body(name, &data[body_start..end_at]) {
            Some(encrypted) => HitKind::Pem {
                label: name.to_string(),
                encrypted,
            },
            None => HitKind::PemUnverified {
                label: name.to_string(),
            },
        };
        hits.push(Hit {
            kind,
            offset: at,
            length: end - at,
        });
        if hits.len() > MAX_PER_FILE {
            break;
        }
        i = end;
    }
    hits
}

/// Checks the content of a PEM block. Returns whether the key is encrypted, or None when the content is not
/// what the label promises.
fn pem_body(label: &str, body: &[u8]) -> Option<bool> {
    // A block kept in a string literal of a JSON or C source that was compiled in has "\n" escapes.
    let text = String::from_utf8_lossy(body)
        .replace("\\r", "")
        .replace("\\n", "\n");
    let mut encrypted = false;
    let mut b64 = String::new();
    let mut in_headers = true;
    let mut seen = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            // The rest of the begin line is empty; a blank line after headers ends them.
            in_headers &= !seen;
            continue;
        }
        seen = true;
        if in_headers && line.contains(':') {
            if line.replace(' ', "") == "Proc-Type:4,ENCRYPTED" {
                encrypted = true;
            }
            continue;
        }
        in_headers = false;
        if label == "PGP PRIVATE KEY BLOCK" && line.starts_with('=') && line.len() == 5 {
            continue; // the armour checksum
        }
        b64.push_str(line);
    }
    let decoded = secgate_plugin::base64::decode(b64.as_bytes())?;
    if decoded.len() < 32 {
        return None;
    }
    if encrypted
        && matches!(
            label,
            "RSA PRIVATE KEY" | "EC PRIVATE KEY" | "DSA PRIVATE KEY"
        )
    {
        return Some(true);
    }
    let whole = |want: fn(der::Kind) -> bool| match der::recognise(&decoded) {
        Some((kind, len)) => len == decoded.len() && want(kind),
        None => false,
    };
    let ok = match label {
        "PRIVATE KEY" => whole(|k| matches!(k, der::Kind::Pkcs8(_))),
        "RSA PRIVATE KEY" => whole(|k| k == der::Kind::Rsa),
        "EC PRIVATE KEY" => whole(|k| k == der::Kind::Ec),
        "DSA PRIVATE KEY" => whole(|k| k == der::Kind::Dsa),
        "ENCRYPTED PRIVATE KEY" => {
            encrypted = true;
            whole(|k| k == der::Kind::Pkcs8Encrypted)
        }
        "OPENSSH PRIVATE KEY" => {
            // Encrypted when the cipher name that follows the magic is not "none".
            let magic = b"openssh-key-v1\0";
            if decoded.starts_with(magic) {
                let rest = &decoded[magic.len()..];
                encrypted = !rest.starts_with(b"\0\0\0\x04none");
                true
            } else {
                false
            }
        }
        "PGP PRIVATE KEY BLOCK" => decoded[0] & 0x80 != 0,
        _ => false,
    };
    ok.then_some(encrypted)
}

/// The plugin.
#[derive(Default)]
pub struct ProtoScan;

/// Rule ids.
pub const ID_PEM: &str = "key.pem-private";
pub const ID_PEM_ENCRYPTED: &str = "key.pem-encrypted";
pub const ID_DER: &str = "key.der-private";
pub const ID_DER_ENCRYPTED: &str = "key.der-encrypted";
pub const ID_PKCS12: &str = "key.pkcs12";
pub const GAP_PEM_UNVERIFIED: &str = "gap.pem-unverified";
pub const GAP_TOO_MANY: &str = "gap.too-many-keys";

const DESCRIPTION: &str =
    "실행 파일·라이브러리·데이터 파일에 들어 있는 개인 키는 파일을 받은 누구나 꺼낼 수 있어요. \
배포물이나 저장소에 한 번 들어간 키는 유출된 것으로 봐야 해요.";
const REMEDIATION: &str =
    "키를 폐기하고 새로 발급한 뒤, 실행할 때 비밀 저장소에서 읽도록 바꿔 주세요. \
파일과 Git 기록에서도 지워 주세요.";

impl Plugin for ProtoScan {
    fn name(&self) -> &str {
        "proto-scan"
    }

    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }

    fn examine(&mut self, file: &File<'_>, report: &mut Report<'_>) {
        let check = report.checks()[0].clone();
        let (hits, limited) = scan(file.content);
        for h in hits {
            let (id, severity, title, format) = match &h.kind {
                HitKind::PemUnverified { label } => {
                    report.gap(Gap {
                        check: check.clone(),
                        id: GAP_PEM_UNVERIFIED.to_string(),
                        path: Some(file.path.to_string()),
                        reason: format!(
                            "offset 0x{:x} 의 PEM 블록({label})은 개인 키 머리글이 있지만 내용이 그 형식이 아니라서 키인지 판단하지 못했어요.",
                            h.offset
                        ),
                    });
                    continue;
                }
                HitKind::Pem {
                    label,
                    encrypted: false,
                } => (
                    ID_PEM,
                    Severity::Critical,
                    format!("바이너리 파일에 PEM 개인 키가 들어 있어요 ({label})"),
                    format!("PEM {label}"),
                ),
                HitKind::Pem {
                    label,
                    encrypted: true,
                } => (
                    ID_PEM_ENCRYPTED,
                    Severity::High,
                    format!("바이너리 파일에 암호화된 PEM 개인 키가 들어 있어요 ({label})"),
                    format!("PEM {label}, 암호화"),
                ),
                HitKind::Der(der::Kind::Pkcs12) => (
                    ID_PKCS12,
                    Severity::High,
                    "바이너리 파일에 PKCS#12 키 저장소가 들어 있어요".to_string(),
                    "DER PKCS#12".to_string(),
                ),
                HitKind::Der(der::Kind::Pkcs8Encrypted) => (
                    ID_DER_ENCRYPTED,
                    Severity::High,
                    "바이너리 파일에 암호화된 DER 개인 키가 들어 있어요 (PKCS#8)".to_string(),
                    "DER PKCS#8, 암호화".to_string(),
                ),
                HitKind::Der(kind) => (
                    ID_DER,
                    Severity::Critical,
                    format!(
                        "바이너리 파일에 DER 개인 키가 들어 있어요 ({})",
                        kind.describe()
                    ),
                    format!("DER {}", kind.describe()),
                ),
            };
            report.finding(Finding {
                check: check.clone(),
                id: id.to_string(),
                severity,
                title,
                path: file.path.to_string(),
                offset: h.offset as u64,
                length: h.length as u64,
                description: DESCRIPTION.to_string(),
                remediation: REMEDIATION.to_string(),
                evidence: format!("{format}, {}바이트, offset 0x{:x}", h.length, h.offset),
                confidence: Confidence::High,
                cwe: vec!["CWE-321".to_string(), "CWE-798".to_string()],
            });
        }
        if limited {
            report.gap(Gap {
                check,
                id: GAP_TOO_MANY.to_string(),
                path: Some(file.path.to_string()),
                reason: format!(
                    "한 파일에서 키를 {MAX_PER_FILE}개보다 많이 찾아서 나머지는 보고하지 않았어요."
                ),
            });
        }
    }
}

#[cfg(test)]
mod tests;
