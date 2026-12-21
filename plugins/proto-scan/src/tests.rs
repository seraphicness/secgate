use super::der::build;
use super::*;
use secgate_plugin::base64;

fn pem(label: &str, der: &[u8]) -> Vec<u8> {
    let b64 = base64::encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out.into_bytes()
}

/// Wraps `inner` in binary noise, the way a constant sits inside an executable.
fn embed(inner: &[u8]) -> (Vec<u8>, usize) {
    let mut out: Vec<u8> = (0..300u32).map(|i| (i * 7 % 251) as u8).collect();
    out.extend_from_slice(b"\0\0ELF\0");
    let at = out.len();
    out.extend_from_slice(inner);
    out.extend((0..200u32).map(|i| (i * 13 % 241) as u8));
    (out, at)
}

fn kinds(data: &[u8]) -> Vec<HitKind> {
    scan(data).0.into_iter().map(|h| h.kind).collect()
}

fn openssh(cipher: &[u8]) -> Vec<u8> {
    let mut v = b"openssh-key-v1\0".to_vec();
    v.extend_from_slice(&(cipher.len() as u32).to_be_bytes());
    v.extend_from_slice(cipher);
    v.extend_from_slice(&[0u8; 40]);
    v
}

#[test]
fn must_catch_pem() {
    let cases: Vec<(&str, Vec<u8>, bool)> = vec![
        ("PRIVATE KEY", build::pkcs8_rsa(), false),
        ("PRIVATE KEY", build::pkcs8_ed25519(), false),
        ("RSA PRIVATE KEY", build::rsa_pkcs1(), false),
        ("EC PRIVATE KEY", build::sec1(), false),
        ("DSA PRIVATE KEY", build::dsa(), false),
        ("ENCRYPTED PRIVATE KEY", build::pkcs8_encrypted(), true),
        ("OPENSSH PRIVATE KEY", openssh(b"none"), false),
        ("OPENSSH PRIVATE KEY", openssh(b"aes256-ctr"), true),
        (
            "PGP PRIVATE KEY BLOCK",
            [vec![0x95u8], vec![1u8; 60]].concat(),
            false,
        ),
    ];
    for (label, der, encrypted) in cases {
        let block = pem(label, &der);
        let (data, at) = embed(&block);
        let (hits, limited) = scan(&data);
        assert!(!limited);
        assert_eq!(hits.len(), 1, "{label}: {hits:?}");
        assert_eq!(
            hits[0].kind,
            HitKind::Pem {
                label: label.to_string(),
                encrypted
            },
            "{label}"
        );
        assert_eq!(
            (hits[0].offset, hits[0].length),
            (at, block.len() - 1),
            "{label}"
        );
    }
}

#[test]
fn must_catch_legacy_encrypted_pem() {
    let body = base64::encode(&[3u8; 96]);
    let block = format!(
        "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n{body}\n-----END RSA PRIVATE KEY-----"
    );
    assert_eq!(
        kinds(&embed(block.as_bytes()).0),
        vec![HitKind::Pem {
            label: "RSA PRIVATE KEY".into(),
            encrypted: true
        }]
    );
}

#[test]
fn must_catch_pem_with_escaped_line_breaks_and_crlf() {
    let block = String::from_utf8(pem("PRIVATE KEY", &build::pkcs8_rsa())).unwrap();
    for variant in [
        block.replace('\n', "\\n"),
        block.replace('\n', "\r\n"),
        block.replace('\n', "\\r\\n"),
    ] {
        assert_eq!(kinds(variant.as_bytes()).len(), 1, "{variant:.60}");
    }
}

#[test]
fn must_catch_der() {
    let cases: Vec<(Vec<u8>, der::Kind)> = vec![
        (build::pkcs8_rsa(), der::Kind::Pkcs8("RSA")),
        (build::pkcs8_ed25519(), der::Kind::Pkcs8("Ed25519")),
        (build::rsa_pkcs1(), der::Kind::Rsa),
        (build::sec1(), der::Kind::Ec),
        (build::dsa(), der::Kind::Dsa),
        (build::pkcs8_encrypted(), der::Kind::Pkcs8Encrypted),
        (build::pkcs12(), der::Kind::Pkcs12),
    ];
    for (key, kind) in cases {
        let (data, at) = embed(&key);
        let (hits, _) = scan(&data);
        assert_eq!(hits.len(), 1, "{kind:?}: {hits:?}");
        assert_eq!(hits[0].kind, HitKind::Der(kind));
        assert_eq!((hits[0].offset, hits[0].length), (at, key.len()));
    }
}

#[test]
fn nested_key_is_reported_once() {
    // A PKCS#8 key holds a PKCS#1 key; a PKCS#12 store holds keys. The outer structure is the one reported.
    let (data, _) = embed(&build::pkcs8_rsa());
    assert_eq!(kinds(&data), vec![HitKind::Der(der::Kind::Pkcs8("RSA"))]);
    let mut store = build::pkcs12();
    let inner = build::sec1();
    let wrapped = build::seq(&[
        build::small(3),
        build::seq(&[
            build::oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]),
            build::tlv(0xa0, &build::tlv(0x04, &inner)),
        ]),
    ]);
    store.extend_from_slice(&wrapped);
    assert_eq!(
        kinds(&store),
        vec![
            HitKind::Der(der::Kind::Pkcs12),
            HitKind::Der(der::Kind::Pkcs12)
        ]
    );
}

#[test]
fn must_not_catch() {
    let cert_pem = pem("CERTIFICATE", &build::certificate());
    let pub_pem = pem(
        "PUBLIC KEY",
        &build::seq(&[build::int(128, 1), build::small(3)]),
    );
    let begin_only =
        b"\0-----BEGIN PRIVATE KEY-----\0-----BEGIN RSA PRIVATE KEY-----\0%s\0".to_vec();
    let label_parts = b"\0-----BEGIN \0PRIVATE KEY\0-----\0-----END \0".to_vec();
    let library = b"\0-----BEGIN PRIVATE KEY-----\0-----END PRIVATE KEY-----\0%s\0".to_vec();
    let mut noise = vec![0u8; 1 << 16];
    let mut s = 99u64;
    for b in noise.iter_mut() {
        s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *b = (s >> 56) as u8;
    }
    for (name, data) in [
        ("certificate PEM", cert_pem),
        ("public key PEM", pub_pem),
        ("certificate DER", build::certificate()),
        ("begin markers of a PEM library", begin_only),
        ("label pieces of a PEM library", label_parts),
        ("separate constants of a PEM library", library),
        ("random bytes", noise),
        ("empty", Vec::new()),
    ] {
        assert_eq!(kinds(&embed(&data).0), vec![], "{name}");
    }
}

#[test]
fn undecidable_block_is_a_gap() {
    for body in [
        "MIIE...placeholder...",
        "",
        "AAAA",
        "bm90IGEga2V5IGF0IGFsbCwganVzdCB0ZXh0IHRoYXQgaXMgbG9uZyBlbm91Z2g=",
    ] {
        let block = format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----");
        assert_eq!(
            kinds(&embed(block.as_bytes()).0),
            vec![HitKind::PemUnverified {
                label: "PRIVATE KEY".into()
            }],
            "{body}"
        );
    }
    // Content of another type than the label promises.
    let wrong = pem("RSA PRIVATE KEY", &build::sec1());
    assert_eq!(
        kinds(&wrong),
        vec![HitKind::PemUnverified {
            label: "RSA PRIVATE KEY".into()
        }]
    );
}

#[test]
fn per_file_limit() {
    let key = build::sec1();
    let mut data = Vec::new();
    for _ in 0..MAX_PER_FILE {
        data.extend_from_slice(&key);
        data.push(0);
    }
    let (hits, limited) = scan(&data);
    assert_eq!((hits.len(), limited), (MAX_PER_FILE, false));
    data.extend_from_slice(&key);
    let (hits, limited) = scan(&data);
    assert_eq!((hits.len(), limited), (MAX_PER_FILE, true));
    let block = pem("EC PRIVATE KEY", &key);
    let many = block.repeat(MAX_PER_FILE + 1);
    let (hits, limited) = scan(&many);
    assert_eq!((hits.len(), limited), (MAX_PER_FILE, true));
}

#[test]
fn pem_bound() {
    // Exactly at the bound the block is found; one byte more and it is not looked for.
    let head = b"-----BEGIN PRIVATE KEY-----\n";
    let tail = b"\n-----END PRIVATE KEY-----";
    let b64 = base64::encode(&build::pkcs8_rsa());
    let fill = MAX_PEM - head.len() - tail.len() - b64.len();
    let make = |pad: usize| {
        [
            head.as_slice(),
            b64.as_bytes(),
            "\n".repeat(pad).as_bytes(),
            tail,
        ]
        .concat()
    };
    assert_eq!(kinds(&make(fill)).len(), 1);
    assert_eq!(kinds(&make(fill + 1)).len(), 0);
}

/// A file made of nothing but begin markers must take linear time: the end marker is not searched again over
/// ranges already searched.
#[test]
fn many_begin_markers_stay_linear() {
    let data = b"-----BEGIN PRIVATE KEY-----".repeat(300_000);
    let started = std::time::Instant::now();
    assert_eq!(scan(&data).0, vec![]);
    assert!(
        started.elapsed().as_secs() < 20,
        "took {:?}",
        started.elapsed()
    );
}

/// Property: whatever the bytes, scan never panics, never reports overlapping or out-of-range hits, and
/// finds a planted key wherever it is put.
#[test]
fn property_planted_keys_and_noise() {
    let key = build::pkcs8_rsa();
    let mut s = 0xC0FFEEu64;
    for round in 0..200 {
        let mut data = vec![0u8; 2048];
        for b in data.iter_mut() {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (s >> 56) as u8;
        }
        let (hits, _) = scan(&data);
        let mut last_end = 0;
        for h in &hits {
            assert!(h.offset >= last_end && h.offset + h.length <= data.len());
            last_end = h.offset + h.length;
        }
        let at = (round * 37) % 1500;
        data.splice(at..at, key.iter().copied());
        let (hits, _) = scan(&data);
        assert!(
            hits.iter().any(|h| h.offset == at && h.length == key.len()),
            "round {round}: planted key at {at} not found"
        );
    }
}

#[test]
fn known_gap_utf16_text() {
    let block = pem("PRIVATE KEY", &build::pkcs8_rsa());
    let wide: Vec<u8> = block.iter().flat_map(|&b| [b, 0]).collect();
    assert_eq!(
        kinds(&wide),
        vec![],
        "UTF-16 PEM is now recognised: update the documentation"
    );
    assert_eq!(kinds(&block).len(), 1, "control");
}

#[test]
fn known_gap_raw_key_bytes_and_bare_base64() {
    let seed = [0x42u8; 32];
    assert_eq!(kinds(&embed(&seed).0), vec![]);
    let bare = base64::encode(&build::pkcs8_rsa());
    assert_eq!(
        kinds(bare.as_bytes()),
        vec![],
        "bare base64 is now recognised: update the documentation"
    );
    assert_eq!(kinds(&build::pkcs8_rsa()).len(), 1, "control");
}

#[test]
fn known_gap_split_key() {
    let key = build::rsa_pkcs1();
    let (a, b) = key.split_at(key.len() / 2);
    let split = [a, b"\0\0\0\0".as_slice(), b].concat();
    assert_eq!(kinds(&split), vec![]);
    assert_eq!(kinds(&[a, b].concat()).len(), 1, "control");
}

#[test]
fn known_gap_ber_indefinite_length() {
    let key = build::rsa_pkcs1();
    // Re-encode the outer SEQUENCE with an indefinite length and an end-of-contents marker.
    let header = 4; // 0x30 0x82 hi lo
    let ber = [&[0x30u8, 0x80][..], &key[header..], &[0, 0]].concat();
    assert_eq!(kinds(&ber), vec![]);
    assert_eq!(kinds(&key).len(), 1, "control");
}

#[test]
fn plugin_reports_through_the_protocol() {
    use secgate_plugin::{read_frame, serve, MAX_OUTPUT_FRAME};
    let (data, _) = embed(
        &[
            pem("EC PRIVATE KEY", &build::sec1()),
            build::pkcs12(),
            b"-----BEGIN PRIVATE KEY-----x-----END PRIVATE KEY-----".to_vec(),
        ]
        .concat(),
    );
    let b64 = base64::encode(&data);
    let mut input = Vec::new();
    for msg in [
        r#"{"type":"request","protocol":1,"plugin":"proto-scan","checks":["secret.binary-keys"],"files":1,"maxFindings":100}"#.to_string(),
        format!(r#"{{"type":"file","path":"lib/a.so","size":{},"content":"{b64}"}}"#, data.len()),
        r#"{"type":"end"}"#.to_string(),
    ] {
        input.extend_from_slice(&(msg.len() as u32).to_be_bytes());
        input.extend_from_slice(msg.as_bytes());
    }
    let mut out = Vec::new();
    serve(
        &mut ProtoScan,
        &["run".to_string()],
        input.as_slice(),
        &mut out,
    )
    .unwrap();
    let mut rd = out.as_slice();
    let mut ids = Vec::new();
    while let Some(f) = read_frame(&mut rd, MAX_OUTPUT_FRAME).unwrap() {
        let v = secgate_plugin::json::parse(&f).unwrap();
        let t = v.get("type").unwrap().as_str().unwrap().to_string();
        let id = v
            .get("id")
            .and_then(|i| i.as_str())
            .unwrap_or("")
            .to_string();
        if let Some(e) = v.get("evidence").and_then(|e| e.as_str()) {
            assert!(
                !e.contains("MI"),
                "evidence must not carry key material: {e}"
            );
        }
        ids.push(format!("{t}:{id}"));
    }
    assert_eq!(
        ids,
        [
            "hello:",
            "finding:key.pem-private",
            "finding:key.pkcs12",
            "gap:gap.pem-unverified",
            "done:"
        ]
    );
}
