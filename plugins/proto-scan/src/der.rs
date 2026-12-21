//! Bounded recognition of private-key structures in DER (ITU-T X.690), the binary encoding of PKCS#1, PKCS#8,
//! SEC 1, PKCS#12 and OpenSSL's DSA key format.
//!
//! Nothing here is a general ASN.1 reader. Each structure is recognised by its fixed shape: the outer SEQUENCE,
//! the exact number and types of its items, the version number, the algorithm identifier where there is one,
//! and the requirement that the items fill the SEQUENCE exactly. Only DER is accepted (definite, minimal
//! lengths); a key encoded with indefinite lengths (BER) is not recognised. Lengths are bounded by
//! [`MAX_DER`], the number of items by [`MAX_ITEMS`], so one attempt costs a few dozen steps whatever the
//! input.

/// The largest structure recognised. An 8192-bit RSA key in PKCS#8 is under 5 KiB; a PKCS#12 file with a
/// long certificate chain can be larger.
pub const MAX_DER: usize = 1 << 20;

/// The most items any recognised SEQUENCE has.
const MAX_ITEMS: usize = 12;

/// One TLV (tag, length, value) element.
#[derive(Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    body: &'a [u8],
    /// Header and body together.
    len: usize,
}

fn tlv(d: &[u8]) -> Option<Tlv<'_>> {
    let tag = *d.first()?;
    if tag & 0x1f == 0x1f {
        return None; // high tag numbers are not used by any recognised structure
    }
    let l0 = *d.get(1)?;
    let (n, header) = if l0 < 0x80 {
        (usize::from(l0), 2)
    } else {
        let k = usize::from(l0 & 0x7f);
        if k == 0 || k > 3 {
            return None; // indefinite length (BER) or longer than MAX_DER can be
        }
        let bytes = d.get(2..2 + k)?;
        if bytes[0] == 0 {
            return None; // not minimal
        }
        let n = bytes.iter().fold(0usize, |n, &b| (n << 8) | usize::from(b));
        if n < 0x80 {
            return None; // not minimal: the short form was required
        }
        (n, 2 + k)
    };
    if n > MAX_DER {
        return None;
    }
    let body = d.get(header..header + n)?;
    Some(Tlv {
        tag,
        body,
        len: header + n,
    })
}

/// The items of a constructed element, which must fill it exactly.
fn items(body: &[u8]) -> Option<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        if out.len() == MAX_ITEMS {
            return None;
        }
        let t = tlv(rest)?;
        rest = &rest[t.len..];
        out.push(t);
    }
    Some(out)
}

fn sequence(d: &[u8]) -> Option<(Tlv<'_>, Vec<Tlv<'_>>)> {
    let t = tlv(d)?;
    if t.tag != 0x30 {
        return None;
    }
    let list = items(t.body)?;
    Some((t, list))
}

/// A DER INTEGER, minimally encoded and not negative. Returns its magnitude without the sign byte.
fn uint<'a>(t: &Tlv<'a>) -> Option<&'a [u8]> {
    let b = t.body;
    if t.tag != 0x02 || b.is_empty() || b[0] & 0x80 != 0 {
        return None;
    }
    if b.len() > 1 && b[0] == 0 {
        if b[1] & 0x80 == 0 {
            return None; // not minimal
        }
        return Some(&b[1..]);
    }
    Some(b)
}

fn small(t: &Tlv<'_>, v: u8) -> bool {
    t.tag == 0x02 && t.body == [v]
}

/// The key algorithms of a PKCS#8 PrivateKeyInfo that are recognised, by the body of their OBJECT IDENTIFIER.
const KEY_ALGORITHMS: &[(&[u8], &str)] = &[
    (
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
        "RSA",
    ), // 1.2.840.113549.1.1.1
    (
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a],
        "RSA-PSS",
    ), // 1.2.840.113549.1.1.10
    (&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01], "EC"), // 1.2.840.10045.2.1
    (&[0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01], "DSA"), // 1.2.840.10040.4.1
    (
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x03, 0x01],
        "DH",
    ), // 1.2.840.113549.1.3.1
    (&[0x2b, 0x65, 0x6e], "X25519"),                     // 1.3.101.110
    (&[0x2b, 0x65, 0x6f], "X448"),                       // 1.3.101.111
    (&[0x2b, 0x65, 0x70], "Ed25519"),                    // 1.3.101.112
    (&[0x2b, 0x65, 0x71], "Ed448"),                      // 1.3.101.113
];

/// Whether an OBJECT IDENTIFIER body names a password-based encryption scheme of PKCS#5 or PKCS#12.
fn is_pbe(oid: &[u8]) -> bool {
    const PKCS5: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05]; // 1.2.840.113549.1.5
    const PKCS12_PBE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01]; // 1.2.840.113549.1.12.1
    match oid {
        [p @ .., last] if p == PKCS5 => matches!(last, 1 | 3 | 4 | 6 | 10 | 11 | 13),
        [p @ .., last] if p == PKCS12_PBE => (1..=6).contains(last),
        _ => false,
    }
}

/// What was recognised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// PKCS#8 PrivateKeyInfo / OneAsymmetricKey, with the algorithm's name.
    Pkcs8(&'static str),
    /// PKCS#8 EncryptedPrivateKeyInfo.
    Pkcs8Encrypted,
    /// PKCS#1 RSAPrivateKey.
    Rsa,
    /// SEC 1 ECPrivateKey.
    Ec,
    /// OpenSSL's DSA private key.
    Dsa,
    /// PKCS#12 PFX.
    Pkcs12,
}

impl Kind {
    pub fn describe(self) -> String {
        match self {
            Kind::Pkcs8(alg) => format!("PKCS#8 {alg}"),
            Kind::Pkcs8Encrypted => "PKCS#8 암호화".to_string(),
            Kind::Rsa => "PKCS#1 RSA".to_string(),
            Kind::Ec => "SEC 1 EC".to_string(),
            Kind::Dsa => "DSA".to_string(),
            Kind::Pkcs12 => "PKCS#12".to_string(),
        }
    }
}

/// Recognises a private-key structure that starts at the first byte of `d`. Returns its kind and length.
pub fn recognise(d: &[u8]) -> Option<(Kind, usize)> {
    let (outer, it) = sequence(d)?;
    let kind = pkcs8(&it)
        .or_else(|| pkcs8_encrypted(&it))
        .or_else(|| rsa(&it))
        .or_else(|| ec(&it))
        .or_else(|| dsa(&it))
        .or_else(|| pkcs12(&it))?;
    Some((kind, outer.len))
}

/// PrivateKeyInfo ::= SEQUENCE { version INTEGER (0|1), algorithm AlgorithmIdentifier, privateKey OCTET STRING,
/// attributes [0] IMPLICIT … OPTIONAL, publicKey [1] IMPLICIT BIT STRING OPTIONAL }   (RFC 5208, RFC 5958)
fn pkcs8(it: &[Tlv<'_>]) -> Option<Kind> {
    if !(3..=5).contains(&it.len()) || !(small(&it[0], 0) || small(&it[0], 1)) {
        return None;
    }
    if it[1].tag != 0x30 || it[2].tag != 0x04 || it[2].body.len() < 16 {
        return None;
    }
    let alg = items(it[1].body)?;
    let oid = alg.first().filter(|t| t.tag == 0x06)?;
    if alg.len() > 2 {
        return None;
    }
    let name = KEY_ALGORITHMS.iter().find(|(o, _)| *o == oid.body)?.1;
    let mut next = 0xa0u8;
    for t in &it[3..] {
        let tag = match t.tag {
            0xa0 => 0xa0,
            0x81 | 0xa1 => 0xa1,
            _ => return None,
        };
        if tag < next {
            return None;
        }
        next = tag + 1;
    }
    Some(Kind::Pkcs8(name))
}

/// EncryptedPrivateKeyInfo ::= SEQUENCE { encryptionAlgorithm AlgorithmIdentifier, encryptedData OCTET STRING }
fn pkcs8_encrypted(it: &[Tlv<'_>]) -> Option<Kind> {
    if it.len() != 2 || it[0].tag != 0x30 || it[1].tag != 0x04 || it[1].body.len() < 16 {
        return None;
    }
    let alg = items(it[0].body)?;
    if alg.len() != 2 || alg[0].tag != 0x06 || !is_pbe(alg[0].body) || alg[1].tag != 0x30 {
        return None;
    }
    Some(Kind::Pkcs8Encrypted)
}

/// RSAPrivateKey ::= SEQUENCE { version 0, n, e, d, p, q, dP, dQ, qInv }   (RFC 8017; two-prime keys only)
fn rsa(it: &[Tlv<'_>]) -> Option<Kind> {
    if it.len() != 9 || !small(&it[0], 0) {
        return None;
    }
    let ints: Option<Vec<&[u8]>> = it[1..].iter().map(uint).collect();
    let ints = ints?;
    // A modulus of at least 512 bits, and every other number non-zero.
    if ints[0].len() < 64 || ints.iter().any(|v| v.iter().all(|&b| b == 0)) {
        return None;
    }
    Some(Kind::Rsa)
}

/// ECPrivateKey ::= SEQUENCE { version 1, privateKey OCTET STRING, parameters [0] OPTIONAL,
/// publicKey [1] OPTIONAL }   (RFC 5915). At least one of the optional parts must be there: OpenSSL and every
/// library seen writes them, and the bare two-item shape is too short to tell from chance.
fn ec(it: &[Tlv<'_>]) -> Option<Kind> {
    if !(3..=4).contains(&it.len()) || !small(&it[0], 1) || it[1].tag != 0x04 {
        return None;
    }
    if !(16..=72).contains(&it[1].body.len()) {
        return None;
    }
    match (it.get(2).map(|t| t.tag), it.get(3).map(|t| t.tag)) {
        (Some(0xa0), None) | (Some(0xa1), None) | (Some(0xa0), Some(0xa1)) => Some(Kind::Ec),
        _ => None,
    }
}

/// OpenSSL's DSA private key: SEQUENCE { version 0, p, q, g, y, x }.
fn dsa(it: &[Tlv<'_>]) -> Option<Kind> {
    if it.len() != 6 || !small(&it[0], 0) {
        return None;
    }
    let ints: Option<Vec<&[u8]>> = it[1..].iter().map(uint).collect();
    let ints = ints?;
    if ints[0].len() < 64 || ints.iter().any(|v| v.iter().all(|&b| b == 0)) {
        return None;
    }
    Some(Kind::Dsa)
}

/// PFX ::= SEQUENCE { version 3, authSafe ContentInfo, macData MacData OPTIONAL }   (RFC 7292), where the
/// ContentInfo is PKCS#7 data or signedData.
fn pkcs12(it: &[Tlv<'_>]) -> Option<Kind> {
    if !(2..=3).contains(&it.len()) || !small(&it[0], 3) || it[1].tag != 0x30 {
        return None;
    }
    if it.len() == 3 && it[2].tag != 0x30 {
        return None;
    }
    const DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
    const SIGNED: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
    let info = items(it[1].body)?;
    if info.len() != 2 || info[0].tag != 0x06 || !(info[0].body == DATA || info[0].body == SIGNED) {
        return None;
    }
    if info[1].tag != 0xa0 {
        return None;
    }
    Some(Kind::Pkcs12)
}

/// DER builders for tests.
#[cfg(test)]
pub mod build {
    pub fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let n = body.len();
        if n < 0x80 {
            out.push(n as u8);
        } else if n < 0x100 {
            out.extend_from_slice(&[0x81, n as u8]);
        } else if n < 0x10000 {
            out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
        } else {
            out.extend_from_slice(&[0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8]);
        }
        out.extend_from_slice(body);
        out
    }
    pub fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
        tlv(0x30, &parts.concat())
    }
    /// A positive INTEGER of n bytes with a set top bit (so it gets a sign byte), filled from seed.
    pub fn int(n: usize, seed: u8) -> Vec<u8> {
        let mut body = vec![0u8];
        body.extend((0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed) | 1));
        body[1] |= 0x80;
        tlv(0x02, &body)
    }
    pub fn small(v: u8) -> Vec<u8> {
        tlv(0x02, &[v])
    }
    pub fn oid(body: &[u8]) -> Vec<u8> {
        tlv(0x06, body)
    }
    pub const RSA_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    pub const EC_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    pub const P256_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

    pub fn rsa_pkcs1() -> Vec<u8> {
        let mut parts = vec![small(0), int(128, 1), tlv(0x02, &[1, 0, 1])];
        for s in 2..8 {
            parts.push(int(64, s));
        }
        seq(&parts)
    }
    pub fn pkcs8_rsa() -> Vec<u8> {
        seq(&[
            small(0),
            seq(&[oid(RSA_OID), vec![0x05, 0x00]]),
            tlv(0x04, &rsa_pkcs1()),
        ])
    }
    pub fn pkcs8_ed25519() -> Vec<u8> {
        seq(&[
            small(0),
            seq(&[oid(&[0x2b, 0x65, 0x70])]),
            tlv(0x04, &tlv(0x04, &[7u8; 32])),
        ])
    }
    pub fn sec1() -> Vec<u8> {
        seq(&[
            small(1),
            tlv(0x04, &[9u8; 32]),
            tlv(0xa0, &oid(P256_OID)),
            tlv(0xa1, &tlv(0x03, &[0u8; 66])),
        ])
    }
    pub fn dsa() -> Vec<u8> {
        seq(&[
            small(0),
            int(128, 3),
            int(20, 4),
            int(128, 5),
            int(128, 6),
            int(20, 7),
        ])
    }
    pub fn pkcs8_encrypted() -> Vec<u8> {
        let pbes2 = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
        seq(&[
            seq(&[
                oid(&pbes2),
                seq(&[seq(&[oid(&[
                    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c,
                ])])]),
            ]),
            tlv(0x04, &[5u8; 64]),
        ])
    }
    pub fn pkcs12() -> Vec<u8> {
        let data = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
        seq(&[
            small(3),
            seq(&[oid(&data), tlv(0xa0, &tlv(0x04, &[1u8; 40]))]),
            seq(&[seq(&[]), tlv(0x04, &[2u8; 8])]),
        ])
    }
    /// A certificate-shaped structure with an RSA public key: must not be taken for a private key.
    pub fn certificate() -> Vec<u8> {
        let spki = seq(&[
            seq(&[oid(RSA_OID), vec![0x05, 0x00]]),
            tlv(0x03, &seq(&[int(128, 9), tlv(0x02, &[1, 0, 1])])),
        ]);
        let tbs = seq(&[
            tlv(0xa0, &small(2)),
            int(16, 8),
            seq(&[oid(RSA_OID)]),
            seq(&[]),
            spki,
        ]);
        seq(&[
            tbs,
            seq(&[oid(RSA_OID), vec![0x05, 0x00]]),
            tlv(0x03, &[0u8; 129]),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::{recognise, Kind};

    #[test]
    fn recognises_each_shape() {
        let cases: Vec<(Vec<u8>, Kind)> = vec![
            (rsa_pkcs1(), Kind::Rsa),
            (pkcs8_rsa(), Kind::Pkcs8("RSA")),
            (pkcs8_ed25519(), Kind::Pkcs8("Ed25519")),
            (sec1(), Kind::Ec),
            (dsa(), Kind::Dsa),
            (pkcs8_encrypted(), Kind::Pkcs8Encrypted),
            (pkcs12(), Kind::Pkcs12),
        ];
        for (der, want) in cases {
            assert_eq!(recognise(&der), Some((want, der.len())), "{want:?}");
        }
    }

    #[test]
    fn refuses_look_alikes() {
        let mut bad: Vec<(&str, Vec<u8>)> = vec![
            ("certificate", certificate()),
            ("rsa public key", seq(&[int(128, 1), tlv(0x02, &[1, 0, 1])])),
            ("rsa with 8 items", {
                let mut parts = vec![small(0), int(128, 1)];
                for s in 2..8 {
                    parts.push(int(64, s));
                }
                seq(&parts)
            }),
            ("rsa short modulus", {
                let mut parts = vec![small(0), int(32, 1)];
                for s in 2..9 {
                    parts.push(int(16, s));
                }
                seq(&parts)
            }),
            (
                "pkcs8 unknown algorithm",
                seq(&[small(0), seq(&[oid(&[0x2a, 0x03])]), tlv(0x04, &[1u8; 32])]),
            ),
            (
                "pkcs8 version 2",
                seq(&[small(2), seq(&[oid(RSA_OID)]), tlv(0x04, &[1u8; 32])]),
            ),
            (
                "pkcs8 short key",
                seq(&[small(0), seq(&[oid(RSA_OID)]), tlv(0x04, &[1u8; 8])]),
            ),
            (
                "pkcs8 trailing item",
                seq(&[
                    small(0),
                    seq(&[oid(RSA_OID)]),
                    tlv(0x04, &[1u8; 32]),
                    small(0),
                ]),
            ),
            (
                "pkcs8 attributes after public key",
                seq(&[
                    small(1),
                    seq(&[oid(RSA_OID)]),
                    tlv(0x04, &[1u8; 32]),
                    tlv(0x81, &[0]),
                    tlv(0xa0, &[]),
                ]),
            ),
            ("sec1 bare", seq(&[small(1), tlv(0x04, &[9u8; 32])])),
            (
                "sec1 version 0",
                seq(&[small(0), tlv(0x04, &[9u8; 32]), tlv(0xa0, &oid(P256_OID))]),
            ),
            (
                "sec1 long key",
                seq(&[small(1), tlv(0x04, &[9u8; 80]), tlv(0xa0, &oid(P256_OID))]),
            ),
            (
                "encrypted unknown scheme",
                seq(&[seq(&[oid(RSA_OID), seq(&[])]), tlv(0x04, &[5u8; 64])]),
            ),
            (
                "pkcs12 version 2",
                seq(&[
                    small(2),
                    seq(&[
                        oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]),
                        tlv(0xa0, &[]),
                    ]),
                ]),
            ),
            ("empty", vec![]),
            ("not a sequence", tlv(0x31, &small(0))),
        ];
        // Non-minimal length (long form for a short body) and indefinite length.
        let mut long = rsa_pkcs1();
        long[1] = 0x83;
        bad.push(("bad length", long));
        bad.push(("indefinite", vec![0x30, 0x80, 0x02, 0x01, 0x00, 0x00, 0x00]));
        let mut neg = rsa_pkcs1();
        let at = neg
            .windows(3)
            .position(|w| w == [0x02, 0x81, 0x81])
            .unwrap();
        neg[at + 3] = 0x80; // drop the sign byte's meaning: a negative modulus
        bad.push(("negative modulus", neg));
        for (name, der) in bad {
            assert_eq!(recognise(&der), None, "{name}");
        }
    }

    /// Property: every proper prefix of a recognised key is not recognised (lengths are checked), and
    /// recognise never panics on noise.
    #[test]
    fn truncation_and_noise() {
        for der in [
            rsa_pkcs1(),
            pkcs8_rsa(),
            sec1(),
            dsa(),
            pkcs12(),
            pkcs8_encrypted(),
        ] {
            for n in 0..der.len() {
                assert_eq!(recognise(&der[..n]), None, "prefix {n}");
            }
        }
        let mut s = 7u64;
        let mut buf = vec![0u8; 4096];
        for round in 0..300 {
            for b in buf.iter_mut() {
                s = s
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (s >> 56) as u8;
            }
            // Bias towards the bytes the parser branches on.
            buf[0] = 0x30;
            buf[round % 64 + 1] = 0x02;
            for i in 0..buf.len() {
                let _ = recognise(&buf[i..]);
            }
        }
    }
}
