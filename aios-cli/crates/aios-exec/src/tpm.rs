//! The PCR policy key as a TPM sees it (code scanning alert #88). `aios tpm enroll` binds
//! the disk to the key's PCR 11 signatures, so the TPM loads the public key at every unlock:
//! [`PublicKey::from_pem`] reads what kind of key it is, and [`test_parms`] asks the TPM
//! (TPM2_TestParms) whether it can load such a key at all.

use crate::{CommandRunner, ExecError};
use std::fmt;
use std::path::Path;

/// A public key's algorithm and size, from its `SubjectPublicKeyInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// RSA: the modulus size in bits and the public exponent.
    Rsa { bits: usize, exponent: u64 },
    /// EC on a named curve, by the curve's OID in dotted form (P-384 is [`P384`]).
    Ec { curve: String },
    /// Any other algorithm (RSA-PSS, Ed25519, ...), by its OID in dotted form.
    Other { algorithm: String },
}

/// The OID of the NIST curve P-384 (secp384r1).
pub const P384: &str = "1.3.132.0.34";

/// The DER of the OID rsaEncryption (1.2.840.113549.1.1.1).
const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// The DER of the OID id-ecPublicKey (1.2.840.10045.2.1).
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OID: u8 = 0x06;
const SEQUENCE: u8 = 0x30;

impl PublicKey {
    /// The key in `text`, a PEM `PUBLIC KEY` block as `openssl pkey -pubout` writes it (the
    /// only form systemd-cryptenroll reads). `None` if there is no such block or it is not
    /// a well-formed key.
    pub fn from_pem(text: &str) -> Option<PublicKey> {
        const BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
        const END: &str = "-----END PUBLIC KEY-----";
        let start = text.find(BEGIN)? + BEGIN.len();
        let len = text[start..].find(END)?;
        PublicKey::from_der(&base64(&text[start..start + len])?)
    }

    /// The key in the DER `SubjectPublicKeyInfo` `der`, which nothing may follow.
    fn from_der(der: &[u8]) -> Option<PublicKey> {
        let (info, rest) = take(der, SEQUENCE)?;
        let (algorithm, info) = take(info, SEQUENCE)?;
        let (bits, info) = take(info, BIT_STRING)?;
        let (oid, parameters) = take(algorithm, OID)?;
        // A key is whole bytes: no unused bits at the end of the BIT STRING.
        let key = bits.strip_prefix(&[0])?;
        if !rest.is_empty() || !info.is_empty() {
            return None;
        }
        match oid {
            RSA_ENCRYPTION => {
                let (rsa, rest) = take(key, SEQUENCE)?;
                let (modulus, rsa) = take(rsa, INTEGER)?;
                let (exponent, rsa) = take(rsa, INTEGER)?;
                if !rest.is_empty() || !rsa.is_empty() {
                    return None;
                }
                Some(PublicKey::Rsa {
                    bits: bit_length(modulus),
                    exponent: small_integer(exponent)?,
                })
            }
            EC_PUBLIC_KEY => {
                // namedCurve; explicit curve parameters are not read.
                let (curve, rest) = take(parameters, OID)?;
                if !rest.is_empty() {
                    return None;
                }
                Some(PublicKey::Ec {
                    curve: dotted(curve)?,
                })
            }
            _ => Some(PublicKey::Other {
                algorithm: dotted(oid)?,
            }),
        }
    }
}

/// The DER element at the start of `input` if its tag is `tag` (a one-byte tag, as all the
/// universal ones here are): its contents, and what follows it.
fn take(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&found, input) = input.split_first()?;
    let (&first, input) = input.split_first()?;
    let (len, input) = if first < 0x80 {
        (usize::from(first), input)
    } else {
        // The long form: the length in the next (first & 0x7f) bytes, big-endian.
        let width = usize::from(first & 0x7f);
        if width == 0 || width > 4 || input.len() < width {
            return None;
        }
        let (len, input) = input.split_at(width);
        let len = len.iter().fold(0, |len, &b| len << 8 | usize::from(b));
        (len, input)
    };
    if found != tag || input.len() < len {
        return None;
    }
    Some(input.split_at(len))
}

/// The digits of the non-negative INTEGER whose contents are `integer`: without the
/// leading zero bytes (DER puts one before a top bit that is set).
fn digits(integer: &[u8]) -> &[u8] {
    let start = integer.iter().take_while(|&&b| b == 0).count();
    &integer[start..]
}

/// The size in bits of the non-negative INTEGER whose contents are `integer`.
fn bit_length(integer: &[u8]) -> usize {
    match digits(integer) {
        [] => 0,
        digits => digits.len() * 8 - digits[0].leading_zeros() as usize,
    }
}

/// The non-negative INTEGER whose contents are `integer`, if it fits in a u64.
fn small_integer(integer: &[u8]) -> Option<u64> {
    let digits = digits(integer);
    (digits.len() <= 8).then(|| digits.iter().fold(0, |n, &b| n << 8 | u64::from(b)))
}

/// The dotted form of the OID whose contents are `oid` (`1.3.132.0.34`).
fn dotted(oid: &[u8]) -> Option<String> {
    // The last byte must end an arc.
    if oid.last()? & 0x80 != 0 {
        return None;
    }
    let mut arcs: Vec<u64> = Vec::new();
    let mut arc: u64 = 0;
    for &b in oid {
        arc = arc.checked_mul(128)? | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            arcs.push(arc);
            arc = 0;
        }
    }
    // The first arc holds two: 40 * X + Y, X at most 2.
    let (&first, rest) = arcs.split_first()?;
    let (x, y) = match first {
        0..=39 => (0, first),
        40..=79 => (1, first - 40),
        _ => (2, first - 80),
    };
    let mut text = format!("{x}.{y}");
    for arc in rest {
        text.push_str(&format!(".{arc}"));
    }
    Some(text)
}

/// The bytes the base64 (RFC 4648 §4, `=` padded) `text` spells, ignoring whitespace (PEM
/// wraps it in lines). `None` if it is not base64.
fn base64(text: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let (mut bits, mut pending, mut symbols, mut padding) = (0u32, 0u32, 0usize, 0usize);
    for c in text.bytes().filter(|c| !c.is_ascii_whitespace()) {
        symbols += 1;
        let value = match c {
            b'=' => {
                padding += 1;
                continue;
            }
            // Data after padding.
            _ if padding > 0 => return None,
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        bits = bits << 6 | u32::from(value);
        pending += 6;
        if pending >= 8 {
            pending -= 8;
            bytes.push((bits >> pending) as u8);
            bits &= (1 << pending) - 1;
        }
    }
    (symbols.is_multiple_of(4) && padding <= 2).then_some(bytes)
}

/// The parameters of a key the TPM is asked to load (`TPMT_PUBLIC_PARMS`), for the two
/// kinds of PCR policy key aios accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TpmParms {
    /// RSA with a modulus of `key_bits` bits and the exponent 65537.
    Rsa { key_bits: u16 },
    /// EC on NIST P-384.
    EccP384,
}

impl fmt::Display for TpmParms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TpmParms::Rsa { key_bits } => write!(f, "RSA {key_bits}"),
            TpmParms::EccP384 => f.write_str("EC P-384"),
        }
    }
}

/// `TPM_ST_NO_SESSIONS`: a command without authorization sessions.
const TPM_ST_NO_SESSIONS: u16 = 0x8001;
/// `TPM_CC_TestParms`.
const TPM_CC_TEST_PARMS: u32 = 0x0000_018a;
const TPM_ALG_RSA: u16 = 0x0001;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ALG_ECC: u16 = 0x0023;
const TPM_ECC_NIST_P384: u16 = 0x0004;
/// A command's or response's header: tag (u16), size (u32), command or response code (u32).
const HEADER: usize = 10;

/// The TPM2_TestParms command asking whether the TPM can load a key with `parms`: the
/// header, then `TPMT_PUBLIC_PARMS` with no symmetric algorithm and no scheme, as systemd
/// describes the PCR public key when it loads it (an exponent of 0 is 65537). Big-endian,
/// as every TPM structure.
pub fn test_parms_command(parms: TpmParms) -> Vec<u8> {
    let mut body = Vec::new();
    match parms {
        TpmParms::Rsa { key_bits } => {
            for field in [TPM_ALG_RSA, TPM_ALG_NULL, TPM_ALG_NULL, key_bits] {
                body.extend(field.to_be_bytes());
            }
            body.extend(0u32.to_be_bytes());
        }
        TpmParms::EccP384 => {
            // The last field is the key derivation function: none.
            let fields = [
                TPM_ALG_ECC,
                TPM_ALG_NULL,
                TPM_ALG_NULL,
                TPM_ECC_NIST_P384,
                TPM_ALG_NULL,
            ];
            for field in fields {
                body.extend(field.to_be_bytes());
            }
        }
    }
    let mut command = Vec::with_capacity(HEADER + body.len());
    command.extend(TPM_ST_NO_SESSIONS.to_be_bytes());
    command.extend(((HEADER + body.len()) as u32).to_be_bytes());
    command.extend(TPM_CC_TEST_PARMS.to_be_bytes());
    command.extend(body);
    command
}

/// The response code of the TPM response `response`: 0 is success. `None` if it is not a
/// response: shorter than a header, or not the size its header says.
pub fn response_code(response: &[u8]) -> Option<u32> {
    let size = u32::from_be_bytes(response.get(2..6)?.try_into().ok()?);
    let code = u32::from_be_bytes(response.get(6..HEADER)?.try_into().ok()?);
    (usize::try_from(size).ok()? == response.len()).then_some(code)
}

/// Ask the TPM at `device` whether it can load a key with `parms` (TPM2_TestParms): its
/// response code, 0 when it can.
pub fn test_parms(
    runner: &dyn CommandRunner,
    device: &Path,
    parms: TpmParms,
) -> Result<u32, ExecError> {
    let response = runner.tpm_transmit(device, &test_parms_command(parms))?;
    response_code(&response).ok_or_else(|| {
        ExecError::io(
            device,
            format!("not a TPM response: {}", crate::sys::hex(&response)),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A DER element (short or two-byte long form, as the tests need).
    fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match contents.len() {
            len @ 0..=127 => out.push(len as u8),
            len @ 128..=255 => out.extend([0x81, len as u8]),
            len => out.extend([0x82, (len >> 8) as u8, len as u8]),
        }
        out.extend(contents);
        out
    }

    fn info(algorithm: &[u8], key: &[u8]) -> Vec<u8> {
        let bits = [&[0][..], key].concat();
        tlv(
            SEQUENCE,
            &[tlv(SEQUENCE, algorithm), tlv(BIT_STRING, &bits)].concat(),
        )
    }

    fn rsa(modulus: &[u8], exponent: &[u8]) -> Vec<u8> {
        let algorithm = [tlv(OID, RSA_ENCRYPTION), vec![0x05, 0x00]].concat();
        let key = tlv(
            SEQUENCE,
            &[tlv(INTEGER, modulus), tlv(INTEGER, exponent)].concat(),
        );
        info(&algorithm, &key)
    }

    #[test]
    fn rsa_size_and_exponent() {
        // A positive INTEGER with its top bit set gets a 0 byte in front.
        let modulus = [&[0][..], &[0xff; 384]].concat();
        assert_eq!(
            PublicKey::from_der(&rsa(&modulus, &[0x01, 0x00, 0x01])),
            Some(PublicKey::Rsa {
                bits: 3072,
                exponent: 65537
            })
        );
        // 3071 bits: the top byte is 0x7f.
        let modulus = [&[0x7f][..], &[0xff; 383]].concat();
        assert_eq!(
            PublicKey::from_der(&rsa(&modulus, &[0x03])),
            Some(PublicKey::Rsa {
                bits: 3071,
                exponent: 3
            })
        );
        // An exponent wider than 64 bits is not read.
        assert_eq!(PublicKey::from_der(&rsa(&modulus, &[0x01; 9])), None);
    }

    #[test]
    fn ec_curves_and_other_algorithms_by_oid() {
        let ec = |curve: &[u8]| {
            let algorithm = [tlv(OID, EC_PUBLIC_KEY), tlv(OID, curve)].concat();
            info(&algorithm, &[0x04; 97])
        };
        assert_eq!(
            PublicKey::from_der(&ec(&[0x2b, 0x81, 0x04, 0x00, 0x22])),
            Some(PublicKey::Ec {
                curve: P384.to_string()
            })
        );
        assert_eq!(
            PublicKey::from_der(&ec(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07])),
            Some(PublicKey::Ec {
                curve: "1.2.840.10045.3.1.7".to_string()
            })
        );
        // Ed25519 (1.3.101.112) has no parameters.
        assert_eq!(
            PublicKey::from_der(&info(&tlv(OID, &[0x2b, 0x65, 0x70]), &[0; 32])),
            Some(PublicKey::Other {
                algorithm: "1.3.101.112".to_string()
            })
        );
        // Explicit curve parameters (a SEQUENCE) are not read.
        let algorithm = [tlv(OID, EC_PUBLIC_KEY), tlv(SEQUENCE, &[])].concat();
        assert_eq!(PublicKey::from_der(&info(&algorithm, &[0x04; 97])), None);
    }

    #[test]
    fn malformed_der_is_not_a_key() {
        let good = rsa(&[0x80; 384], &[0x01, 0x00, 0x01]);
        assert!(PublicKey::from_der(&good).is_some());
        for cut in [0, 1, 2, 10, good.len() - 1] {
            assert_eq!(PublicKey::from_der(&good[..cut]), None, "cut at {cut}");
        }
        assert_eq!(PublicKey::from_der(&[&good[..], &[0]].concat()), None);
        // Unused bits at the end of the BIT STRING.
        let mut odd = good.clone();
        // Before the RSAPublicKey: its header (4), the modulus (4 + 384), the exponent (5).
        let at = odd.len() - (1 + 4 + (4 + 384) + 5);
        assert_eq!(odd[at..at + 2], [0, SEQUENCE]);
        odd[at] = 1;
        assert_eq!(PublicKey::from_der(&odd), None);
        // An unterminated OID arc.
        let algorithm = tlv(OID, &[0x2b, 0x81]);
        assert_eq!(PublicKey::from_der(&info(&algorithm, &[0])), None);
    }

    #[test]
    fn base64_as_pem_wraps_it() {
        assert_eq!(base64("TWFu").as_deref(), Some(&b"Man"[..]));
        assert_eq!(base64("TW\nE=").as_deref(), Some(&b"Ma"[..]));
        assert_eq!(base64(" TQ==\n").as_deref(), Some(&b"M"[..]));
        assert_eq!(base64("").as_deref(), Some(&b""[..]));
        assert_eq!(base64("TWF"), None, "not a multiple of 4");
        assert_eq!(base64("TQ=a"), None, "data after padding");
        assert_eq!(base64("TQ-_"), None, "the URL alphabet");
        assert_eq!(base64("T==="), None);
    }

    #[test]
    fn oids_in_dotted_form() {
        assert_eq!(dotted(RSA_ENCRYPTION).unwrap(), "1.2.840.113549.1.1.1");
        assert_eq!(dotted(EC_PUBLIC_KEY).unwrap(), "1.2.840.10045.2.1");
        assert_eq!(dotted(&[0x88, 0x37]).unwrap(), "2.999");
        assert_eq!(dotted(&[]), None);
        assert_eq!(dotted(&[0x2b, 0x81]), None, "an unterminated arc");
        let wide = [&[0xff; 11][..], &[0x7f]].concat();
        assert_eq!(dotted(&wide), None, "an arc wider than 64 bits");
    }

    #[test]
    fn test_parms_commands_byte_for_byte() {
        assert_eq!(
            test_parms_command(TpmParms::Rsa { key_bits: 3072 }),
            [
                0x80, 0x01, // TPM_ST_NO_SESSIONS
                0x00, 0x00, 0x00, 0x16, // 22 bytes
                0x00, 0x00, 0x01, 0x8a, // TPM_CC_TestParms
                0x00, 0x01, // TPM_ALG_RSA
                0x00, 0x10, // symmetric: TPM_ALG_NULL
                0x00, 0x10, // scheme: TPM_ALG_NULL
                0x0c, 0x00, // keyBits 3072
                0x00, 0x00, 0x00, 0x00, // exponent 0: 65537
            ]
        );
        assert_eq!(
            test_parms_command(TpmParms::EccP384),
            [
                0x80, 0x01, // TPM_ST_NO_SESSIONS
                0x00, 0x00, 0x00, 0x14, // 20 bytes
                0x00, 0x00, 0x01, 0x8a, // TPM_CC_TestParms
                0x00, 0x23, // TPM_ALG_ECC
                0x00, 0x10, // symmetric: TPM_ALG_NULL
                0x00, 0x10, // scheme: TPM_ALG_NULL
                0x00, 0x04, // curveID: TPM_ECC_NIST_P384
                0x00, 0x10, // kdf: TPM_ALG_NULL
            ]
        );
    }

    #[test]
    fn response_codes() {
        let ok = [0x80, 0x01, 0, 0, 0, 0x0a, 0, 0, 0, 0];
        assert_eq!(response_code(&ok), Some(0));
        // TPM_RC_VALUE for parameter 1 (keyBits not supported).
        let value = [0x80, 0x01, 0, 0, 0, 0x0a, 0, 0, 0x02, 0xc4];
        assert_eq!(response_code(&value), Some(0x2c4));
        assert_eq!(response_code(&ok[..9]), None, "shorter than a header");
        assert_eq!(
            response_code(&[&ok[..], &[0]].concat()),
            None,
            "longer than its size"
        );
        assert_eq!(response_code(&[]), None);
    }

    #[test]
    fn parms_read_as_key_types() {
        assert_eq!(TpmParms::Rsa { key_bits: 3072 }.to_string(), "RSA 3072");
        assert_eq!(TpmParms::EccP384.to_string(), "EC P-384");
    }
}
