//! Bounds the memory CRLs can take (#263).
//!
//! A CRL's URL comes from the certificate under inspection, so its content is
//! as untrusted as the server. OpenSSL parses one into a tree of small
//! allocations: 5 to 8 times the encoded size for a real CRL, and over 40
//! times for one built to grow. A limit on the size of a download is therefore
//! no limit on memory, least of all with several workers parsing at once.
//!
//! So the size of the tree is estimated before parsing ([`parsed_size`]) and
//! set aside from an [`Allowance`] that all workers share.

use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use crate::der::read_tlv;

/// A number of bytes shared by every thread, handed out in [`Share`]s.
pub(crate) struct Allowance {
    total: usize,
    used: Mutex<usize>,
    given_back: Condvar,
}

/// Bytes set aside from an [`Allowance`], given back on drop.
pub(crate) struct Share {
    allowance: Arc<Allowance>,
    bytes: usize,
}

impl Allowance {
    pub(crate) fn new(total: usize) -> Arc<Self> {
        Arc::new(Allowance {
            total,
            used: Mutex::default(),
            given_back: Condvar::new(),
        })
    }

    pub(crate) fn total(&self) -> usize {
        self.total
    }

    /// Sets `bytes` aside, waiting up to `wait` for others to give theirs
    /// back. `None` if there is still not enough left.
    pub(crate) fn take(self: &Arc<Self>, bytes: usize, wait: Duration) -> Option<Share> {
        let lacking = |used: &mut usize| self.total - *used < bytes;
        let used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        let (mut used, _) = self
            .given_back
            .wait_timeout_while(used, wait, lacking)
            .unwrap_or_else(PoisonError::into_inner);
        if lacking(&mut used) {
            return None;
        }
        *used += bytes;
        Some(Share {
            allowance: Arc::clone(self),
            bytes,
        })
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        *self
            .allowance
            .used
            .lock()
            .unwrap_or_else(PoisonError::into_inner) -= self.bytes;
        self.allowance.given_back.notify_all();
    }
}

// What OpenSSL allocates for the parts of a CRL, rounded up to what 64-bit
// allocators hand out.

/// A revoked certificate: the entry, its serial number and date, and its slot
/// in the list.
const ENTRY: usize = 200;

/// Its list of extensions, even an empty one.
const EXTENSIONS: usize = 120;

/// An extension, without its value.
const EXTENSION: usize = 100;

/// The identifier of an extension that OpenSSL has no constant for.
const UNKNOWN_IDENTIFIER: usize = 100;

/// Each element (tag, length and value) of a structure that OpenSSL decodes.
const ELEMENT: usize = 150;

/// Each byte outside the entries. That part is small in a real CRL, so this
/// is the worst case: names two to four bytes long, all of them empty.
const PER_BYTE: usize = 100;

/// Estimates the memory a DER-encoded CRL takes once parsed, erring on the
/// high side. `None` when `der` does not have the structure of a CRL.
pub(crate) fn parsed_size(der: &[u8]) -> Option<usize> {
    let sequence = |buf| read_tlv(buf).filter(|(tag, _, _)| *tag == 0x30);

    // CertificateList ::= SEQUENCE { tbsCertList, algorithm, signature }
    let (_, crl, _) = sequence(der)?;
    let (_, mut fields, _) = sequence(crl)?;
    // tbsCertList ::= SEQUENCE { version?, algorithm, issuer, thisUpdate,
    // nextUpdate?, revokedCertificates?, [0] extensions? }: the revoked
    // certificates are the one SEQUENCE after a time.
    let mut entries: &[u8] = &[];
    let mut after_time = false;
    while !fields.is_empty() {
        let (tag, content, rest) = read_tlv(fields)?;
        if tag == 0x30 && after_time {
            entries = content;
            break;
        }
        after_time |= matches!(tag, 0x17 | 0x18);
        fields = rest;
    }

    // OpenSSL also keeps the encoding, and makes another to check the
    // signature.
    let mut size = 2 * der.len() + (der.len() - entries.len()) * PER_BYTE;
    while !entries.is_empty() {
        // SEQUENCE { serialNumber, revocationDate, extensions? }
        let (_, entry, rest) = sequence(entries)?;
        let (_, serial, entry) = read_tlv(entry)?;
        let (_, date, entry) = read_tlv(entry)?;
        // ENTRY has room for the longest ones RFC 5280 allows: 20 and 15.
        size += ENTRY + (serial.len() + date.len()).saturating_sub(35);
        if !entry.is_empty() {
            size += EXTENSIONS;
            let (_, mut extensions, _) = sequence(entry)?;
            while !extensions.is_empty() {
                let (_, extension, rest) = sequence(extensions)?;
                size += EXTENSION + extension.len();
                size += match extension {
                    // reasonCode and invalidityDate, usual in real CRLs.
                    [6, 3, 0x55, 0x1d, 0x15 | 0x18, ..] => 0,
                    // certificateIssuer, which is decoded: names, kept in
                    // more than one form.
                    [6, 3, 0x55, 0x1d, 0x1d, value @ ..] => {
                        elements(value) * ELEMENT + 3 * value.len()
                    }
                    _ => UNKNOWN_IDENTIFIER,
                };
                extensions = rest;
            }
        }
        entries = rest;
    }
    Some(size)
}

/// How many elements `der` has at any depth, at most. Not recursive, so that
/// no nesting is too deep.
fn elements(mut der: &[u8]) -> usize {
    let mut count = 0;
    while !der.is_empty() {
        // OpenSSL accepts more than DER, such as indefinite lengths. What
        // `read_tlv` does not read (it takes tags for one byte long) could
        // hold as many elements as fit.
        let Some((tag, content, rest)) = read_tlv(der).filter(|(tag, _, _)| tag & 0x1f != 0x1f)
        else {
            return count + der.len().div_ceil(2);
        };
        count += 1;
        // Constructed elements hold others, and so does the OCTET STRING of
        // an extension.
        let holds_others = tag & 0x20 != 0 || (tag == 4 && count <= 2);
        der = match holds_others {
            true => &der[der.len() - rest.len() - content.len()..],
            false => rest,
        };
    }
    count
}

/// The DER inside a PEM-encoded CRL, decoded in place so that it takes no
/// memory beyond the download's.
pub(crate) fn crl_from_pem(mut pem: Vec<u8>) -> Option<Vec<u8>> {
    let find = |text: &[u8], line: &[u8]| text.windows(line.len()).position(|w| w == line);
    let begin = b"-----BEGIN X509 CRL-----";
    let start = find(&pem, begin)? + begin.len();
    let end = start + find(&pem[start..], b"-----END X509 CRL-----")?;
    pem.truncate(end);
    pem.drain(..start);
    pem.retain(|byte| !byte.is_ascii_whitespace());

    let mut decoded = 0;
    // A multiple of 4 characters, which are 3 bytes.
    for start in (0..pem.len()).step_by(4096) {
        let end = pem.len().min(start + 4096);
        let text = std::str::from_utf8(&pem[start..end]).ok()?;
        let der = openssl::base64::decode_block(text).ok()?;
        pem[decoded..decoded + der.len()].copy_from_slice(&der);
        decoded += der.len();
    }
    pem.truncate(decoded);
    Some(pem)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::time::Instant;

    pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut der = vec![tag];
        let length = content.len().to_be_bytes();
        let length = &length[length.iter().take_while(|b| **b == 0).count()..];
        match content.len() {
            n if n < 0x80 => der.push(n as u8),
            _ => {
                der.push(0x80 | length.len() as u8);
                der.extend(length);
            }
        }
        der.extend(content);
        der
    }

    /// An entry extension: `id` is the last byte of its OID, 2.5.29.`id`.
    pub(crate) fn extension(id: u8, value: &[u8]) -> Vec<u8> {
        tlv(
            0x30,
            &[&[6, 3, 0x55, 0x1d, id], &tlv(4, value)[..]].concat(),
        )
    }

    /// A CRL (with an empty signature) of `count` revoked certificates, each
    /// with `extensions`.
    pub(crate) fn crl_der(count: usize, extensions: &[u8]) -> Vec<u8> {
        let mut entry = [tlv(2, &[0x55; 16]), tlv(0x17, b"260101000000Z")].concat();
        if !extensions.is_empty() {
            entry.extend(tlv(0x30, extensions));
        }
        with_entries(&tlv(0x30, &entry).repeat(count))
    }

    /// The same, given its encoded entries.
    pub(crate) fn with_entries(entries: &[u8]) -> Vec<u8> {
        let algorithm = [
            &[0x30, 13, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7][..],
            &[13, 1, 1, 11, 5, 0],
        ];
        let algorithm = algorithm.concat();
        let time = tlv(0x17, b"260101000000Z");
        let entries = tlv(0x30, entries);
        let fields = [
            &[2, 1, 1],
            &algorithm[..],
            &[0x30, 0],
            &time,
            &time,
            &entries,
        ];
        let tbs = tlv(0x30, &fields.concat());
        tlv(0x30, &[&tbs[..], &algorithm, &[3, 2, 0, 0]].concat())
    }

    #[test]
    fn test_parsed_size_follows_the_entries_and_their_extensions() {
        let size = |count, extensions: &[u8]| {
            let der = crl_der(count, extensions);
            assert!(openssl::x509::X509Crl::from_der(&der).is_ok());
            parsed_size(&der).unwrap() - 2 * der.len()
        };
        let fixed = size(0, &[]);
        assert!(fixed < 10_000, "{fixed}");
        let reason = extension(0x15, &[10, 1, 4]);
        let per_entry = |extensions: &[u8]| (size(1000, extensions) - fixed) / 1000;
        assert_eq!(per_entry(&[]), ENTRY);
        assert_eq!(per_entry(&reason), ENTRY + EXTENSIONS + EXTENSION + 10);
        // An empty list of extensions still takes memory.
        let mut entry = tlv(2, &[1]);
        entry.extend(tlv(0x17, b"260101000000Z"));
        entry.extend([0x30, 0]);
        let empty_lists = with_entries(&tlv(0x30, &entry).repeat(1000));
        assert!(openssl::x509::X509Crl::from_der(&empty_lists).is_ok());
        assert!(parsed_size(&empty_lists).unwrap() > 1000 * (ENTRY + EXTENSIONS));
        // certificateIssuer with 50 empty names: small to send, large to hold.
        let names = extension(0x1d, &tlv(0x30, &[0x82, 0].repeat(50)));
        assert!(per_entry(&names) > 50 * ELEMENT);
        // Nor does it help to encode them in ways only OpenSSL reads.
        let list = [0x82, 0].repeat(50);
        let hidden = [&[0x30, 0x80][..], &list, &[0, 0]].concat();
        assert!(per_entry(&extension(0x1d, &hidden)) > 50 * ELEMENT);
        let long_tag = tlv(0xa0, &[6, 1, 0x29, 0xa0, 4, 0x1f, 0x82, 0, 0x60]);
        let hidden = tlv(0x30, &[&long_tag[..], &list].concat());
        assert!(per_entry(&extension(0x1d, &hidden)) > 50 * ELEMENT);
        // One with an ordinary name of 150 bytes, on every entry of an
        // indirect CRL, is not mistaken for it.
        let part = |id: u8, text: &[u8]| {
            let pair = [&[6, 3, 0x55, 4, id], &tlv(0x0c, text)[..]].concat();
            tlv(0x31, &tlv(0x30, &pair))
        };
        let name = [part(6, b"CL"), part(10, &[b'a'; 60]), part(3, &[b'b'; 60])].concat();
        let issuer = extension(0x1d, &tlv(0x30, &tlv(0xa4, &tlv(0x30, &name))));
        assert!(per_entry(&issuer) < 4_000, "{}", per_entry(&issuer));
    }

    #[test]
    fn test_parsed_size_counts_a_long_serial_number() {
        let short = crl_der(1, &[]);
        let entry = [tlv(2, &[0x55; 50_000]), tlv(0x17, b"260101000000Z")];
        let long = with_entries(&tlv(0x30, &entry.concat()));
        // Kept twice encoded, and once as a number.
        let grown = parsed_size(&long).unwrap() - parsed_size(&short).unwrap();
        assert!(grown > 145_000, "{grown}");
    }

    #[test]
    fn test_parsed_size_rejects_what_is_not_a_crl() {
        let der = crl_der(3, &extension(0x15, &[10, 1, 4]));
        assert_eq!(parsed_size(b""), None);
        assert_eq!(parsed_size(b"<html>not found</html>"), None);
        for end in 0..der.len() {
            assert_eq!(parsed_size(&der[..end]), None, "cut at {end}");
        }
    }

    #[test]
    fn test_crl_from_pem_matches_openssl() {
        // The larger ones are decoded in several steps.
        for count in [0, 1, 2, 3, 2000, 2001, 2002] {
            let der = crl_der(count, &[]);
            let crl = openssl::x509::X509Crl::from_der(&der).unwrap();
            assert!(crl_from_pem(crl.to_pem().unwrap()) == Some(der), "{count}");
        }
        for bad in ["", "AAAA", "-----BEGIN X509 CRL-----\nAAAA"] {
            assert_eq!(crl_from_pem(bad.into()), None, "{bad}");
        }
        let bad = "-----BEGIN X509 CRL-----\nA*A\n-----END X509 CRL-----";
        assert_eq!(crl_from_pem(bad.into()), None);
    }

    #[test]
    fn test_allowance_is_shared_and_given_back() {
        let allowance = Allowance::new(100);
        let first = allowance.take(60, Duration::ZERO).unwrap();
        assert!(allowance.take(41, Duration::ZERO).is_none());
        let second = allowance.take(40, Duration::ZERO).unwrap();

        // Waits for a share to be given back, and only as long as allowed.
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(100));
                drop(first);
            });
            assert!(allowance.take(60, Duration::from_secs(10)).is_some());
        });
        let start = Instant::now();
        assert!(allowance.take(61, Duration::from_millis(100)).is_none());
        assert!(start.elapsed() >= Duration::from_millis(100));
        drop(second);
        assert!(allowance.take(100, Duration::ZERO).is_some());
        assert!(allowance.take(101, Duration::ZERO).is_none());
    }
}
