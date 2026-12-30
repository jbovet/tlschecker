//! Which certificates a CRL can answer for (RFC 5280 §5.2 and §6.3.3).
//!
//! A CA may split its CRL into parts, publish one for each kind of certificate,
//! or publish only what changed since another. All of them are signed with the
//! same key, so a valid signature does not mean that a certificate missing from
//! a CRL is not revoked: whoever can alter the plain-HTTP download can serve a
//! part that never lists it (#261). OpenSSL knows these rules, but applies them
//! only inside `X509_verify_cert`, not when a CRL is looked up directly.

use crate::certext;
use crate::der::{find_extension_value, read_tlv};
use foreign_types::ForeignTypeRef;
use openssl::nid::Nid;
use openssl::x509::{X509CrlRef, X509Name, X509Ref};
use std::os::raw::c_int;

/// `cRLDistributionPoints` (2.5.29.31).
const CRL_DISTRIBUTION_POINTS_OID: [u8; 3] = [0x55, 0x1d, 0x1f];

/// What a CRL says about the certificates it covers, read once when it is
/// parsed because it takes a look at every entry.
pub(crate) struct CrlScope {
    /// Why nothing in the CRL may be used, not even an entry that lists the
    /// certificate.
    unusable: Option<&'static str>,
    /// Why the CRL is not the whole answer for any certificate.
    partial: Option<&'static str>,
    only_ca: bool,
    only_end_entity: bool,
    /// The names of the distribution point the CRL was made for, when it says.
    names: Option<PointName>,
}

/// A `DistributionPointName`, with at most [`MAX_NAMES`] of its names: real
/// ones have one or two, and each certificate and CRL brings its own, so a
/// hostile host could otherwise have every one compared with every other.
enum PointName {
    Full(Vec<Name>),
    /// `nameRelativeToCRLIssuer`, compared as encoded.
    Relative(Vec<u8>),
}

/// A `GeneralName`. A directory name is parsed once, because the same name
/// has several encodings.
enum Name {
    Directory(X509Name),
    Other(u8, Vec<u8>),
}

/// The most names read from one `DistributionPointName`, and the most
/// distribution points read from a certificate. What is left out can only
/// make a CRL not cover the certificate.
const MAX_NAMES: usize = 16;

impl PointName {
    /// Reads a `DistributionPointName` given as tag and content.
    fn read(tag: u8, content: &[u8]) -> Option<PointName> {
        match tag {
            0xa0 => Some(PointName::Full(
                elements(content)
                    .take(MAX_NAMES)
                    .map(|(tag, value)| match tag {
                        DIRECTORY_NAME => X509Name::from_der(value)
                            .map(Name::Directory)
                            .unwrap_or_else(|_| Name::Other(tag, value.to_vec())),
                        _ => Name::Other(tag, value.to_vec()),
                    })
                    .collect(),
            )),
            0xa1 => Some(PointName::Relative(content.to_vec())),
            _ => None,
        }
    }

    fn shares_a_name_with(&self, other: &PointName) -> bool {
        match (self, other) {
            (PointName::Full(a), PointName::Full(b)) => {
                a.iter().any(|a| b.iter().any(|b| same_name(a, b)))
            }
            (PointName::Relative(a), PointName::Relative(b)) => a == b,
            _ => false,
        }
    }
}

/// `directoryName`, a `GeneralName` with several encodings for the same name.
const DIRECTORY_NAME: u8 = 0xa4;
/// `uniformResourceIdentifier`.
const URI: u8 = 0x86;

fn same_name(a: &Name, b: &Name) -> bool {
    match (a, b) {
        (Name::Directory(a), Name::Directory(b)) => a.try_cmp(b).is_ok_and(|order| order.is_eq()),
        (Name::Other(tag, a), Name::Other(other_tag, b)) => tag == other_tag && a == b,
        _ => false,
    }
}

impl CrlScope {
    pub(crate) fn of(crl: &X509CrlRef) -> CrlScope {
        let mut scope = CrlScope {
            unusable: None,
            partial: None,
            only_ca: false,
            only_end_entity: false,
            names: None,
        };
        let mut seen_idp = false;
        for extension in extensions(crl) {
            match extension.nid {
                Nid::ISSUING_DISTRIBUTION_POINT => {
                    if seen_idp || scope.read_idp(extension.value).is_none() {
                        scope.unusable = Some("CRL does not say clearly what it covers");
                    }
                    seen_idp = true;
                }
                Nid::DELTA_CRL => {
                    scope.partial = Some("CRL lists only the changes since another CRL");
                }
                // Informative: they do not change what the CRL covers.
                Nid::AUTHORITY_KEY_IDENTIFIER | Nid::CRL_NUMBER => {}
                _ if extension.critical => scope.unusable = Some(UNKNOWN_CRITICAL),
                _ => {}
            }
        }
        if has_unknown_critical_entry_extension(crl) {
            scope.unusable = Some(UNKNOWN_CRITICAL);
        }
        scope
    }

    /// Whether what the CRL lists may be used at all.
    pub(crate) fn usable(&self) -> Result<(), &'static str> {
        self.unusable.map_or(Ok(()), Err)
    }

    /// Whether `cert` missing from the CRL, downloaded from `url`, means that
    /// it is not revoked.
    pub(crate) fn covers(&self, cert: &X509Ref, url: &str) -> Result<(), &'static str> {
        self.usable()?;
        if let Some(reason) = self.partial {
            return Err(reason);
        }
        let is_ca = certext::usage(cert).is_ca;
        if self.only_ca && !is_ca {
            return Err("CRL covers only CA certificates");
        }
        if self.only_end_entity && is_ca {
            return Err("CRL covers only certificates that are not a CA");
        }
        // The distribution points the CRL came from (RFC 5280 §6.3.3). One that
        // has only some reasons, or names another issuer of its CRLs, is not
        // the whole answer either.
        let der = cert.to_der().unwrap_or_default();
        let mut limited = false;
        for point in distribution_points(&der).filter(|point| point.has_uri(url)) {
            if point.limited {
                limited = true;
            } else if self.names.as_ref().is_none_or(|names| {
                point
                    .name
                    .as_ref()
                    .is_some_and(|name| name.shares_a_name_with(names))
            }) {
                return Ok(());
            }
        }
        Err(if limited {
            "the certificate's distribution point covers only some revocation reasons, or names another issuer of its CRLs"
        } else {
            "CRL does not cover this certificate: it is for another distribution point"
        })
    }

    /// Reads an `IssuingDistributionPoint`; `None` when it is malformed.
    fn read_idp(&mut self, value: &[u8]) -> Option<()> {
        let (0x30, mut fields, []) = read_tlv(value)? else {
            return None;
        };
        while !fields.is_empty() {
            let (tag, content, rest) = read_tlv(fields)?;
            fields = rest;
            let is_true = matches!(content, [value] if *value != 0);
            match tag {
                0xa0 => {
                    let (tag, name, []) = read_tlv(content)? else {
                        return None;
                    };
                    self.names = Some(PointName::read(tag, name)?);
                }
                0x81 => self.only_end_entity = is_true,
                0x82 => self.only_ca = is_true,
                0x83 => self.partial = Some("CRL covers only some revocation reasons"),
                0x84 if is_true => self.partial = Some("CRL is for certificates of other issuers"),
                // Attribute certificates have serial numbers of their own, so
                // an entry in such a CRL is not about this certificate.
                0x85 if is_true => {
                    self.unusable = Some("CRL covers only attribute certificates");
                }
                0x84 | 0x85 => {}
                _ => return None,
            }
        }
        Some(())
    }
}

const UNKNOWN_CRITICAL: &str = "CRL has a critical extension that is not supported";

/// One of a certificate's distribution points.
struct Point {
    name: Option<PointName>,
    /// It has `reasons` or `cRLIssuer`.
    limited: bool,
}

impl Point {
    fn has_uri(&self, url: &str) -> bool {
        matches!(&self.name, Some(PointName::Full(names))
            if names.iter().any(|name| matches!(name, Name::Other(URI, uri) if uri == url.as_bytes())))
    }
}

/// The certificate's first [`MAX_NAMES`] distribution points.
fn distribution_points(cert_der: &[u8]) -> impl Iterator<Item = Point> + '_ {
    let points = find_extension_value(cert_der, &CRL_DISTRIBUTION_POINTS_OID)
        .and_then(read_tlv)
        .map_or(&[][..], |(_, points, _)| points);
    elements(points).take(MAX_NAMES).map(|(_, point)| {
        let mut name = None;
        let mut limited = false;
        for (tag, content) in elements(point) {
            match tag {
                0xa0 => {
                    name = read_tlv(content).and_then(|(tag, name, _)| PointName::read(tag, name))
                }
                _ => limited = true,
            }
        }
        Point { name, limited }
    })
}

/// The elements of a DER sequence, as tag and content, up to the first
/// malformed one.
fn elements(mut content: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    std::iter::from_fn(move || {
        let (tag, value, rest) = read_tlv(content)?;
        content = rest;
        Some((tag, value))
    })
}

struct CrlExtension<'a> {
    nid: Nid,
    critical: bool,
    value: &'a [u8],
}

/// The extensions of the CRL itself. They are read through OpenSSL and not from
/// the download, so that both always agree on what the CRL says.
fn extensions(crl: &X509CrlRef) -> impl Iterator<Item = CrlExtension<'_>> {
    let crl = crl.as_ptr();
    // SAFETY: `crl` is alive for as long as the iterator, and the count and
    // each extension are only read. An extension at an index below the count
    // is never NULL, and neither are its object and its value, which belong to
    // the CRL.
    unsafe {
        (0..openssl_sys::X509_CRL_get_ext_count(crl)).map(move |index| {
            let extension = openssl_sys::X509_CRL_get_ext(crl, index);
            let value = openssl_sys::X509_EXTENSION_get_data(extension).cast();
            let length = openssl_sys::ASN1_STRING_length(value);
            CrlExtension {
                nid: nid_of(extension),
                critical: openssl_sys::X509_EXTENSION_get_critical(extension) != 0,
                value: match usize::try_from(length) {
                    Ok(length) if length > 0 => std::slice::from_raw_parts(
                        openssl_sys::ASN1_STRING_get0_data(value),
                        length,
                    ),
                    _ => &[],
                },
            }
        })
    }
}

/// Whether an entry has a critical extension that could change what it means.
fn has_unknown_critical_entry_extension(crl: &X509CrlRef) -> bool {
    const KNOWN: [Nid; 3] = [
        Nid::CERTIFICATE_ISSUER,
        Nid::CRL_REASON,
        Nid::INVALIDITY_DATE,
    ];
    let Some(entries) = crl.get_revoked() else {
        return false;
    };
    entries.iter().any(|entry| {
        let entry = entry.as_ptr();
        let mut last: c_int = -1;
        // SAFETY: `entry` belongs to the borrowed CRL and is only read; an
        // index returned by the search is that of an existing extension.
        unsafe {
            loop {
                last = openssl_sys::X509_REVOKED_get_ext_by_critical(entry, 1, last);
                if last < 0 {
                    return false;
                }
                if !KNOWN.contains(&nid_of(openssl_sys::X509_REVOKED_get_ext(entry, last))) {
                    return true;
                }
            }
        }
    })
}

/// # Safety
///
/// `extension` must point to a live extension.
unsafe fn nid_of(extension: *mut openssl_sys::X509_EXTENSION) -> Nid {
    let object = openssl_sys::X509_EXTENSION_get_object(extension);
    Nid::from_raw(openssl_sys::OBJ_obj2nid(object))
}
