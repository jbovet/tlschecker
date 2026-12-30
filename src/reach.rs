//! Which addresses a certificate's OCSP and CRL URLs may lead to (#260, #262).
//!
//! The server under inspection chooses those URLs, and a self-signed
//! certificate is enough to have them requested. Without a limit, any checked
//! host could send requests from the machine running the check to services
//! that only it can reach: on its loopback interface, in its network, or a
//! cloud provider's metadata service.
//!
//! Private CAs do serve their CRLs from internal addresses, though. So a
//! certificate may lead as far as the host that presented it: see [`Reach`].

use std::collections::HashSet;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::{Arc, Mutex, PoisonError};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{redirect, Url};

/// How far the OCSP and CRL URLs of a certificate may lead. Each value
/// includes the ones before it.
///
/// Link-local addresses, where cloud providers serve instance metadata and
/// credentials, are never reached, nor are the few such services at other
/// addresses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reach {
    /// Public addresses only.
    #[default]
    Public,
    /// Also the ranges that are neither public nor private: `100.64.0.0/10`,
    /// `198.18.0.0/15` and `fc00::/8`. Hosts inside VPNs and cloud networks
    /// have such addresses, but some VPN and proxy clients also use them as
    /// stand-ins for those of public hosts.
    Shared,
    /// Also private networks (such as `10.0.0.0/8` and `fd00::/8`), and the
    /// addresses of this machine.
    Internal,
    /// Also loopback addresses.
    Loopback,
}

/// Metadata services that are not in a range refused as a whole: Google Cloud,
/// Oracle Cloud, Scaleway and Akamai over IPv6, Alibaba Cloud and Azure.
const METADATA: [IpAddr; 6] = [
    IpAddr::V6(Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0xc1, 0, 0, 0, 0, 0xa9fe, 0xa9fe)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0x42, 0, 0, 0, 0, 0, 0x42)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0xa9fe, 0xa9fe, 0, 0, 0, 0, 1)),
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
    IpAddr::V4(Ipv4Addr::new(168, 63, 129, 16)),
];

impl Reach {
    /// How far the certificate presented by a host at `ip` may lead.
    pub fn of_host(ip: IpAddr) -> Self {
        match ip {
            // NAT64, where a public host has such an address as well, and
            // which one it stands for is not certain.
            IpAddr::V6(v6) if matches!(v6.segments(), [0x64, 0xff9b, 1, ..]) => Reach::Public,
            // A host at an address nothing may lead to is at least not public.
            _ => Reach::needed_for(ip).unwrap_or(Reach::Internal),
        }
    }

    /// The reach it takes to connect to `ip`; `None` if nothing may.
    fn needed_for(ip: IpAddr) -> Option<Self> {
        Reach::needed_given(ip, is_own_address)
    }

    fn needed_given(ip: IpAddr, is_own_address: fn(IpAddr) -> bool) -> Option<Self> {
        let ip = match ip {
            IpAddr::V6(v6) => embedded_ipv4(v6).map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        if METADATA.contains(&ip) || ip.is_multicast() {
            return None;
        }
        let needed = match ip {
            IpAddr::V4(v4) => match v4.octets() {
                // 0.0.0.0 connects to this machine.
                [0 | 127, ..] => Reach::Loopback,
                // 192.0.0.0/24 is for protocols. Oracle Cloud has a metadata
                // service there, and IPv6-only machines their own address.
                [169, 254, ..] | [192, 0, 0, _] | [240..=255, ..] => return None,
                // Carrier-grade NAT, and the range for benchmarks.
                [100, 64..=127, ..] | [198, 18 | 19, ..] => Reach::Shared,
                _ if v4.is_private() => Reach::Internal,
                _ => Reach::Public,
            },
            IpAddr::V6(v6) => match v6.segments() {
                _ if v6.is_loopback() || v6.is_unspecified() => Reach::Loopback,
                // Link-local, the services of AWS (metadata, credentials),
                // and NAT64 where the IPv4 address cannot be told.
                [0xfe80..=0xfebf, ..] | [0xfd00, 0xec2, ..] | [0x64, 0xff9b, 1, ..] => return None,
                // The half of the unique local range that is not in use yet.
                [0xfc00..=0xfcff, ..] => Reach::Shared,
                // Unique local, and the site-local range it replaced.
                [0xfd00..=0xfdff | 0xfec0..=0xfeff, ..] => Reach::Internal,
                _ => Reach::Public,
            },
        };
        // A firewall may hide services at the public address of this machine
        // from everyone but the machine itself.
        Some(match needed {
            Reach::Public | Reach::Shared if is_own_address(ip) => Reach::Internal,
            needed => needed,
        })
    }

    fn check(self, ip: IpAddr) -> Result<(), String> {
        match Reach::needed_for(ip) {
            Some(needed) if needed <= self => Ok(()),
            Some(Reach::Loopback) => Err(format!(
                "{ip} is this machine, where the checked host is not"
            )),
            Some(_) => Err(format!(
                "{ip} is an internal address or one of this machine, and the host \
                 was not checked at a private address (see --allow-internal-urls)"
            )),
            None => Err(format!("{ip} is a link-local or reserved address")),
        }
    }

    /// Checks a URL whose host is an address. One with a name is checked once
    /// the name is resolved.
    fn check_url(self, url: &Url) -> Result<(), String> {
        match url.host() {
            Some(url::Host::Ipv4(ip)) => self.check(ip.into()),
            Some(url::Host::Ipv6(ip)) => self.check(ip.into()),
            _ => Ok(()),
        }
    }

    /// An HTTP client for requesting `url`, which connects only to addresses
    /// within reach, for `url` as for every redirect.
    ///
    /// With a proxy, the proxy resolves the names, so only it can refuse the
    /// addresses they lead to.
    pub(crate) fn client(self, url: &str) -> Result<reqwest::Client, String> {
        let url = Url::parse(url).map_err(|e| format!("not a valid URL: {e}"))?;
        self.check_url(&url)?;
        let resolver = Arc::new(Resolver {
            reach: self,
            hosts: Mutex::new(HashSet::from([host_key(url.host_str().unwrap_or(""))])),
        });
        let redirected = Arc::clone(&resolver);
        reqwest::Client::builder()
            // HTTP/2 connections buffer more than `fetch::FREE_BYTES`, which
            // nothing would count.
            .http1_only()
            .dns_resolver(resolver)
            .redirect(redirect::Policy::custom(move |attempt| {
                if let Err(reason) = self.check_url(attempt.url()) {
                    let refused = format!("redirected to {}: {reason}", attempt.url());
                    return attempt.error(refused);
                }
                redirected.expect(attempt.url());
                redirect::Policy::default().redirect(attempt)
            }))
            .build()
            .map_err(|e| format!("could not set up the request: {}", crate::error_chain(&e)))
    }
}

/// Whether `ip` is assigned to this machine, or that cannot be told. Nothing is
/// sent to find out.
fn is_own_address(ip: IpAddr) -> bool {
    let bind = |ip: IpAddr| UdpSocket::bind((ip, 0));
    let (any, documentation): (IpAddr, IpAddr) = match ip {
        IpAddr::V4(_) => (
            Ipv4Addr::UNSPECIFIED.into(),
            Ipv4Addr::new(192, 0, 2, 1).into(),
        ),
        IpAddr::V6(_) => (
            Ipv6Addr::UNSPECIFIED.into(),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into(),
        ),
    };
    match bind(ip) {
        Err(e) => e.kind() != ErrorKind::AddrNotAvailable,
        // Only possible with an address of one's own, unless Linux is set to
        // allow any (`ip_nonlocal_bind`), as is common where addresses move
        // between machines. Then the address that traffic to `ip` would come
        // from tells, except for some secondary addresses.
        Ok(_) if bind(documentation).is_err() => true,
        Ok(_) => bind(any)
            .and_then(|socket| {
                socket.connect((ip, 9))?;
                socket.local_addr()
            })
            .is_ok_and(|source| source.ip() == ip),
    }
}

/// The IPv4 address a connection to `ip` really goes to, for the IPv6 ranges
/// that stand for IPv4 addresses.
fn embedded_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let [.., high, low] = ip.segments();
    let from = |high: u16, low: u16| Some(Ipv4Addr::from((u32::from(high) << 16) | u32::from(low)));
    match ip.segments() {
        // ::ffff:a.b.c.d, ::ffff:0:a.b.c.d for translators, and the older
        // ::a.b.c.d (not :: or ::1).
        [0, 0, 0, 0, 0, 0xffff, ..] | [0, 0, 0, 0, 0xffff, 0, ..] => from(high, low),
        [0, 0, 0, 0, 0, 0, 1..=0xffff, _] => from(high, low),
        // NAT64, which IPv6-only networks use to reach IPv4 hosts: the common
        // prefix, and those for local use, unless they are shorter than usual.
        [0x64, 0xff9b, 0, 0, 0, 0, ..] | [0x64, 0xff9b, 1, _, 0, 0, ..] => from(high, low),
        // 6to4.
        [0x2002, high, low, ..] => from(high, low),
        _ => None,
    }
}

/// Resolves names to the addresses within `reach`.
struct Resolver {
    reach: Reach,
    /// The hosts of the URLs requested. Any other name is that of the proxy,
    /// which the user configured, and which is often internal.
    hosts: Mutex<HashSet<String>>,
}

fn host_key(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

impl Resolver {
    fn expect(&self, url: &Url) {
        let mut hosts = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
        hosts.insert(host_key(url.host_str().unwrap_or("")));
    }
}

/// The addresses within `reach`, or why there are none.
fn within(reach: Reach, addrs: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, String> {
    let mut refused = None;
    let allowed: Vec<_> = addrs
        .into_iter()
        .filter(|addr| match reach.check(addr.ip()) {
            Ok(()) => true,
            Err(reason) => {
                refused.get_or_insert(reason);
                false
            }
        })
        .collect();
    match refused {
        Some(reason) if allowed.is_empty() => Err(reason),
        _ => Ok(allowed),
    }
}

impl Resolve for Resolver {
    fn resolve(&self, name: Name) -> Resolving {
        let hosts = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
        let checked = hosts.contains(&host_key(name.as_str()));
        let reach = self.reach;
        // Off the thread that enforces the request's timeout.
        let lookup = tokio::task::spawn_blocking(move || {
            let addrs: Vec<_> = (name.as_str(), 0).to_socket_addrs()?.collect();
            match checked {
                true => within(reach, addrs).map_err(std::io::Error::other),
                false => Ok(addrs),
            }
        });
        Box::pin(async move { Ok(Box::new(lookup.await??.into_iter()) as Addrs) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_reach_needed_for_an_address() {
        let public = Some(Reach::Public);
        let shared = Some(Reach::Shared);
        let internal = Some(Reach::Internal);
        let loopback = Some(Reach::Loopback);
        for (needed, ips) in [
            (
                public,
                "93.184.216.34 1.1.1.1 100.63.0.1 100.128.0.1 172.32.0.1 192.167.1.1",
            ),
            (
                public,
                "2606:4700::1111 64:ff9b::1.1.1.1 ::ffff:1.1.1.1 2002:101:101::1 192.0.1.1",
            ),
            (
                public,
                "64:ff9b:1::1.1.1.1 64:ff9b:1:7::1.1.1.1 ::ffff:0:1.1.1.1",
            ),
            (
                internal,
                "64:ff9b:1::10.0.0.1 64:ff9b:1:7::10.0.0.1 ::ffff:0:10.0.0.1",
            ),
            (
                internal,
                "10.1.2.3 172.16.0.1 172.31.255.255 192.168.1.1",
            ),
            (shared, "100.64.0.1 198.18.0.1 198.19.255.255 fc00::1 ::ffff:198.18.0.1"),
            (
                internal,
                "fd12:3456::1 fec0::1 ::ffff:10.0.0.1 64:ff9b::10.0.0.1",
            ),
            (internal, "2002:a00:1::1 ::192.168.0.1"),
            (
                loopback,
                "127.0.0.1 127.8.8.8 0.0.0.0 ::1 :: ::ffff:127.0.0.1 64:ff9b::7f00:1",
            ),
            (
                None,
                "169.254.169.254 fe80::1 ::ffff:169.254.169.254 64:ff9b::a9fe:a9fe",
            ),
            (
                None,
                "fd00:ec2::254 fd00:ec2::23 fd20:ce::254 fd00:42::42 fd00:c1::a9fe:a9fe fd00:a9fe:a9fe::1",
            ),
            (
                None,
                "100.100.100.200 192.0.0.192 192.0.0.1 168.63.129.16 64:ff9b:1::a9fe:a9fe",
            ),
            (None, "64:ff9b:1:a00:0:100:: ::ffff:0:169.254.169.254"),
            (
                None,
                "224.0.0.1 255.255.255.255 240.0.0.1 ff02::1 ::ffff:168.63.129.16",
            ),
        ] {
            for ip in ips.split(' ') {
                assert_eq!(Reach::needed_for(ip.parse().unwrap()), needed, "{ip}");
            }
        }
    }

    #[test]
    fn test_an_address_of_this_machine_is_not_public() {
        assert!(is_own_address(Ipv4Addr::LOCALHOST.into()));
        // Reserved for documentation.
        assert!(!is_own_address(Ipv4Addr::new(192, 0, 2, 1).into()));
        for (ip, needed) in [
            ("1.1.1.1", Reach::Internal),
            ("::ffff:1.1.1.1", Reach::Internal),
            ("2606:4700::1111", Reach::Internal),
            ("100.64.0.1", Reach::Internal),
            ("10.0.0.1", Reach::Internal),
            ("127.0.0.1", Reach::Loopback),
        ] {
            let ip = ip.parse().unwrap();
            assert_eq!(Reach::needed_given(ip, |_| true), Some(needed), "{ip}");
        }
    }

    #[test]
    fn test_a_certificate_leads_as_far_as_its_host() {
        let ip = |ip: &str| ip.parse::<IpAddr>().unwrap();
        for (host, allowed, refused) in [
            ("1.1.1.1", "8.8.8.8", "10.0.0.1"),
            ("1.1.1.1", "8.8.8.8", "100.64.0.1"),
            // Stand-ins for public addresses.
            ("198.18.0.5", "198.18.0.6", "192.168.1.1"),
            ("100.64.0.5", "8.8.8.8", "10.0.0.1"),
            ("10.0.0.1", "100.64.0.1", "127.0.0.1"),
            // 8.8.8.8 and 8.8.0.0 behind NAT64 with a short prefix.
            ("64:ff9b:1:808:8:800::", "8.8.8.8", "fd12::5"),
            ("64:ff9b:1:808::", "8.8.8.8", "127.0.0.1"),
            ("10.0.0.1", "192.168.0.1", "127.0.0.1"),
            ("fe80::1", "10.0.0.1", "127.0.0.1"),
            ("127.0.0.1", "10.0.0.1", "169.254.169.254"),
            ("::1", "127.0.0.1", "fe80::1"),
        ] {
            let reach = Reach::of_host(ip(host));
            assert_eq!(reach.check(ip(allowed)), Ok(()), "{host} to {allowed}");
            assert!(reach.check(ip(refused)).is_err(), "{host} to {refused}");
        }
    }

    #[test]
    fn test_urls_with_an_address_are_checked_however_it_is_written() {
        for url in [
            "http://127.0.0.1/",
            "http://127.1/",
            "http://2130706433/",
            "http://0x7f.0.0.1:8080/x",
            "http://0177.0.0.1/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://user@127.0.0.1/",
        ] {
            assert!(Reach::Internal.client(url).is_err(), "{url}");
            assert!(Reach::Loopback.client(url).is_ok(), "{url}");
        }
    }

    #[test]
    fn test_a_name_leads_only_to_its_addresses_within_reach() {
        let addrs = |ips: &str| -> Vec<SocketAddr> {
            ips.split(' ')
                .map(|ip| SocketAddr::new(ip.parse().unwrap(), 0))
                .collect()
        };
        assert_eq!(
            within(Reach::Public, addrs("10.0.0.1 1.1.1.1")),
            Ok(addrs("1.1.1.1"))
        );
        assert_eq!(
            within(Reach::Public, addrs("10.0.0.1 ::1")).unwrap_err(),
            "10.0.0.1 is an internal address or one of this machine, and the host was not checked \
             at a private address (see --allow-internal-urls)"
        );
        assert_eq!(within(Reach::Public, Vec::new()), Ok(Vec::new()));
    }
}
