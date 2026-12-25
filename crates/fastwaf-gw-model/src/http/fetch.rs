//! Which addresses the proxy's own requests (signing keys, identity providers) may go to.

use std::net::{IpAddr, Ipv4Addr};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// Settings of the proxy's own requests.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FetchIr {
    /// Ranges that may be connected to although they are not public.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_cidrs: Vec<IpNet>,
}

impl FetchIr {
    /// Whether the proxy may connect to `ip`: a public address, or one in an allowed range.
    pub fn permits(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        is_public_address(ip) || self.allowed_cidrs.iter().any(|n| n.contains(&ip))
    }
}

/// IPv4 ranges that are not public.
pub const NOT_PUBLIC_V4: [&str; 15] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

/// IPv6 ranges in `2000::/3`, the range of public addresses, that are not public.
pub const NOT_PUBLIC_V6: [&str; 4] = ["2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"];

fn within(ip: IpAddr, ranges: &[&str]) -> bool {
    ranges
        .iter()
        .filter_map(|r| r.parse::<IpNet>().ok())
        .any(|r| r.contains(&ip))
}

/// Whether `ip` is an address of the public Internet, not a private, loopback, link-local,
/// shared, multicast, documentation or reserved one. An IPv6 address that carries an IPv4
/// address is judged by that one.
pub fn is_public_address(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        ip @ IpAddr::V4(_) => !within(ip, &NOT_PUBLIC_V4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                let o = v6.octets();
                let v4 = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
                return is_public_address(IpAddr::V4(v4));
            }
            s[0] & 0xe000 == 0x2000 && !within(ip, &NOT_PUBLIC_V6)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_and_allowed_addresses_are_permitted() {
        for r in NOT_PUBLIC_V4.iter().chain(&NOT_PUBLIC_V6) {
            assert!(r.parse::<IpNet>().is_ok(), "{r}");
        }
        let fetch = FetchIr {
            allowed_cidrs: vec!["10.1.0.0/16".parse().unwrap()],
        };
        for (ip, public, permitted) in [
            ("8.8.8.8", true, true),
            ("2606:4700::1111", true, true),
            ("64:ff9b::808:808", true, true),
            ("10.1.2.3", false, true),
            ("::ffff:10.1.2.3", false, true),
            ("10.2.2.3", false, false),
            ("::ffff:127.0.0.1", false, false),
            ("64:ff9b::a02:203", false, false),
            ("172.31.255.255", false, false),
            ("169.254.1.1", false, false),
            ("100.64.0.1", false, false),
            ("255.255.255.255", false, false),
            ("0.0.0.0", false, false),
            ("::", false, false),
            ("::1", false, false),
            ("fd00::1", false, false),
            ("fe80::1", false, false),
            ("ff02::1", false, false),
            ("2001:db8::1", false, false),
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(is_public_address(ip), public, "{ip}");
            assert_eq!(fetch.permits(ip), permitted, "{ip}");
        }
    }
}
