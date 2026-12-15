//! Local interface, route, and resolver details.

use std::collections::BTreeMap;
use std::ffi::CStr;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::Duration;

use serde::Serialize;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalNetwork {
    pub hostname: String,
    pub interfaces: Vec<Interface>,
    pub routes: Vec<Route>,
    pub default_routes: Vec<Route>,
    pub dns_servers: Vec<String>,
    pub resolved_stub: bool,
    pub resolved_upstream: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Interface {
    pub name: String,
    pub state: String,
    pub mac: Option<String>,
    pub mtu: Option<u32>,
    pub addresses: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Route {
    pub interface: String,
    pub destination: String,
    pub source: Option<String>,
    pub gateway: Option<IpAddr>,
    pub metric: u32,
}

#[derive(Debug, Serialize)]
pub struct PublicIps {
    pub ipv4: PublicIp,
    pub ipv6: PublicIp,
}

#[derive(Debug, Serialize)]
pub struct PublicIp {
    pub address: Option<IpAddr>,
    pub error: Option<String>,
}

pub fn local_network() -> Result<LocalNetwork, String> {
    let mut warnings = Vec::new();
    let mut hostname = [0u8; 256];
    // SAFETY: hostname is a writable buffer of the length passed to gethostname.
    if unsafe { libc::gethostname(hostname.as_mut_ptr().cast(), hostname.len()) } != 0 {
        return Err(format!(
            "Cannot read hostname: {}",
            io::Error::last_os_error()
        ));
    }
    let hostname =
        String::from_utf8_lossy(hostname.split(|&byte| byte == 0).next().unwrap_or_default())
            .into_owned();
    let interfaces = collect_interfaces()
        .map_err(|error| format!("Cannot enumerate network interfaces: {error}"))?;
    let mut routes = parse_ipv4_routes(&read_source("/proc/net/route", &mut warnings));
    routes.extend(parse_ipv6_routes(&read_source(
        "/proc/net/ipv6_route",
        &mut warnings,
    )));
    let mut default_routes: Vec<_> = routes
        .iter()
        .filter(|route| route.destination.ends_with("/0"))
        .cloned()
        .collect();
    default_routes.sort_by_key(|route| route.metric);
    let dns_servers = parse_nameservers(&read_source("/etc/resolv.conf", &mut warnings));
    let resolved_stub = dns_servers.iter().any(|server| server == "127.0.0.53");
    let resolved_upstream = if resolved_stub {
        parse_nameservers(&read_source(
            "/run/systemd/resolve/resolv.conf",
            &mut warnings,
        ))
    } else {
        Vec::new()
    };
    Ok(LocalNetwork {
        hostname,
        interfaces,
        routes,
        default_routes,
        dns_servers,
        resolved_stub,
        resolved_upstream,
        warnings,
    })
}

fn read_source(path: &str, warnings: &mut Vec<String>) -> String {
    fs::read_to_string(path).unwrap_or_else(|error| {
        warnings.push(format!("Cannot read {path}: {error}"));
        String::new()
    })
}

struct IfAddrs(*mut libc::ifaddrs);

impl Drop for IfAddrs {
    fn drop(&mut self) {
        // SAFETY: the pointer is the head returned by a successful getifaddrs.
        unsafe { libc::freeifaddrs(self.0) };
    }
}

fn collect_interfaces() -> io::Result<Vec<Interface>> {
    let mut head = std::ptr::null_mut();
    // SAFETY: head is writable; getifaddrs initializes the list on success.
    if unsafe { libc::getifaddrs(&mut head) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let list = IfAddrs(head);
    let mut current = list.0;
    let mut interfaces = BTreeMap::new();
    // SAFETY: list owns the linked list; names and sockaddr pointers remain
    // valid until freeifaddrs. read_address checks each sockaddr's family.
    unsafe {
        while let Some(item) = current.as_ref() {
            current = item.ifa_next;
            if item.ifa_name.is_null() {
                continue;
            }
            let name = CStr::from_ptr(item.ifa_name).to_string_lossy();
            let interface = interfaces.entry(name.to_string()).or_insert_with(|| {
                let base = Path::new("/sys/class/net").join(&*name);
                let read = |field| {
                    fs::read_to_string(base.join(field))
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                };
                Interface {
                    name: name.into_owned(),
                    state: read("operstate").unwrap_or_else(|| {
                        if item.ifa_flags & libc::IFF_UP as u32 != 0 {
                            "up".into()
                        } else {
                            "down".into()
                        }
                    }),
                    mac: read("address"),
                    mtu: read("mtu").and_then(|mtu| mtu.parse().ok()),
                    addresses: Vec::new(),
                }
            });
            if let Some(address) = read_address(item.ifa_addr) {
                let prefix = read_address(item.ifa_netmask).map(|mask| match mask {
                    IpAddr::V4(ip) => u32::from(ip).count_ones(),
                    IpAddr::V6(ip) => u128::from(ip).count_ones(),
                });
                let address = prefix.map_or_else(
                    || address.to_string(),
                    |prefix| format!("{address}/{prefix}"),
                );
                interface.addresses.push(address);
            }
        }
    }
    Ok(interfaces
        .into_values()
        .map(|mut interface| {
            interface.addresses.sort_unstable();
            interface.addresses.dedup();
            interface
        })
        .collect())
}

/// SAFETY: address must be null or point to a sockaddr of its declared family.
unsafe fn read_address(address: *const libc::sockaddr) -> Option<IpAddr> {
    // SAFETY: invariants of getifaddrs and the family check below.
    unsafe {
        match i32::from(address.as_ref()?.sa_family) {
            libc::AF_INET => Some(
                Ipv4Addr::from(
                    (*address.cast::<libc::sockaddr_in>())
                        .sin_addr
                        .s_addr
                        .to_ne_bytes(),
                )
                .into(),
            ),
            libc::AF_INET6 => Some(
                Ipv6Addr::from((*address.cast::<libc::sockaddr_in6>()).sin6_addr.s6_addr).into(),
            ),
            _ => None,
        }
    }
}

fn parse_ipv4_routes(input: &str) -> Vec<Route> {
    input
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            let interface = fields.next()?;
            let read_hex = |s: &str| u32::from_str_radix(s, 16).ok();
            // /proc/net/route prints the native-endian u32 representation of network bytes.
            let read_ip = |s: &str| Some(Ipv4Addr::from(read_hex(s)?.to_ne_bytes()));
            let destination = read_ip(fields.next()?)?;
            let gateway = read_ip(fields.next()?)?;
            let flags = read_hex(fields.next()?)?;
            let metric = fields.nth(2)?.parse().ok()?;
            let mask = u32::from(read_ip(fields.next()?)?);
            let prefix = mask.leading_ones();
            if !is_active_route(flags) || mask.count_ones() != prefix {
                return None;
            }
            Some(Route {
                interface: interface.into(),
                destination: format!("{destination}/{prefix}"),
                source: None,
                gateway: (!gateway.is_unspecified()).then_some(gateway.into()),
                metric,
            })
        })
        .collect()
}

fn parse_ipv6_routes(input: &str) -> Vec<Route> {
    input
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            let read_ip = |s: &str| {
                (s.len() == 32)
                    .then(|| u128::from_str_radix(s, 16).ok().map(Ipv6Addr::from))
                    .flatten()
            };
            let destination = read_ip(fields.next()?)?;
            let prefix = u8::from_str_radix(fields.next()?, 16).ok()?;
            let source = read_ip(fields.next()?)?;
            let source_prefix = u8::from_str_radix(fields.next()?, 16).ok()?;
            let gateway = read_ip(fields.next()?)?;
            let metric = u32::from_str_radix(fields.next()?, 16).ok()?;
            let flags = u32::from_str_radix(fields.nth(2)?, 16).ok()?;
            let interface = fields.next()?;
            if prefix > 128 || source_prefix > 128 || !is_active_route(flags) {
                return None;
            }
            Some(Route {
                interface: interface.into(),
                destination: format!("{destination}/{prefix}"),
                source: (source_prefix != 0).then(|| format!("{source}/{source_prefix}")),
                gateway: (!gateway.is_unspecified()).then_some(gateway.into()),
                metric,
            })
        })
        .collect()
}

fn is_active_route(flags: u32) -> bool {
    // RTF_UP, excluding RTF_REJECT (including the kernel's unreachable ::/0 entry).
    flags & 0x0001 != 0 && flags & 0x0200 == 0
}

fn parse_nameservers(input: &str) -> Vec<String> {
    let mut servers = Vec::new();
    for line in input.lines() {
        let mut fields = line
            .split(['#', ';'])
            .next()
            .unwrap_or_default()
            .split_ascii_whitespace();
        if fields.next() != Some("nameserver") {
            continue;
        }
        let Some(address) = fields.next() else {
            continue;
        };
        let valid = match address.split_once('%') {
            Some((ip, zone)) => {
                ip.parse::<Ipv6Addr>().is_ok() && !zone.is_empty() && !zone.contains('%')
            }
            None => address.parse::<IpAddr>().is_ok(),
        };
        if valid && !servers.iter().any(|server| server == address) {
            servers.push(address.into());
        }
    }
    servers
}

/// An explicit, separate operation; never called by local_network().
pub async fn public_ips() -> Result<PublicIps, String> {
    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8))
        .build()
        .map_err(|error| format!("Cannot initialize HTTPS: {error}"))?;
    let (ipv4, ipv6) = tokio::join!(
        fetch_public_ip(&client, "https://api.ipify.org", false),
        fetch_public_ip(&client, "https://api6.ipify.org", true),
    );
    Ok(PublicIps { ipv4, ipv6 })
}

async fn fetch_public_ip(client: &reqwest::Client, endpoint: &str, v6: bool) -> PublicIp {
    let result = async {
        let mut response = client
            .get(endpoint)
            .send()
            .await
            .map_err(public_request_error)?;
        if !response.status().is_success() {
            return Err(format!("ipify returned HTTP {}.", response.status()));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(public_request_error)? {
            if body.len() + chunk.len() > 128 {
                return Err("ipify returned an oversized response.".into());
            }
            body.extend_from_slice(&chunk);
        }
        parse_public_ip(&body, v6)
    }
    .await;
    match result {
        Ok(address) => PublicIp {
            address: Some(address),
            error: None,
        },
        Err(error) => PublicIp {
            address: None,
            error: Some(error),
        },
    }
}

fn public_request_error(error: reqwest::Error) -> String {
    if error.is_timeout() {
        "The request to ipify timed out.".into()
    } else if error.is_connect() {
        "Could not connect to ipify; check this address family's connectivity and TLS configuration.".into()
    } else {
        format!("ipify request failed: {}", error.without_url())
    }
}

fn parse_public_ip(body: &[u8], v6: bool) -> Result<IpAddr, String> {
    std::str::from_utf8(body)
        .ok()
        .and_then(|body| body.trim().parse::<IpAddr>().ok())
        .filter(|address| address.is_ipv6() == v6)
        .ok_or_else(|| {
            format!(
                "ipify did not return a valid IPv{} address.",
                if v6 { 6 } else { 4 }
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_little_endian_ipv4_routes_and_skips_bad_lines() {
        let routes = parse_ipv4_routes(
            "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\neth0 00000000 0102A8C0 0003 0 0 100 00000000 0 0 0\neth1 0002A8C0 00000000 0001 0 0 20 00FFFFFF 0 0 0\neth2 00000000 00000000 0000 0 0 0 00000000\nbad 00000000 00000000 0001 0 0 0 00FF00FF\n",
        );
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].destination, "0.0.0.0/0");
        assert_eq!(routes[0].gateway.unwrap().to_string(), "192.168.2.1");
        assert_eq!(routes[0].metric, 100);
        assert_eq!(routes[1].destination, "192.168.2.0/24");
        assert_eq!(routes[1].gateway, None);
    }

    #[test]
    fn parses_ipv6_source_prefix_gateway_and_hex_metric() {
        let routes = parse_ipv6_routes(
            "00000000000000000000000000000000 00 20010db8000000000000000000000000 40 fe800000000000000000000000000001 000000ff 00000000 00000000 00000003 eth0\n00000000000000000000000000000000 81 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000000 00000000 00000001 lo\nnot-a-route",
        );
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].destination, "::/0");
        assert_eq!(routes[0].source.as_deref(), Some("2001:db8::/64"));
        assert_eq!(routes[0].gateway.unwrap().to_string(), "fe80::1");
        assert_eq!(routes[0].metric, 255);
    }

    #[test]
    fn reads_dns_literals_with_comments_zones_and_deduplication() {
        assert_eq!(
            parse_nameservers(
                "# comment\nsearch lan\n nameserver 127.0.0.53 # stub\nnameserver fe80::1%eth0; note\nnameserver bad\nnameserver 127.0.0.53\nnameserver 192.0.2.53%wrong"
            ),
            ["127.0.0.53", "fe80::1%eth0"]
        );
    }

    #[test]
    fn accepts_only_public_lookup_responses_of_the_requested_family() {
        assert_eq!(
            parse_public_ip(b" 2001:db8::1\n", true)
                .unwrap()
                .to_string(),
            "2001:db8::1"
        );
        assert!(parse_public_ip(b"192.0.2.1", true).is_err());
        assert!(parse_public_ip(b"unexpected HTML", false).is_err());
    }

    #[test]
    fn reads_live_local_interfaces() {
        let details = local_network().unwrap();
        assert!(!details.hostname.is_empty());
        assert!(
            details
                .interfaces
                .iter()
                .any(|interface| interface.name == "lo")
        );
    }

    #[tokio::test]
    #[ignore = "requires outbound HTTPS to ipify"]
    async fn fetches_public_ipv4() {
        let result = public_ips().await.unwrap();
        assert!(
            result.ipv4.address.is_some_and(|ip| ip.is_ipv4()),
            "IPv4 lookup failed: {:?}",
            result.ipv4.error
        );
        assert!(result.ipv6.address.is_some_and(|ip| ip.is_ipv6()) || result.ipv6.error.is_some());
    }
}
