//! LAN discovery, name and vendor enrichment, and Wake-on-LAN.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::OnceLock,
    time::{Duration, Instant},
};

use futures_util::future::join_all;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{net::UdpSocket, time::timeout};

use crate::{
    dns::{self, DnsType, Resolver},
    port_scan::{self, PortStatus},
    scan_progress::{ScanEvent, stream_rows, validate_limits},
};

const MAX_HOSTS: u128 = 4096;
const PROBE_PORTS: [u16; 6] = [22, 80, 139, 443, 445, 3389];
type Mac = [u8; 6];

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanScanRequest {
    pub target: String,
    pub concurrency: usize,
    pub timeout_ms: u64,
    pub reverse_dns: bool,
    pub show_open_ports: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum HostStatus {
    Up,
    NoResponse,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LanResult {
    pub ip: IpAddr,
    pub status: HostStatus,
    pub latency_ms: Option<u128>,
    pub hostname: Option<String>,
    pub mac: Option<String>,
    pub vendor: Option<&'static str>,
    pub open_ports: Option<Vec<u16>>,
}

/// Accept an IP, a same-family inclusive range, or a CIDR (max 4,096 hosts).
/// Conventional IPv4 CIDRs skip the network and broadcast addresses; /31 and
/// /32 and explicit ranges include every address the user requested.
pub fn parse_targets(input: &str) -> Result<Vec<IpAddr>, String> {
    fn parse(text: &str) -> Result<IpAddr, String> {
        text.trim()
            .parse()
            .map_err(|_| format!("Invalid IP address {:?}.", text.trim()))
    }
    fn bits(ip: IpAddr) -> u128 {
        match ip {
            IpAddr::V4(ip) => u32::from(ip).into(),
            IpAddr::V6(ip) => ip.into(),
        }
    }
    let (first, last, ipv4) = if let Some((address, prefix)) = input.split_once('/') {
        let ip = parse(address)?;
        let width = if ip.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.trim();
        let prefix: u32 = prefix
            .parse()
            .ok()
            .filter(|n| *n <= width && prefix.bytes().all(|byte| byte.is_ascii_digit()))
            .ok_or_else(|| format!("CIDR prefix must be 0–{width}."))?;
        let host_bits = width - prefix;
        if host_bits > 12 {
            return Err(format!("Enter at most {MAX_HOSTS} hosts per scan."));
        }
        let host_mask = (1u128 << host_bits) - 1;
        let first = bits(ip) & !host_mask;
        let last = first | host_mask;
        if ip.is_ipv4() && prefix <= 30 {
            (first + 1, last - 1, true)
        } else {
            (first, last, ip.is_ipv4())
        }
    } else if let Some((from, to)) = input.split_once('-') {
        let (from, to) = (parse(from)?, parse(to)?);
        if from.is_ipv4() != to.is_ipv4() {
            return Err("Both endpoints must use the same IP version.".into());
        }
        (bits(from), bits(to), from.is_ipv4())
    } else {
        return Ok(vec![parse(input)?]);
    };
    if first > last {
        return Err("The range start must not exceed the end.".into());
    }
    if last - first >= MAX_HOSTS {
        return Err(format!("Enter at most {MAX_HOSTS} hosts per scan."));
    }
    Ok((first..=last)
        .map(|address| {
            if ipv4 {
                Ipv4Addr::from(address as u32).into()
            } else {
                Ipv6Addr::from(address).into()
            }
        })
        .collect())
}

fn parse_mac(input: &str) -> Result<Mac, String> {
    const INVALID: &str = "Enter six hexadecimal MAC octets (e.g. 00:11:22:33:44:55).";
    let input = input.trim();
    let separator = if input.contains(':') { ':' } else { '-' };
    let mut octets = input.split(separator);
    let mut mac = [0; 6];
    for byte in &mut mac {
        let octet = octets
            .next()
            .filter(|octet| octet.len() == 2 && octet.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| INVALID.to_owned())?;
        *byte = u8::from_str_radix(octet, 16).map_err(|_| INVALID.to_owned())?;
    }
    if octets.next().is_some() {
        return Err(INVALID.into());
    }
    Ok(mac)
}

fn format_mac(mac: Mac) -> String {
    let [a, b, c, d, e, f] = mac;
    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}

fn parse_arp(contents: &str) -> impl Iterator<Item = (Ipv4Addr, Mac)> + '_ {
    contents.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        let ip = fields.next()?.parse().ok()?;
        let hardware = fields.next()?;
        let flags = u32::from_str_radix(fields.next()?.strip_prefix("0x")?, 16).ok()?;
        let mac = parse_mac(fields.next()?).ok()?;
        (hardware == "0x1" && flags & 2 != 0 && mac != [0; 6]).then_some((ip, mac))
    })
}

fn vendor_for(mac: &Mac) -> Option<&'static str> {
    static INDEX: OnceLock<Vec<(&str, &str)>> = OnceLock::new();
    if mac[0] & 3 != 0 {
        return None;
    }
    let index = INDEX.get_or_init(|| {
        include_str!("../data/lan-oui.tsv")
            .lines()
            .filter_map(|line| line.split_once('\t'))
            .collect()
    });
    let [a, b, c, ..] = *mac;
    let prefix = format!("{a:02X}{b:02X}{c:02X}");
    index
        .binary_search_by_key(&prefix.as_str(), |&(prefix, _)| prefix)
        .ok()
        .map(|i| index[i].1)
}

pub async fn scan(
    request: &LanScanRequest,
    mut emit: impl FnMut(ScanEvent<LanResult>) -> Result<(), String>,
) -> Result<(), String> {
    let limit = validate_limits(request.concurrency, request.timeout_ms, 64)?;
    if request.target.len() > 128 {
        return Err("The scan target is too long.".into());
    }
    let addresses = parse_targets(&request.target)?;
    emit(ScanEvent::Started {
        total: addresses.len(),
        target: None,
    })?;
    stream_rows(
        addresses.into_iter().map(|ip| discover(ip, limit, request)),
        request.concurrency,
        emit,
    )
    .await
}

async fn discover(ip: IpAddr, limit: Duration, request: &LanScanRequest) -> LanResult {
    let (icmp, tcp) = tokio::join!(
        icmp_echo(ip, limit),
        join_all(
            PROBE_PORTS
                .into_iter()
                .map(|port| port_scan::probe(ip, port, limit, false))
        )
    );
    // A TCP refusal is still a response. Other socket errors are not evidence
    // of liveness (e.g. no route to the destination).
    let latency_ms = icmp
        .into_iter()
        .chain(
            tcp.iter()
                .filter(|probe| matches!(probe.status, PortStatus::Open | PortStatus::Closed))
                .map(|probe| probe.latency_ms),
        )
        .min();
    let mac = match ip {
        IpAddr::V4(ip) => std::fs::read_to_string("/proc/net/arp")
            .ok()
            .and_then(|contents| {
                parse_arp(&contents).find_map(|(address, mac)| (address == ip).then_some(mac))
            }),
        IpAddr::V6(_) => None,
    };
    let hostname = if request.reverse_dns && latency_ms.is_some() {
        reverse_name(ip, limit).await
    } else {
        None
    };
    LanResult {
        ip,
        status: if latency_ms.is_some() {
            HostStatus::Up
        } else {
            HostStatus::NoResponse
        },
        latency_ms,
        hostname,
        mac: mac.map(format_mac),
        vendor: mac.as_ref().and_then(vendor_for),
        open_ports: request.show_open_ports.then(|| {
            tcp.into_iter()
                .filter_map(|probe| (probe.status == PortStatus::Open).then_some(probe.port))
                .collect()
        }),
    }
}

async fn reverse_name(ip: IpAddr, limit: Duration) -> Option<String> {
    let ip = ip.to_string();
    let reply = timeout(
        limit,
        dns::lookup(&ip, &[DnsType::Ptr], &Resolver::System, dns::Protocol::Udp),
    )
    .await
    .ok()?
    .ok()?;
    reply
        .answers
        .into_iter()
        .flat_map(|answer| answer.records)
        .find(|record| record.record_type == "PTR")
        .map(|record| record.value.trim_end_matches('.').to_owned())
}

#[cfg(target_os = "linux")]
async fn icmp_echo(ip: IpAddr, limit: Duration) -> Option<u128> {
    let (domain, protocol, request, reply) = if ip.is_ipv4() {
        (Domain::IPV4, Protocol::ICMPV4, 8, 0)
    } else {
        (Domain::IPV6, Protocol::ICMPV6, 128, 129)
    };
    // Linux assigns the identifier and checksum for datagram ping sockets.
    // Permission errors are expected where ping_group_range excludes this user.
    let socket = Socket::new(domain, Type::DGRAM, Some(protocol)).ok()?;
    socket.set_nonblocking(true).ok()?;
    socket.connect(&SocketAddr::new(ip, 0).into()).ok()?;
    let id = socket.local_addr().ok()?.as_socket()?.port().to_be_bytes();
    let socket = UdpSocket::from_std(socket.into()).ok()?;
    let packet = [request, 0, 0, 0, 0, 0, 0, 1, b'T', b'G', b'N', b'U'];
    let started = Instant::now();
    timeout(limit, async {
        socket.send(&packet).await.ok()?;
        let mut buf = [0; 64];
        loop {
            let n = socket.recv(&mut buf).await.ok()?;
            if n == packet.len()
                && buf[..2] == [reply, 0]
                && buf[4..6] == id
                && buf[6..n] == packet[6..]
            {
                return Some(started.elapsed().as_millis());
            }
        }
    })
    .await
    .ok()
    .flatten()
}

#[cfg(not(target_os = "linux"))]
async fn icmp_echo(_: IpAddr, _: Duration) -> Option<u128> {
    None
}

fn magic_packet(mac: Mac) -> [u8; 102] {
    let mut packet = [0xff; 102];
    for chunk in packet[6..].as_chunks_mut::<6>().0 {
        *chunk = mac;
    }
    packet
}

/// Send one IPv4 limited-broadcast magic packet; successful send is not an ACK.
pub async fn wake(mac: &str) -> Result<(), String> {
    let mac = parse_mac(mac)?;
    if mac == [0; 6] || mac[0] & 1 != 0 {
        return Err("Enter a nonzero unicast MAC address.".into());
    }
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .await
        .map_err(|e| format!("Cannot open UDP socket: {e}"))?;
    socket
        .set_broadcast(true)
        .map_err(|e| format!("Cannot enable UDP broadcast: {e}"))?;
    timeout(
        Duration::from_secs(1),
        socket.send_to(&magic_packet(mac), (Ipv4Addr::BROADCAST, 9)),
    )
    .await
    .map_err(|_| "Wake-on-LAN send timed out.".to_owned())?
    .map_err(|e| format!("Cannot send magic packet: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cidr_range_and_single_ip_with_a_size_limit() {
        fn ips(text: &str) -> Vec<String> {
            parse_targets(text)
                .unwrap()
                .iter()
                .map(ToString::to_string)
                .collect()
        }
        assert_eq!(ips("192.0.2.2/30"), ["192.0.2.1", "192.0.2.2"]);
        assert_eq!(ips("192.0.2.0/31"), ["192.0.2.0", "192.0.2.1"]);
        assert_eq!(ips("192.0.2.2-192.0.2.3"), ["192.0.2.2", "192.0.2.3"]);
        assert_eq!(ips("::1"), ["::1"]);
        assert_eq!(ips("2001:db8::/127"), ["2001:db8::", "2001:db8::1"]);
        assert_eq!(
            ips("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"),
            ["ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"]
        );
        for bad in [
            "",
            "example.org",
            "192.0.2.0/33",
            "192.0.2.2-192.0.2.1",
            "192.0.2.1-::1",
            "0.0.0.0/0",
            "::/0",
            "2001:db8::/115",
        ] {
            assert!(parse_targets(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn looks_up_global_oui_only() {
        assert_eq!(
            vendor_for(&parse_mac("00:00:0C:12:34:56").unwrap()),
            Some("Cisco Systems, Inc")
        );
        assert_eq!(vendor_for(&parse_mac("02:00:0c:12:34:56").unwrap()), None);
    }

    #[test]
    fn constructs_magic_packet_from_six_octets() {
        let mac = parse_mac("00-11-22-33-44-55").unwrap();
        let packet = magic_packet(mac);
        assert_eq!(packet.len(), 102);
        assert_eq!(&packet[..6], &[0xff; 6]);
        assert!(
            packet[6..]
                .as_chunks::<6>()
                .0
                .iter()
                .all(|&chunk| chunk == mac)
        );
        assert!(parse_mac("00:11-22:33:44:55").is_err());
        assert!(parse_mac("00:11:22:33:44:gg").is_err());
    }

    #[test]
    fn parses_only_complete_nonzero_ethernet_arp_rows() {
        let content = "IP address HW type Flags HW address Mask Device\n\
            192.0.2.1 0x1 0x2 00:11:22:33:44:55 * eth0\n\
            192.0.2.2 0x1 0x0 aa:bb:cc:dd:ee:ff * eth0\n\
            192.0.2.3 0x1 0x2 00:00:00:00:00:00 * eth0\n\
            192.0.2.4 malformed\n\
            192.0.2.5 0x6 0x2 aa:bb:cc:dd:ee:ff * eth0\n";
        assert_eq!(
            parse_arp(content).collect::<Vec<_>>(),
            [(Ipv4Addr::new(192, 0, 2, 1), [0, 17, 34, 51, 68, 85])]
        );
    }

    #[tokio::test]
    #[ignore = "uses unprivileged kernel ICMP sockets on loopback"]
    async fn pings_loopback() {
        for ip in ["127.0.0.1", "::1"] {
            assert!(
                icmp_echo(ip.parse().unwrap(), Duration::from_secs(1))
                    .await
                    .is_some()
            );
        }
    }
}
