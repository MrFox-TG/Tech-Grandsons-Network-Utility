//! Bounded, best-effort probes for LAN host details.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr},
    sync::atomic::{AtomicU16, Ordering},
    time::{Duration, Instant},
};

use hickory_resolver::proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
};
use serde::Serialize;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{net::UdpSocket, time::timeout};

use crate::port_scan::PortResult;

pub(super) const DEEP_PORTS: &[u16] = &[
    22, 23, 53, 80, 135, 139, 443, 445, 554, 631, 1883, 3389, 5900, 8006, 8080, 8443, 9100,
];

#[derive(Debug, Default)]
pub(super) struct Netbios {
    pub computer: Option<String>,
    pub workgroup: Option<String>,
    pub mac: Option<[u8; 6]>,
}

fn word(data: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_be_bytes(data.get(pos..pos + 2)?.try_into().ok()?))
}

// NBNS uses DNS-style framing, but type 0x21 is NBSTAT, not DNS SRV.
fn skip_nb_name(data: &[u8], cursor: &mut usize) -> Option<()> {
    let start = *cursor;
    loop {
        let length = *data.get(*cursor)?;
        *cursor += 1;
        match length {
            0 => return Some(()),
            1..=63 if *cursor - start + usize::from(length) < 255 => {
                *cursor += usize::from(length);
            }
            192..=255 => {
                let target = (usize::from(length & 63) << 8) | usize::from(*data.get(*cursor)?);
                *cursor += 1;
                return (12..start).contains(&target).then_some(());
            }
            _ => return None,
        }
    }
}

fn parse_nbstat(data: &[u8], id: u16) -> Option<Netbios> {
    // Response, standard query opcode, not truncated, and no error.
    if word(data, 0)? != id || word(data, 2)? & 0xfa0f != 0x8000 {
        return None;
    }
    let mut cursor = 12;
    for _ in 0..word(data, 4)? {
        skip_nb_name(data, &mut cursor)?;
        cursor += 4;
    }
    for _ in 0..word(data, 6)? {
        skip_nb_name(data, &mut cursor)?;
        let record_type = word(data, cursor)?;
        let class = word(data, cursor + 2)?;
        let size = usize::from(word(data, cursor + 8)?);
        cursor += 10;
        let rdata = data.get(cursor..cursor + size)?;
        cursor += size;
        if record_type != 0x21 || class != 1 {
            continue;
        }
        let names_end = 1 + usize::from(*rdata.first()?) * 18;
        let mut info = Netbios::default();
        let mut file_server = None;
        for entry in rdata.get(1..names_end)?.as_chunks::<18>().0 {
            let flags = word(entry, 16)?;
            // Ignore names in conflict or being deregistered.
            if flags & 0x1800 != 0 {
                continue;
            }
            let name = clean_text(&String::from_utf8_lossy(&entry[..15]), 15);
            match (flags & 0x8000 != 0, entry[15], name) {
                (false, 0x00, Some(name)) => {
                    info.computer.get_or_insert(name);
                }
                (false, 0x20, Some(name)) => {
                    file_server.get_or_insert(name);
                }
                (true, 0x00, Some(name)) => {
                    info.workgroup.get_or_insert(name);
                }
                _ => {}
            }
        }
        info.computer = info.computer.or(file_server);
        let mac: [u8; 6] = rdata.get(names_end..names_end + 6)?.try_into().ok()?;
        info.mac = (mac != [0; 6] && mac[0] & 1 == 0).then_some(mac);
        return Some(info);
    }
    None
}

pub(super) async fn netbios(ip: IpAddr, limit: Duration) -> Option<(Netbios, u128)> {
    let IpAddr::V4(ip) = ip else { return None };
    static NEXT_ID: AtomicU16 = AtomicU16::new(1);
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let mut question = [b'A'; 50];
    question[..13].copy_from_slice(&[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 32]);
    question[..2].copy_from_slice(&id.to_be_bytes());
    // Wildcard NetBIOS name: '*' followed by 15 NUL bytes, encoded nibble-wise.
    question[13..15].copy_from_slice(b"CK");
    question[45..].copy_from_slice(&[0, 0, 0x21, 0, 1]);
    timeout(limit, async {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.ok()?;
        socket.connect((ip, 137)).await.ok()?;
        let started = Instant::now();
        socket.send(&question).await.ok()?;
        let mut bytes = [0; 4096];
        loop {
            let n = socket.recv(&mut bytes).await.ok()?;
            if let Some(response) = parse_nbstat(&bytes[..n], id) {
                return Some((response, started.elapsed().as_millis()));
            }
        }
    })
    .await
    .ok()
    .flatten()
}

const MDNS_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_PORT: u16 = 5353;
const BROWSE: &str = "_services._dns-sd._udp.local";
const MAX_SERVICE_TYPES: usize = 64;

#[derive(Debug, Default)]
pub(super) struct MdnsHost {
    pub name: Option<String>,
    pub services: BTreeSet<String>,
}

type MdnsHosts = BTreeMap<IpAddr, MdnsHost>;

fn dns_sd_type(name: &Name) -> Option<String> {
    let text = name.to_ascii().to_ascii_lowercase();
    let name = text.trim_end_matches('.');
    let (service, protocol) = name.split_once('.')?;
    (service.starts_with('_')
        && service.len() > 1
        && matches!(protocol, "_tcp.local" | "_udp.local"))
    .then(|| name.to_owned())
}

fn reverse_address(name: &Name) -> Option<IpAddr> {
    let text = name.to_ascii().to_ascii_lowercase();
    let labels = text.strip_suffix(".in-addr.arpa.")?.split('.');
    let [d, c, b, a]: [&str; 4] = labels.collect::<Vec<_>>().try_into().ok()?;
    Some(
        Ipv4Addr::new(
            a.parse().ok()?,
            b.parse().ok()?,
            c.parse().ok()?,
            d.parse().ok()?,
        )
        .into(),
    )
}

fn collect_mdns_packet(
    bytes: &[u8],
    sender: IpAddr,
    hosts: &mut MdnsHosts,
    followups: &mut BTreeSet<String>,
) -> bool {
    let Ok(message) = Message::from_vec(bytes) else {
        return false;
    };
    if message.metadata.message_type != MessageType::Response
        || message.metadata.response_code != ResponseCode::NoError
    {
        return false;
    }
    let records: Vec<_> = message
        .answers
        .iter()
        .chain(&message.additionals)
        .filter(|rr| rr.dns_class == DNSClass::IN && rr.ttl != 0)
        .collect();
    for rr in &records {
        let RData::PTR(ptr) = &rr.data else { continue };
        if let Some(address) = reverse_address(&rr.name) {
            if let Some(host) = hosts.get_mut(&address) {
                host.name =
                    clean_text(ptr.to_ascii().trim_end_matches('.'), 253).or(host.name.take());
            }
            continue;
        }
        let owner = rr.name.to_ascii();
        if owner.trim_end_matches('.').eq_ignore_ascii_case(BROWSE) {
            if let Some(service) = dns_sd_type(ptr) {
                if followups.len() < MAX_SERVICE_TYPES {
                    followups.insert(service.clone());
                }
                insert_service(hosts, sender, service);
            }
        } else if let Some(service) = dns_sd_type(&rr.name) {
            // Prefer an advertised instance's SRV target + address over the
            // responder's address (e.g. when an mDNS proxy supplies records).
            let address = records
                .iter()
                .find_map(|instance| match &instance.data {
                    RData::SRV(srv) if instance.name == ptr.0 => {
                        records.iter().find_map(|target| match &target.data {
                            RData::A(a) if target.name == srv.target => Some(IpAddr::V4(a.0)),
                            _ => None,
                        })
                    }
                    _ => None,
                })
                .unwrap_or(sender);
            insert_service(hosts, address, service);
        }
    }
    true
}

fn insert_service(hosts: &mut MdnsHosts, ip: IpAddr, service: String) {
    if let Some(host) = hosts.get_mut(&ip)
        && host.services.len() < MAX_SERVICE_TYPES
    {
        host.services.insert(service);
    }
}

fn mdns_socket() -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.set_multicast_ttl_v4(255)?;
    // Listen for multicast announcements and responses where possible; an
    // ephemeral source port still permits legacy unicast mDNS responses.
    if socket
        .bind(&std::net::SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT).into())
        .is_ok()
    {
        socket.join_multicast_v4(&MDNS_GROUP, &Ipv4Addr::UNSPECIFIED)?;
    } else {
        socket.bind(&std::net::SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into())?;
    }
    UdpSocket::from_std(socket.into())
}

fn mdns_question(names: impl IntoIterator<Item = Name>) -> Option<Vec<u8>> {
    let mut message = Message::new(0, MessageType::Query, OpCode::Query);
    for name in names {
        message.add_query(Query::query(name, RecordType::PTR));
    }
    message.to_vec().ok()
}

async fn mdns_query(socket: &UdpSocket, names: impl IntoIterator<Item = Name>) {
    if let Some(bytes) = mdns_question(names) {
        let _ = socket.send_to(&bytes, (MDNS_GROUP, MDNS_PORT)).await;
    }
}

pub(super) async fn mdns(addresses: &[IpAddr], limit: Duration) -> MdnsHosts {
    let mut hosts: MdnsHosts = addresses
        .iter()
        .filter(|ip| ip.is_ipv4())
        .map(|&ip| (ip, MdnsHost::default()))
        .collect();
    if hosts.is_empty() {
        return hosts;
    }
    let Ok(socket) = mdns_socket() else {
        return hosts;
    };
    let names: Vec<_> = hosts.keys().copied().map(Name::from).collect();
    let mut queried = BTreeSet::new();
    let mut followups = BTreeSet::new();
    let _ = timeout(
        limit.clamp(Duration::from_millis(600), Duration::from_millis(1200)),
        async {
            mdns_query(&socket, Name::from_ascii(format!("{BROWSE}.")).ok()).await;
            for batch in names.chunks(24) {
                mdns_query(&socket, batch.iter().cloned()).await;
            }
            let mut packet = [0; 9000];
            while let Ok((n, sender)) = socket.recv_from(&mut packet).await {
                if sender.port() != MDNS_PORT {
                    continue;
                }
                collect_mdns_packet(&packet[..n], sender.ip(), &mut hosts, &mut followups);
                for service in followups.difference(&queried) {
                    mdns_query(&socket, Name::from_ascii(format!("{service}.")).ok()).await;
                }
                queried.clone_from(&followups);
            }
        },
    )
    .await;
    hosts
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LanService {
    pub port: u16,
    pub service: &'static str,
    pub ssh_banner: Option<String>,
    pub http_title: Option<String>,
    pub http_server: Option<String>,
}

pub(super) fn web_client() -> Option<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .tls_danger_accept_invalid_certs(true)
        .pool_max_idle_per_host(0)
        .build()
        .ok()
}

pub(super) async fn service_details(
    ip: IpAddr,
    probe: PortResult,
    client: Option<&reqwest::Client>,
    limit: Duration,
) -> LanService {
    let mut result = LanService {
        port: probe.port,
        service: probe.service.unwrap_or(match probe.port {
            554 => "rtsp",
            1883 => "mqtt",
            8006 => "https-alt",
            9100 => "jetdirect",
            _ => "unknown",
        }),
        ssh_banner: probe.banner,
        http_title: None,
        http_server: None,
    };
    let scheme = match probe.port {
        80 | 631 | 8080 => "http",
        443 | 8006 | 8443 => "https",
        _ => return result,
    };
    if let Some(client) = client {
        let url = format!("{scheme}://{}/", std::net::SocketAddr::new(ip, probe.port));
        if let Ok(mut response) = client
            .get(url)
            .timeout(limit.min(Duration::from_millis(750)))
            .send()
            .await
        {
            result.http_server = http_server(response.headers());
            let mut bytes = Vec::new();
            while let Ok(Some(chunk)) = response.chunk().await {
                let n = chunk.len().min(32 * 1024 - bytes.len());
                bytes.extend_from_slice(&chunk[..n]);
                if bytes.len() == 32 * 1024 {
                    break;
                }
            }
            result.http_title = html_title(&bytes);
        }
    }
    result
}

fn http_server(headers: &reqwest::header::HeaderMap) -> Option<String> {
    let value = headers.get(reqwest::header::SERVER)?;
    // Spaces and horizontal tabs are valid whitespace in HTTP field values.
    clean_text(std::str::from_utf8(value.as_bytes()).ok()?, 256)
}

fn clean_text(text: &str, max: usize) -> Option<String> {
    let safe: String = text
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let value: String = safe
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(max)
        .collect();
    (!value.is_empty()).then_some(value)
}

fn html_title(bytes: &[u8]) -> Option<String> {
    fn tag_ends(tag: &str) -> Option<usize> {
        let mut quote = None;
        for (i, byte) in tag.bytes().enumerate() {
            match (quote, byte) {
                (Some(q), b) if q == b => quote = None,
                (None, b'\'' | b'"') => quote = Some(byte),
                (None, b'>') => return Some(i + 1),
                _ => {}
            }
        }
        None
    }
    fn closing(text: &str, tag: &str) -> Option<usize> {
        text.match_indices(tag).find_map(|(n, _)| {
            text.as_bytes()
                .get(n + tag.len())
                .filter(|b| **b == b'>' || b.is_ascii_whitespace())
                .map(|_| n)
        })
    }
    let text = String::from_utf8_lossy(bytes);
    let lower = text.to_ascii_lowercase();
    let mut cursor = 0;
    while let Some(offset) = lower[cursor..].find('<') {
        let start = cursor + offset;
        let tag = &lower[start..];
        if let Some(comment) = tag.strip_prefix("<!--") {
            cursor = start + 4 + comment.find("-->")? + 3;
            continue;
        }
        let name = tag[1..]
            .split(|ch: char| ch.is_ascii_whitespace() || ch == '>' || ch == '/')
            .next()?;
        if name.is_empty() {
            cursor = start + 1;
            continue;
        }
        cursor = start + tag_ends(tag)?;
        match name {
            "title" => {
                let end = cursor + closing(&lower[cursor..], "</title")?;
                tag_ends(&lower[end..])?;
                return clean_text(&decode_entities(&text[cursor..end]), 256);
            }
            "script" | "style" | "textarea" | "xmp" | "iframe" => {
                let end = cursor + closing(&lower[cursor..], &format!("</{name}"))?;
                cursor = end + tag_ends(&lower[end..])?;
            }
            _ => {}
        }
    }
    None
}

fn decode_entities(mut text: &str) -> String {
    let mut out = String::new();
    while let Some((prefix, tail)) = text.split_once('&') {
        out.push_str(prefix);
        let entity = tail.bytes().take(16).position(|b| b == b';').and_then(|n| {
            Some((
                n,
                match &tail[..n] {
                    "amp" => '&',
                    "lt" => '<',
                    "gt" => '>',
                    "quot" => '"',
                    "apos" => '\'',
                    "nbsp" => ' ',
                    hex if hex.starts_with("#x") || hex.starts_with("#X") => {
                        char::from_u32(u32::from_str_radix(&hex[2..], 16).ok()?)?
                    }
                    decimal if decimal.starts_with('#') => {
                        char::from_u32(decimal[1..].parse().ok()?)?
                    }
                    _ => return None,
                },
            ))
        });
        if let Some((n, value)) = entity {
            out.push(value);
            text = &tail[n + 1..];
        } else {
            out.push('&');
            text = tail;
        }
    }
    out.push_str(text);
    out
}

pub(super) fn os_guess(ttl: u8) -> Option<&'static str> {
    match ttl {
        56..=64 => Some("Linux / Unix / macOS"),
        120..=128 => Some("Windows"),
        247..=255 => Some("Network device"),
        _ => None,
    }
}

pub(super) fn device_hint(ports: &[u16], vendor: Option<&str>) -> Option<&'static str> {
    let vendor = vendor.unwrap_or_default().to_ascii_lowercase();
    let has = |port| ports.contains(&port);
    if has(9100)
        || has(631)
        || ["brother industries", "seiko epson", "lexmark"]
            .iter()
            .any(|v| vendor.contains(v))
    {
        Some("Printer")
    } else if has(8006) {
        Some("Hypervisor (possibly Proxmox)")
    } else if has(554)
        || ["hikvision", "dahua", "axis communications"]
            .iter()
            .any(|v| vendor.contains(v))
    {
        Some("Camera / video device")
    } else if ["cisco", "mikrotik", "ubiquiti"]
        .iter()
        .any(|v| vendor.contains(v))
    {
        Some("Network equipment")
    } else if has(445) {
        Some("SMB file sharing")
    } else if has(1883) {
        Some("MQTT broker")
    } else {
        None
    }
}

#[cfg(test)]
#[path = "lan_details_tests.rs"]
mod tests;
