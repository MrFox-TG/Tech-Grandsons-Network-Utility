//! ICMP latency and continuous measurements.

use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{
    io::unix::AsyncFd,
    net::lookup_host,
    time::{self, Instant},
};

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    Auto,
    V4,
    V6,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PingRequest {
    pub host: String,
    pub family: Family,
    /// None runs until the caller cancels or stops accepting updates.
    pub count: Option<u32>,
    pub interval_ms: u64,
    pub size: usize,
    pub timeout_ms: u64,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Stats {
    pub sent: u64,
    pub received: u64,
    pub loss_percent: f64,
    pub min_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<f64>,
    /// Mean absolute difference between consecutive successful replies.
    pub jitter_ms: Option<f64>,
    #[serde(skip)]
    previous_ms: Option<f64>,
}

impl Stats {
    pub(crate) fn record(&mut self, rtt: Option<f64>) {
        self.sent += 1;
        if let Some(rtt) = rtt {
            self.received += 1;
            self.min_ms = Some(self.min_ms.map_or(rtt, |min| min.min(rtt)));
            self.max_ms = Some(self.max_ms.map_or(rtt, |max| max.max(rtt)));
            let avg = self.avg_ms.unwrap_or(rtt);
            self.avg_ms = Some(avg + (rtt - avg) / self.received as f64);
            if let Some(previous) = self.previous_ms.replace(rtt) {
                let delta = (rtt - previous).abs();
                let jitter = self.jitter_ms.unwrap_or(delta);
                self.jitter_ms = Some(jitter + (delta - jitter) / (self.received - 1) as f64);
            }
        }
        self.loss_percent = 100.0 * (self.sent - self.received) as f64 / self.sent as f64;
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PingUpdate {
    pub address: IpAddr,
    pub raw_socket: bool,
    pub sequence: u64,
    pub rtt_ms: Option<f64>,
    pub error: Option<String>,
    pub stats: Stats,
}

/// Run one probe at a time; interval is the minimum time between probe starts.
/// Dropping the future cancels immediately, including DNS and socket I/O waits.
pub async fn ping(
    request: PingRequest,
    mut update: impl FnMut(PingUpdate) -> bool,
) -> Result<Stats, String> {
    if request
        .count
        .is_some_and(|count| !(1..=10_000).contains(&count))
    {
        return Err("Count must be in 1–10000, or omitted for continuous ping.".into());
    }
    if !(100..=60_000).contains(&request.interval_ms)
        || !(10..=30_000).contains(&request.timeout_ms)
        || request.size > 65_000
    {
        return Err("Use an interval of 100–60000 ms, a timeout of 10–30000 ms, and a payload of 0–65000 bytes.".into());
    }
    let address = resolve_target(&request.host, request.family, 0).await?;
    let (socket, raw) = ping_socket(address)?;
    let v6 = address.is_ipv6();
    static NEXT_ID: AtomicU16 = AtomicU16::new(0);
    let id = (std::process::id() as u16).wrapping_add(NEXT_ID.fetch_add(1, Ordering::Relaxed));
    let mut stats = Stats::default();
    let mut buffer = vec![MaybeUninit::<u8>::uninit(); request.size + 68];
    while request
        .count
        .is_none_or(|count| stats.sent < u64::from(count))
    {
        let sequence = stats.sent + 1;
        let seq = sequence as u16;
        let packet = echo_request(v6, id, seq, request.size);
        let started = Instant::now();
        let result = time::timeout(Duration::from_millis(request.timeout_ms), async {
            socket
                .async_io(tokio::io::Interest::WRITABLE, |socket| socket.send(&packet))
                .await?;
            loop {
                let len = socket
                    .async_io(tokio::io::Interest::READABLE, |socket| {
                        socket.recv(&mut buffer)
                    })
                    .await?;
                // SAFETY: recv initialized exactly the returned number of bytes.
                let reply =
                    unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), len) };
                if is_reply(reply, v6, raw, id, seq) {
                    return Ok::<_, io::Error>(started.elapsed().as_secs_f64() * 1000.0);
                }
            }
        })
        .await;
        let (rtt_ms, error) = match result {
            Ok(Ok(rtt)) => (Some(rtt), None),
            Ok(Err(error)) => (None, Some(error.to_string())),
            Err(_) => (None, None),
        };
        stats.record(rtt_ms);
        if !update(PingUpdate {
            address: address.ip(),
            raw_socket: raw,
            sequence,
            rtt_ms,
            error,
            stats,
        }) {
            break;
        }
        if request
            .count
            .is_none_or(|count| stats.sent < u64::from(count))
        {
            time::sleep_until(started + Duration::from_millis(request.interval_ms)).await;
        }
    }
    Ok(stats)
}

fn ping_socket(address: SocketAddr) -> Result<(AsyncFd<Socket>, bool), String> {
    let domain = Domain::for_address(address);
    let protocol = if address.is_ipv6() {
        Protocol::ICMPV6
    } else {
        Protocol::ICMPV4
    };
    let (socket, raw) = match Socket::new(domain, Type::DGRAM, Some(protocol)) {
        Ok(socket) => (socket, false),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            let socket = Socket::new(domain, Type::RAW, Some(protocol)).map_err(|raw_error| format!(
                "ICMP socket permission denied ({error}; raw socket: {raw_error}). Ask an administrator to include your group in net.ipv4.ping_group_range (for IPv4 and IPv6), or grant a trusted installation CAP_NET_RAW with sudo setcap cap_net_raw=ep /path/to/tg-network-toolkit."
            ))?;
            (socket, true)
        }
        Err(error) => return Err(format!("Cannot open ICMP socket: {error}")),
    };
    socket
        .set_nonblocking(true)
        .and_then(|()| socket.connect(&address.into()))
        .map_err(|error| format!("Cannot connect ICMP socket to {}: {error}", address.ip()))?;
    // SAFETY: this owned, nonblocking Socket keeps the same fd for its lifetime.
    unsafe { AsyncFd::register(socket) }
        .map(|socket| (socket, raw))
        .map_err(|error| format!("Cannot monitor ICMP socket: {error}"))
}

pub(crate) async fn resolve_target(
    host: &str,
    family: Family,
    port: u16,
) -> Result<SocketAddr, String> {
    let host = host.trim();
    if host.is_empty()
        || host.len() > 253
        || host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "/\\@?#[]".contains(c))
    {
        return Err("Enter a hostname or an IP address, not a URL or port.".into());
    }
    let mut addresses = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else if let Some((ip, zone)) = host.split_once('%') {
        let ip = ip
            .parse()
            .map_err(|_| "An interface scope requires an IPv6 address.")?;
        let scope = match zone.parse::<u32>() {
            Ok(scope) => scope,
            Err(_) => {
                let name = std::ffi::CString::new(zone).map_err(|_| "Invalid interface scope.")?;
                // SAFETY: name is a valid nul-terminated C string for this call.
                unsafe { libc::if_nametoindex(name.as_ptr()) }
            }
        };
        if scope == 0 {
            return Err(format!("Invalid or unknown IPv6 interface scope: {zone}"));
        }
        vec![SocketAddrV6::new(ip, port, 0, scope).into()]
    } else {
        if host.contains(':') {
            return Err("Enter a hostname or an IP address, not a URL or port.".into());
        }
        time::timeout(Duration::from_secs(5), lookup_host((host, port)))
            .await
            .map_err(|_| "Hostname resolution timed out.")?
            .map_err(|error| format!("Cannot resolve {host}: {error}"))?
            .collect()
    };
    addresses
        .drain(..)
        .find(|addr| {
            let ip = addr.ip();
            !ip.is_unspecified()
                && !ip.is_multicast()
                && ip != std::net::Ipv4Addr::BROADCAST
                && match family {
                    Family::Auto => true,
                    Family::V4 => addr.is_ipv4(),
                    Family::V6 => addr.is_ipv6(),
                }
        })
        .ok_or_else(|| format!("No unicast address for {host} in the selected IP family."))
}

fn echo_request(v6: bool, id: u16, sequence: u16, size: usize) -> Vec<u8> {
    let mut packet = vec![0; size + 8];
    packet[0] = if v6 { 128 } else { 8 };
    packet[4..6].copy_from_slice(&id.to_be_bytes());
    packet[6..8].copy_from_slice(&sequence.to_be_bytes());
    // Linux fills the checksum for ICMP datagrams and raw ICMPv6 sockets.
    if !v6 {
        let checksum = checksum(&packet);
        packet[2..4].copy_from_slice(&checksum.to_be_bytes());
    }
    packet
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = bytes
        .chunks(2)
        .map(|chunk| {
            u32::from(u16::from_be_bytes([
                chunk[0],
                chunk.get(1).copied().unwrap_or(0),
            ]))
        })
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn is_reply(reply: &[u8], v6: bool, raw: bool, id: u16, sequence: u16) -> bool {
    let reply = if raw && !v6 {
        let Some(&byte) = reply.first() else {
            return false;
        };
        let words = byte & 0xf;
        if byte >> 4 != 4 || words < 5 {
            return false;
        }
        reply.get(usize::from(words) * 4..).unwrap_or_default()
    } else {
        reply
    };
    // Datagram sockets demultiplex by the identifier assigned by Linux.
    reply.len() >= 8
        && reply[0] == if v6 { 129 } else { 0 }
        && reply[1] == 0
        && (!raw || reply[4..6] == id.to_be_bytes())
        && reply[6..8] == sequence.to_be_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarizes_replies_losses_and_successive_latency_deltas() {
        let mut stats = Stats::default();
        assert_eq!(stats.loss_percent, 0.0);
        for sample in [Some(8.0), None, Some(14.0), Some(11.0)] {
            stats.record(sample);
        }
        assert_eq!((stats.sent, stats.received), (4, 3));
        assert_eq!(stats.loss_percent, 25.0);
        assert_eq!(
            (stats.min_ms, stats.avg_ms, stats.max_ms, stats.jitter_ms),
            (Some(8.0), Some(11.0), Some(14.0), Some(4.5))
        );
        let mut losses = Stats::default();
        losses.record(None);
        assert_eq!(losses.loss_percent, 100.0);
        assert_eq!(losses.avg_ms, None);
    }

    #[test]
    fn encodes_echo_headers_and_checks_raw_ipv4_replies() {
        let mut packet = echo_request(false, 2, 7, 3);
        assert_eq!(packet.len(), 11);
        assert_eq!(packet[..2], [8, 0]);
        assert_eq!(checksum(&packet), 0);
        assert_eq!(echo_request(true, 1, 7, 0)[0], 128);
        packet[0] = 0;
        let mut raw = vec![0; 24];
        raw[0] = 0x46;
        raw.extend_from_slice(&packet);
        assert!(is_reply(&raw, false, true, 2, 7));
        assert!(!is_reply(&raw, false, true, 2, 8));
        assert!(!is_reply(&raw[..20], false, true, 2, 7));
        assert!(!is_reply(&raw, false, true, 1, 7));
        assert!(is_reply(&packet, false, false, 1, 7));
    }

    #[tokio::test]
    #[ignore = "requires Linux ICMP socket permission and loopback"]
    async fn stops_continuous_loopback_ping_when_the_consumer_closes() {
        let stats = ping(
            PingRequest {
                host: "127.0.0.1".into(),
                family: Family::V4,
                count: None,
                interval_ms: 100,
                size: 0,
                timeout_ms: 500,
            },
            |update| update.sequence < 3,
        )
        .await
        .unwrap();
        assert_eq!((stats.sent, stats.received), (3, 3));
    }

    #[tokio::test]
    #[ignore = "requires Linux ICMP socket permission and IPv4/IPv6 loopback"]
    async fn pings_ipv4_and_ipv6_loopback() {
        for host in ["127.0.0.1", "::1"] {
            let stats = ping(
                PingRequest {
                    host: host.into(),
                    family: Family::Auto,
                    count: Some(2),
                    interval_ms: 100,
                    size: 23,
                    timeout_ms: 500,
                },
                |_| true,
            )
            .await
            .unwrap();
            assert_eq!(stats.received, 2, "{host}");
        }
    }
}
