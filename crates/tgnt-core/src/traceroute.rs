//! Route tracing and per-hop measurements.

use std::collections::HashMap;
use std::io;
use std::mem::{size_of, size_of_val};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::time::Duration;

use futures_util::future::join_all;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{
    io::{Interest, unix::AsyncFd},
    time::{self, Instant},
};

use crate::{
    dns,
    ping::{Family, Stats, resolve_target},
};

const TRACE_PORT: u16 = 33434;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceRequest {
    pub host: String,
    pub family: Family,
    pub max_hops: u8,
    pub cycles: u8,
    pub probes_per_hop: u8,
    pub timeout_ms: u64,
    pub reverse_dns: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Outcome {
    Hop,
    Destination,
    Unreachable,
    Timeout,
    Error,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Probe {
    pub ip: Option<IpAddr>,
    pub hostname: Option<String>,
    pub rtt_ms: Option<f64>,
    pub outcome: Outcome,
    pub detail: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Hop {
    pub address: IpAddr,
    pub ttl: u8,
    pub cycle: u8,
    pub probes: Vec<Probe>,
    pub stats: Stats,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceResult {
    pub address: IpAddr,
    pub reached: bool,
}

/// Trace with ordinary UDP datagrams and Linux's IP(V6)_RECVERR queue.
/// Each probe owns its socket to avoid attributing a late error to a new TTL.
/// Repeated mode aggregates response latency and loss by TTL, not by router.
pub async fn trace(
    request: TraceRequest,
    mut update: impl FnMut(Hop) -> bool,
) -> Result<TraceResult, String> {
    if !(1..=64).contains(&request.max_hops)
        || !(1..=50).contains(&request.cycles)
        || !(1..=3).contains(&request.probes_per_hop)
        || !(100..=5000).contains(&request.timeout_ms)
    {
        return Err(
            "Use 1–64 hops, 1–50 cycles, 1–3 probes per hop, and a timeout of 100–5000 ms.".into(),
        );
    }
    let address = resolve_target(&request.host, request.family, TRACE_PORT).await?;
    let timeout = Duration::from_millis(request.timeout_ms);
    let mut stats = vec![Stats::default(); usize::from(request.max_hops)];
    let mut names = HashMap::new();
    let mut result = TraceResult {
        address: address.ip(),
        reached: false,
    };
    for cycle in 1..=request.cycles {
        for ttl in 1..=request.max_hops {
            let mut probes =
                join_all((0..request.probes_per_hop).map(|_| probe(address, ttl, timeout)))
                    .await
                    .into_iter()
                    .collect::<Result<Vec<_>, _>>()?;
            if request.reverse_dns {
                let mut unknown = Vec::new();
                for ip in probes.iter().filter_map(|probe| probe.ip) {
                    if !names.contains_key(&ip) && !unknown.contains(&ip) {
                        unknown.push(ip);
                    }
                }
                names.extend(
                    join_all(
                        unknown
                            .into_iter()
                            .map(async |ip| (ip, reverse_name(ip).await)),
                    )
                    .await,
                );
                for probe in &mut probes {
                    probe.hostname = probe.ip.and_then(|ip| names.get(&ip).cloned().flatten());
                }
            }
            let reached = probes
                .iter()
                .any(|probe| probe.outcome == Outcome::Destination);
            result.reached |= reached;
            let stats = &mut stats[usize::from(ttl - 1)];
            for probe in &probes {
                stats.record(probe.rtt_ms);
            }
            if !update(Hop {
                address: result.address,
                ttl,
                cycle,
                probes,
                stats: *stats,
            }) {
                return Ok(result);
            }
            if reached {
                break;
            }
        }
        if cycle < request.cycles {
            time::sleep(Duration::from_secs(1)).await;
        }
    }
    Ok(result)
}

async fn reverse_name(ip: IpAddr) -> Option<String> {
    let address = ip.to_string();
    let result = time::timeout(
        Duration::from_millis(750),
        dns::lookup(&address, &[], &dns::Resolver::System, dns::Protocol::Udp),
    )
    .await
    .ok()?
    .ok()?;
    result
        .answers
        .into_iter()
        .flat_map(|answer| answer.records)
        .find(|record| record.record_type == "PTR")
        .map(|record| record.value)
}

async fn probe(target: SocketAddr, ttl: u8, timeout: Duration) -> Result<Probe, String> {
    let socket = trace_socket(target, ttl)
        .map_err(|error| format!("Cannot configure native UDP traceroute: {error}"))?;
    let started = Instant::now();
    let response = time::timeout(timeout, async {
        socket
            .async_io(Interest::WRITABLE, |socket| socket.send(b"TGNT trace"))
            .await?;
        loop {
            let mut ready = socket.ready(Interest::READABLE | Interest::ERROR).await?;
            if let Ok(result) = ready.try_io(|fd| receive_probe(fd.get_ref(), target)) {
                break result;
            }
        }
    })
    .await;
    let (outcome, ip, detail) = match response {
        Ok(Ok(details)) => details,
        Ok(Err(error)) => (Outcome::Error, None, Some(error.to_string())),
        Err(_) => (Outcome::Timeout, None, None),
    };
    let rtt_ms = (!matches!(outcome, Outcome::Timeout | Outcome::Error))
        .then(|| started.elapsed().as_secs_f64() * 1000.0);
    Ok(Probe {
        ip,
        hostname: None,
        rtt_ms,
        outcome,
        detail,
    })
}

fn trace_socket(target: SocketAddr, ttl: u8) -> io::Result<AsyncFd<Socket>> {
    let socket = Socket::new(
        Domain::for_address(target),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    let (level, option) = error_option(target.is_ipv6());
    let value: libc::c_int = 1;
    // SAFETY: value points to a c_int for the duration of setsockopt.
    let status = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            (&value as *const libc::c_int).cast(),
            size_of_val(&value) as libc::socklen_t,
        )
    };
    if status < 0 {
        return Err(io::Error::last_os_error());
    }
    if target.is_ipv6() {
        socket.set_unicast_hops_v6(ttl.into())?;
    } else {
        socket.set_ttl_v4(ttl.into())?;
    }
    socket.set_nonblocking(true)?;
    socket.connect(&target.into())?;
    // SAFETY: this owned, nonblocking Socket keeps the same fd for its lifetime.
    Ok(unsafe { AsyncFd::register(socket)? })
}

fn error_option(v6: bool) -> (libc::c_int, libc::c_int) {
    if v6 {
        (libc::IPPROTO_IPV6, libc::IPV6_RECVERR)
    } else {
        (libc::IPPROTO_IP, libc::IP_RECVERR)
    }
}

type Response = (Outcome, Option<IpAddr>, Option<String>);

fn receive_probe(socket: &Socket, target: SocketAddr) -> io::Result<Response> {
    match receive_error(socket, target) {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            // Some destinations answer the UDP payload instead of returning port unreachable.
            socket.recv(&mut [std::mem::MaybeUninit::uninit(); 1])?;
            Ok((Outcome::Destination, Some(target.ip()), None))
        }
        result => result,
    }
}

fn receive_error(socket: &Socket, target: SocketAddr) -> io::Result<Response> {
    let (level, option) = error_option(target.is_ipv6());
    // An array of words gives cmsghdr the alignment CMSG macros require.
    let mut control = [0usize; 32];
    let mut payload = [0u8; 32];
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    // SAFETY: zero is the default/null value of all msghdr fields.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = size_of_val(&control);
    // SAFETY: message refers only to writable stack buffers of the declared lengths.
    if unsafe {
        libc::recvmsg(
            socket.as_raw_fd(),
            &mut message,
            libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if message.msg_flags & libc::MSG_CTRUNC != 0 {
        return Err(io::Error::other("Truncated UDP error queue response"));
    }
    // SAFETY: recvmsg populated the control buffer and reported its size. The
    // libc iterator finds complete headers; check the declared payload size before reading.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            let entry = &*header;
            let start = header as usize - control.as_ptr() as usize;
            if entry.cmsg_len > message.msg_controllen - start {
                break;
            }
            let header_len = libc::CMSG_LEN(0) as usize;
            if entry.cmsg_level == level
                && entry.cmsg_type == option
                && entry.cmsg_len >= header_len + size_of::<libc::sock_extended_err>()
            {
                let data = libc::CMSG_DATA(header);
                let error = data.cast::<libc::sock_extended_err>().read_unaligned();
                let addr_len = entry.cmsg_len - header_len - size_of_val(&error);
                let offender = error_address(data.add(size_of_val(&error)), addr_len);
                if let Some(mut outcome) = classify(
                    target.is_ipv6(),
                    error.ee_origin,
                    error.ee_type,
                    error.ee_code,
                ) {
                    if outcome == Outcome::Destination && offender != Some(target.ip()) {
                        outcome = Outcome::Unreachable;
                    }
                    let detail = (outcome == Outcome::Unreachable)
                        .then(|| format!("ICMP type {}, code {}", error.ee_type, error.ee_code));
                    return Ok((outcome, offender, detail));
                }
                return Ok((
                    Outcome::Error,
                    offender,
                    Some(io::Error::from_raw_os_error(error.ee_errno as i32).to_string()),
                ));
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
    }
    Err(io::Error::other(
        "UDP error queue response had no ICMP details",
    ))
}

/// SAFETY: data must point to addr_len readable bytes of an offender sockaddr.
unsafe fn error_address(data: *const u8, addr_len: usize) -> Option<IpAddr> {
    if addr_len < size_of::<libc::sa_family_t>() {
        return None;
    }
    // SAFETY: the requested layouts are bounded by addr_len and accept any bit pattern.
    unsafe {
        match i32::from(data.cast::<libc::sa_family_t>().read_unaligned()) {
            libc::AF_INET if addr_len >= size_of::<libc::sockaddr_in>() => {
                let addr = data.cast::<libc::sockaddr_in>().read_unaligned();
                Some(Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes()).into())
            }
            libc::AF_INET6 if addr_len >= size_of::<libc::sockaddr_in6>() => {
                let addr = data.cast::<libc::sockaddr_in6>().read_unaligned();
                Some(Ipv6Addr::from(addr.sin6_addr.s6_addr).into())
            }
            _ => None,
        }
    }
}

fn classify(v6: bool, origin: u8, kind: u8, code: u8) -> Option<Outcome> {
    match (v6, origin, kind, code) {
        (false, libc::SO_EE_ORIGIN_ICMP, 11, 0) | (true, libc::SO_EE_ORIGIN_ICMP6, 3, 0) => {
            Some(Outcome::Hop)
        }
        (false, libc::SO_EE_ORIGIN_ICMP, 3, 3) | (true, libc::SO_EE_ORIGIN_ICMP6, 1, 4) => {
            Some(Outcome::Destination)
        }
        (false, libc::SO_EE_ORIGIN_ICMP, 3, _) | (true, libc::SO_EE_ORIGIN_ICMP6, 1, _) => {
            Some(Outcome::Unreachable)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_time_exceeded_destination_and_other_unreachable_errors() {
        // Linux sock_extended_err origins: 2 = ICMP, 3 = ICMPv6.
        assert_eq!(classify(false, 2, 11, 0), Some(Outcome::Hop));
        assert_eq!(classify(false, 2, 3, 3), Some(Outcome::Destination));
        assert_eq!(classify(false, 2, 3, 13), Some(Outcome::Unreachable));
        assert_eq!(classify(true, 3, 3, 0), Some(Outcome::Hop));
        assert_eq!(classify(true, 3, 1, 4), Some(Outcome::Destination));
        assert_eq!(classify(true, 3, 1, 1), Some(Outcome::Unreachable));
        assert_eq!(classify(true, 2, 3, 3), None);
        assert_eq!(classify(false, 2, 11, 1), None);
    }

    #[tokio::test]
    #[ignore = "requires IPv4/IPv6 loopback ICMP error delivery"]
    async fn reaches_loopback_and_aggregates_cycles() {
        for host in ["127.0.0.1", "::1"] {
            let mut updates = Vec::new();
            let result = trace(
                TraceRequest {
                    host: host.into(),
                    family: Family::Auto,
                    max_hops: 2,
                    cycles: 2,
                    probes_per_hop: 1,
                    timeout_ms: 500,
                    reverse_dns: false,
                },
                |hop| {
                    updates.push(hop);
                    true
                },
            )
            .await
            .unwrap();
            assert_eq!(result.address.to_string(), host);
            assert_eq!(updates.len(), 2);
            assert_eq!(updates[1].ttl, 1);
            assert_eq!(updates[1].stats.received, 2);
            assert_eq!(updates[1].probes[0].outcome, Outcome::Destination);
        }
    }
}
