//! TCP port checks.

use std::{
    collections::BTreeSet,
    io,
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use tokio::{
    io::AsyncReadExt,
    net::{TcpStream, lookup_host},
    time::timeout,
};

use crate::scan_progress::{ScanEvent, stream_rows, validate_limits};

// Also used by the Common preset. Service names are hints, not identifications.
const COMMON_SERVICES: &[(u16, &str)] = &[
    (20, "ftp-data"),
    (21, "ftp"),
    (22, "ssh"),
    (23, "telnet"),
    (25, "smtp"),
    (53, "dns"),
    (80, "http"),
    (110, "pop3"),
    (111, "rpcbind"),
    (135, "msrpc"),
    (139, "netbios-ssn"),
    (143, "imap"),
    (389, "ldap"),
    (443, "https"),
    (445, "smb"),
    (465, "smtps"),
    (587, "submission"),
    (631, "ipp"),
    (636, "ldaps"),
    (993, "imaps"),
    (995, "pop3s"),
    (1433, "mssql"),
    (2049, "nfs"),
    (2375, "docker"),
    (3000, "http-alt"),
    (3306, "mysql"),
    (3389, "rdp"),
    (5000, "http-alt"),
    (5432, "postgresql"),
    (5900, "vnc"),
    (5985, "winrm"),
    (6379, "redis"),
    (8000, "http-alt"),
    (8080, "http-alt"),
    (8443, "https-alt"),
    (8888, "http-alt"),
    (9090, "http-alt"),
    (9200, "elasticsearch"),
    (27017, "mongodb"),
];

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum PortSelection {
    Custom { text: String },
    Common,
    WellKnown,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortScanRequest {
    pub host: String,
    pub ports: PortSelection,
    pub concurrency: usize,
    pub timeout_ms: u64,
    pub grab_banner: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum PortStatus {
    Open,
    Closed,
    TimedOut,
    Error,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortResult {
    pub port: u16,
    pub service: Option<&'static str>,
    pub status: PortStatus,
    pub latency_ms: u128,
    pub banner: Option<String>,
    pub error: Option<String>,
}

pub fn parse_ports(text: &str) -> Result<Vec<u16>, String> {
    // Bound the input and merge the ranges before expansion. Overlapping ranges
    // are expanded only once, even if a full range is repeated many times.
    if text.len() > 16_384 {
        return Err("Port list is too long (16,384 bytes maximum).".into());
    }
    fn port(text: &str) -> Option<u16> {
        let text = text.trim();
        if !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        text.parse().ok().filter(|port| *port > 0)
    }
    let mut ranges = BTreeSet::new();
    for term in text.split(',').map(str::trim) {
        let (first, last) = term.split_once('-').unwrap_or((term, term));
        let (Some(first), Some(last)) = (port(first), port(last)) else {
            return Err(format!(
                "Invalid port or range {term:?}; use ports 1–65535."
            ));
        };
        if first > last {
            return Err(format!("Port range {term:?} is reversed."));
        }
        ranges.insert((first, last));
    }
    let mut ports = Vec::new();
    let mut next = 1u32;
    for (first, last) in ranges {
        if u32::from(last) >= next {
            ports.extend(first.max(next as u16)..=last);
            next = u32::from(last) + 1;
        }
    }
    Ok(ports)
}

pub async fn scan(
    request: &PortScanRequest,
    mut emit: impl FnMut(ScanEvent<PortResult>) -> Result<(), String>,
) -> Result<(), String> {
    let limit = validate_limits(request.concurrency, request.timeout_ms, 128)?;
    let ports = match &request.ports {
        PortSelection::Custom { text } => parse_ports(text)?,
        PortSelection::Common => COMMON_SERVICES.iter().map(|&(port, _)| port).collect(),
        PortSelection::WellKnown => (1..=1023).collect(),
    };
    let host = request.host.trim();
    if host.is_empty() || host.len() > 253 {
        return Err("Enter a hostname or IP address (253 bytes maximum).".into());
    }
    let ip = match host.parse::<IpAddr>() {
        Ok(ip) => ip,
        Err(_) => timeout(Duration::from_secs(5), lookup_host((host, 0)))
            .await
            .map_err(|_| "Hostname lookup timed out.".to_owned())?
            .map_err(|error| format!("Could not resolve {host}: {error}"))?
            .next()
            .ok_or_else(|| format!("No addresses returned for {host}."))?
            .ip(),
    };
    emit(ScanEvent::Started {
        total: ports.len(),
        target: Some(ip),
    })?;
    stream_rows(
        ports
            .into_iter()
            .map(|port| probe(ip, port, limit, request.grab_banner)),
        request.concurrency,
        emit,
    )
    .await
}

#[derive(Clone, Copy)]
enum Banner {
    None,
    Generic,
    Ssh,
}

pub(crate) async fn probe(ip: IpAddr, port: u16, limit: Duration, banner: bool) -> PortResult {
    probe_port(
        ip,
        port,
        limit,
        if banner {
            Banner::Generic
        } else {
            Banner::None
        },
    )
    .await
}

pub(crate) async fn probe_ssh(ip: IpAddr, limit: Duration) -> PortResult {
    probe_port(ip, 22, limit, Banner::Ssh).await
}

async fn probe_port(ip: IpAddr, port: u16, limit: Duration, banner: Banner) -> PortResult {
    let started = Instant::now();
    let connection = timeout(limit, TcpStream::connect(SocketAddr::new(ip, port))).await;
    let mut result = PortResult {
        port,
        service: COMMON_SERVICES
            .binary_search_by_key(&port, |&(number, _)| number)
            .ok()
            .map(|i| COMMON_SERVICES[i].1),
        status: PortStatus::TimedOut,
        latency_ms: started.elapsed().as_millis(),
        banner: None,
        error: None,
    };
    match connection {
        Ok(Ok(mut stream)) => {
            result.status = PortStatus::Open;
            if matches!(banner, Banner::Ssh) {
                result.banner = timeout(
                    limit.min(Duration::from_millis(250)),
                    read_ssh_banner(&mut stream),
                )
                .await
                .ok()
                .flatten();
            } else if matches!(banner, Banner::Generic) {
                let mut bytes = [0; 256];
                if let Ok(Ok(n)) = timeout(
                    limit.min(Duration::from_millis(250)),
                    stream.read(&mut bytes),
                )
                .await
                {
                    let text = String::from_utf8_lossy(&bytes[..n]);
                    let text: String = text
                        .trim()
                        .chars()
                        .map(|ch| if ch.is_control() { ' ' } else { ch })
                        .collect();
                    result.banner = (!text.is_empty()).then_some(text);
                }
            }
        }
        Ok(Err(error)) => match error.kind() {
            io::ErrorKind::ConnectionRefused => result.status = PortStatus::Closed,
            io::ErrorKind::TimedOut => {}
            _ => {
                result.status = PortStatus::Error;
                result.error = Some(error.to_string());
            }
        },
        Err(_) => {}
    }
    result
}

async fn read_ssh_banner(stream: &mut TcpStream) -> Option<String> {
    let mut bytes = [0; 1024];
    let mut offset = 0;
    while offset < bytes.len() {
        let read = stream.read(&mut bytes[offset..]).await.ok()?;
        if read == 0 {
            break;
        }
        offset += read;
        if let Some(banner) = ssh_banner(&bytes[..offset]) {
            return Some(banner);
        }
    }
    None
}

fn ssh_banner(bytes: &[u8]) -> Option<String> {
    for line in bytes.split_inclusive(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\n")?;
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let line = std::str::from_utf8(line).ok()?;
        if !line.starts_with("SSH-") {
            continue;
        }
        let rest = line
            .strip_prefix("SSH-2.0-")
            .or_else(|| line.strip_prefix("SSH-1.99-"))?;
        return (line.len() <= 253
            && rest
                .split(' ')
                .next()
                .is_some_and(|version| !version.is_empty() && !version.contains('-'))
            && line.bytes().all(|b| b == b' ' || b.is_ascii_graphic()))
        .then(|| line.to_owned());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::time::Duration;
    use tokio::{io::AsyncWriteExt, net::TcpListener};

    #[test]
    fn ssh_banner_requires_a_complete_valid_identification_line() {
        assert_eq!(
            ssh_banner(b"pre-login notice\r\nSSH-2.0-OpenSSH_9.9 test\r\n\0\x14").as_deref(),
            Some("SSH-2.0-OpenSSH_9.9 test")
        );
        assert_eq!(ssh_banner(b"SSH-2.0-incomplete"), None);
        assert_eq!(ssh_banner(b"SSH-2.0-\r\n"), None);
        assert_eq!(ssh_banner(b"SSH-2.0-bad\x1b[31m\r\n"), None);
        assert_eq!(ssh_banner(b"HTTP/1.1 200 OK\r\n"), None);
    }

    #[test]
    fn parses_inclusive_ranges_and_deduplicates() {
        assert_eq!(
            parse_ports("443, 80-82, 81, 22").unwrap(),
            [22, 80, 81, 82, 443]
        );
        for bad in ["", "0", "65536", "80-79", "80,", "22,,80", "22-", "+80"] {
            assert!(parse_ports(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[tokio::test]
    #[ignore = "uses TCP sockets on loopback"]
    async fn scans_loopback_and_reads_a_passive_banner() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            conn.write_all(b"hello\r\n").await.unwrap();
        });
        let request = PortScanRequest {
            host: "127.0.0.1".into(),
            ports: PortSelection::Custom {
                text: port.to_string(),
            },
            concurrency: 1,
            timeout_ms: 1_000,
            grab_banner: true,
        };
        let mut updates = Vec::new();
        scan(&request, |event| {
            updates.push(event);
            Ok(())
        })
        .await
        .unwrap();
        server.await.unwrap();
        assert!(matches!(&updates[0], ScanEvent::Started { total: 1, .. }));
        let ScanEvent::Rows { rows } = &updates[1] else {
            panic!("expected results")
        };
        assert_eq!(rows[0].status, PortStatus::Open);
        assert_eq!(rows[0].banner.as_deref(), Some("hello"));
        assert_eq!(
            probe(
                Ipv4Addr::LOCALHOST.into(),
                port,
                Duration::from_secs(1),
                false
            )
            .await
            .status,
            PortStatus::Closed
        );
    }
}
