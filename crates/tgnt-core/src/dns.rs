//! Interactive DNS queries and reverse lookups.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use futures_util::future::join_all;
use hickory_resolver::{
    config::{CLOUDFLARE, GOOGLE, QUAD9},
    net::{
        client::{Client, ClientHandle},
        runtime::TokioRuntimeProvider,
        tcp::TcpClientStream,
        udp::UdpClientStream,
    },
    proto::{
        op::{DnsResponse, ResponseCode},
        rr::{DNSClass, Name, RecordType},
    },
    system_conf::read_system_conf,
};
use serde::{Deserialize, Serialize};

const DNS_PORT: u16 = 53;
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_CUSTOM_RESOLVERS: usize = 8;

/// Query types supported by the lookup UI.
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum DnsType {
    A,
    Aaaa,
    Cname,
    Mx,
    Ns,
    Txt,
    Soa,
    Srv,
    Caa,
    Ptr,
}

impl From<DnsType> for RecordType {
    fn from(value: DnsType) -> Self {
        match value {
            DnsType::A => Self::A,
            DnsType::Aaaa => Self::AAAA,
            DnsType::Cname => Self::CNAME,
            DnsType::Mx => Self::MX,
            DnsType::Ns => Self::NS,
            DnsType::Txt => Self::TXT,
            DnsType::Soa => Self::SOA,
            DnsType::Srv => Self::SRV,
            DnsType::Caa => Self::CAA,
            DnsType::Ptr => Self::PTR,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Resolver {
    System,
    Cloudflare,
    Google,
    Quad9,
    Custom { ips: Vec<String> },
}

impl Resolver {
    fn kind(&self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Cloudflare => "cloudflare",
            Self::Google => "google",
            Self::Quad9 => "quad9",
            Self::Custom { .. } => "custom",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Udp,
    Tcp,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LookupRequest {
    pub name: String,
    pub record_types: Vec<DnsType>,
    pub resolver: Resolver,
    pub protocol: Protocol,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LookupResult {
    pub query_name: String,
    pub resolver: &'static str,
    pub protocol: Protocol,
    pub elapsed_ms: u128,
    pub answers: Vec<Answer>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Answer {
    pub record_type: String,
    /// The server which supplied this answer, or `None` if no server responded.
    pub resolver_ip: Option<IpAddr>,
    pub protocol: Protocol,
    pub elapsed_ms: u128,
    pub status: String,
    pub error: Option<String>,
    pub records: Vec<DnsRecord>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsRecord {
    pub name: String,
    pub record_type: String,
    pub ttl: u32,
    pub value: String,
}

/// Query the answer section without a local cache or search suffixes. IP literals
/// always generate one PTR question. UDP retries over TCP if the answer is truncated.
/// Each record type reports its own outcome, so one error cannot hide other answers.
pub async fn lookup(
    name: &str,
    record_types: &[DnsType],
    resolver: &Resolver,
    protocol: Protocol,
) -> Result<LookupResult, String> {
    let types = record_types
        .iter()
        .copied()
        .map(RecordType::from)
        .collect::<Vec<_>>();
    let (name, types) = parse_question(name, &types)?;
    let servers = resolver_ips(resolver)?;
    let started = Instant::now();
    let answers = join_all(
        types
            .into_iter()
            .map(|kind| ask_servers(&name, kind, &servers, protocol)),
    )
    .await;
    Ok(LookupResult {
        query_name: name.to_ascii(),
        resolver: resolver.kind(),
        protocol,
        elapsed_ms: started.elapsed().as_millis(),
        answers,
    })
}

fn resolver_ips(resolver: &Resolver) -> Result<Vec<IpAddr>, String> {
    match resolver {
        Resolver::System => {
            let (config, _) = read_system_conf()
                .map_err(|error| format!("Cannot read system DNS configuration: {error}"))?;
            Ok(config
                .name_servers()
                .iter()
                .map(|server| server.ip)
                .collect())
        }
        Resolver::Cloudflare => Ok(CLOUDFLARE.ips.to_vec()),
        Resolver::Google => Ok(GOOGLE.ips.to_vec()),
        Resolver::Quad9 => Ok(QUAD9.ips.to_vec()),
        Resolver::Custom { ips } => {
            if !(1..=MAX_CUSTOM_RESOLVERS).contains(&ips.len()) {
                return Err(format!(
                    "Enter 1 to {MAX_CUSTOM_RESOLVERS} custom resolver IPs."
                ));
            }
            let mut addresses = Vec::new();
            for value in ips {
                let address = value
                    .trim()
                    .parse::<IpAddr>()
                    .map_err(|_| format!("Invalid resolver IP: {value}"))?;
                if address.is_unspecified() || address.is_multicast() {
                    return Err(format!("Resolver IP must be unicast: {value}"));
                }
                if !addresses.contains(&address) {
                    addresses.push(address);
                }
            }
            Ok(addresses)
        }
    }
}

async fn ask_servers(
    name: &Name,
    kind: RecordType,
    servers: &[IpAddr],
    protocol: Protocol,
) -> Answer {
    let started = Instant::now();
    let mut last_response = None;
    let mut errors = Vec::new();
    for &ip in servers {
        let addr = SocketAddr::new(ip, DNS_PORT);
        match exchange(addr, name, kind, protocol).await {
            Ok((response, transport)) => {
                let done = matches!(
                    response.metadata.response_code,
                    ResponseCode::NoError | ResponseCode::NXDomain
                );
                last_response = Some((response, ip, transport));
                if done {
                    break;
                }
            }
            Err(error) => errors.push(format!("{addr}: {error}")),
        }
    }
    let elapsed_ms = started.elapsed().as_millis();
    if let Some((response, ip, protocol)) = last_response {
        let status = match response.metadata.response_code {
            ResponseCode::NoError => "NOERROR".into(),
            ResponseCode::NXDomain => "NXDOMAIN".into(),
            ResponseCode::ServFail => "SERVFAIL".into(),
            ResponseCode::Refused => "REFUSED".into(),
            code => code.to_string(),
        };
        let records = answer_records(&response.answers);
        Answer {
            record_type: kind.to_string(),
            resolver_ip: Some(ip),
            protocol,
            elapsed_ms,
            status,
            error: None,
            records,
        }
    } else {
        let error = if errors.is_empty() {
            "No resolver addresses available.".into()
        } else {
            errors.join("; ")
        };
        Answer {
            record_type: kind.to_string(),
            resolver_ip: None,
            protocol,
            elapsed_ms,
            status: "No response".into(),
            error: Some(error),
            records: Vec::new(),
        }
    }
}

fn answer_records(records: &[hickory_resolver::proto::rr::Record]) -> Vec<DnsRecord> {
    records
        .iter()
        .map(|record| DnsRecord {
            name: record.name.to_ascii(),
            record_type: record.record_type().to_string(),
            ttl: record.ttl,
            value: record.data.to_string(),
        })
        .collect()
}

// LAN discovery drops timed-out lookups; don't leave their transport tasks running.
struct AbortTransport(tokio::task::JoinHandle<()>);

impl Drop for AbortTransport {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn exchange(
    addr: SocketAddr,
    name: &Name,
    kind: RecordType,
    protocol: Protocol,
) -> Result<(DnsResponse, Protocol), String> {
    if protocol == Protocol::Udp {
        let sender = UdpClientStream::builder(addr, TokioRuntimeProvider::default())
            .with_timeout(Some(ATTEMPT_TIMEOUT))
            .build();
        let (mut client, background) = Client::<TokioRuntimeProvider>::from_sender(sender);
        let _task = AbortTransport(tokio::spawn(background));
        let response = client.query(name.clone(), DNSClass::IN, kind).await;
        let response = response.map_err(|error| error.to_string())?;
        if !response.metadata.truncation {
            return Ok((response, Protocol::Udp));
        }
    }
    let (connect, sender) = TcpClientStream::new(
        addr,
        None,
        Some(ATTEMPT_TIMEOUT),
        TokioRuntimeProvider::default(),
    );
    let stream = connect
        .await
        .map_err(|error| format!("TCP connect: {error}"))?;
    let (mut client, background) =
        Client::<TokioRuntimeProvider>::with_timeout(stream, sender, ATTEMPT_TIMEOUT);
    let _task = AbortTransport(tokio::spawn(background));
    let response = client.query(name.clone(), DNSClass::IN, kind).await;
    let response = response.map_err(|error| format!("TCP query: {error}"))?;
    if response.metadata.truncation {
        return Err("Truncated TCP response".into());
    }
    Ok((response, Protocol::Tcp))
}

fn parse_question(name: &str, types: &[RecordType]) -> Result<(Name, Vec<RecordType>), String> {
    let name = name.trim();
    if let Ok(ip) = name.parse::<std::net::IpAddr>() {
        return Ok((Name::from(ip), vec![RecordType::PTR]));
    }
    if name.is_empty()
        || name
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "/:\\@?#[]".contains(c))
    {
        return Err("Enter a DNS name or an IPv4/IPv6 address (not a URL or a port).".into());
    }
    let mut name = Name::from_str_relaxed(name)
        .map_err(|error| format!("Invalid DNS name: {error}"))?
        .to_lowercase();
    name.set_fqdn(true);
    let mut unique = Vec::new();
    for &record_type in types {
        if !unique.contains(&record_type) {
            unique.push(record_type);
        }
    }
    if unique.is_empty() {
        return Err("Select at least one record type.".into());
    }
    Ok((name, unique))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_forward_name_and_deduplicates_types() {
        let (name, types) = parse_question(
            "  ExAMPle.COM ",
            &[RecordType::A, RecordType::MX, RecordType::A],
        )
        .unwrap();
        assert_eq!(name.to_ascii(), "example.com.");
        assert_eq!(types, [RecordType::A, RecordType::MX]);
    }

    #[test]
    fn ip_literals_always_become_ptr_questions() {
        let (name, types) = parse_question("192.0.2.1", &[RecordType::A]).unwrap();
        assert_eq!(name.to_ascii(), "1.2.0.192.in-addr.arpa.");
        assert_eq!(types, [RecordType::PTR]);
        let (name, types) = parse_question("2001:db8::1", &[]).unwrap();
        assert!(name.to_ascii().starts_with("1.0.0.0."));
        assert!(name.to_ascii().ends_with(".8.b.d.0.1.0.0.2.ip6.arpa."));
        assert_eq!(types, [RecordType::PTR]);
    }

    #[test]
    fn rejects_invalid_custom_resolvers() {
        for ips in [
            vec![],
            vec!["https://dns.example".into()],
            vec!["[::1]:53".into()],
            vec!["0.0.0.0".into()],
        ] {
            assert!(resolver_ips(&Resolver::Custom { ips }).is_err());
        }
    }

    #[test]
    fn accepts_ordered_unique_ipv4_and_ipv6_resolvers() {
        let ips = ["192.0.2.53", "2001:db8::53", "192.0.2.53"]
            .map(str::to_owned)
            .to_vec();
        assert_eq!(
            resolver_ips(&Resolver::Custom { ips }).unwrap(),
            [
                "192.0.2.53".parse::<IpAddr>().unwrap(),
                "2001:db8::53".parse::<IpAddr>().unwrap()
            ]
        );
    }

    #[tokio::test]
    #[ignore = "requires an external DNS resolver and UDP port 53 access"]
    async fn cloudflare_returns_records_with_actual_responder() {
        let result = lookup(
            "example.com",
            &[DnsType::A],
            &Resolver::Cloudflare,
            Protocol::Udp,
        )
        .await
        .unwrap();
        let answer = &result.answers[0];
        assert_eq!(answer.status, "NOERROR", "{answer:?}");
        assert!(CLOUDFLARE.ips.contains(&answer.resolver_ip.unwrap()));
        assert!(
            answer
                .records
                .iter()
                .any(|record| record.record_type == "A")
        );
    }

    #[tokio::test]
    #[ignore = "requires loopback UDP and TCP sockets"]
    async fn udp_truncation_retries_with_tcp_and_preserves_ttl() {
        use hickory_resolver::proto::{
            op::{Message, MessageType},
            rr::{RData, Record, rdata::A},
        };
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::{TcpListener, UdpSocket},
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let udp = UdpSocket::bind(address).await.unwrap();
        let server = async {
            let mut buffer = [0; 2048];
            let (len, peer) = udp.recv_from(&mut buffer).await.unwrap();
            let mut message = Message::from_vec(&buffer[..len]).unwrap();
            message.metadata.message_type = MessageType::Response;
            message.metadata.truncation = true;
            udp.send_to(&message.to_vec().unwrap(), peer).await.unwrap();

            let (mut tcp, _) = listener.accept().await.unwrap();
            let size = tcp.read_u16().await.unwrap() as usize;
            let mut buffer = vec![0; size];
            tcp.read_exact(&mut buffer).await.unwrap();
            let mut message = Message::from_vec(&buffer).unwrap();
            message.metadata.message_type = MessageType::Response;
            let name = message.queries[0].name.clone();
            message.answers.push(Record::from_rdata(
                name,
                123,
                RData::A(A::new(192, 0, 2, 1)),
            ));
            let response = message.to_vec().unwrap();
            tcp.write_u16(response.len() as u16).await.unwrap();
            tcp.write_all(&response).await.unwrap();
        };
        let name = Name::from_ascii("example.test.").unwrap();
        let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                exchange(address, &name, RecordType::A, Protocol::Udp),
                server
            )
        })
        .await
        .unwrap();
        let (response, transport) = result.unwrap();
        assert_eq!(transport, Protocol::Tcp);
        assert_eq!(response.answers[0].ttl, 123);
        assert_eq!(response.answers[0].data.to_string(), "192.0.2.1");
    }

    #[test]
    fn decodes_compressed_unicast_ptr_response() {
        use hickory_resolver::proto::op::Message;
        let bytes = b"\x12\x34\x81\x80\0\x01\0\x01\0\0\0\0\x017\x012\x010\x03192\x07in-addr\x04arpa\0\0\x0c\0\x01\xc0\x0c\0\x0c\0\x01\0\0\0\x3c\0\x10\x06router\x07example\0";
        let message = Message::from_vec(bytes).unwrap();
        let records = answer_records(&message.answers);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].name, "7.2.0.192.in-addr.arpa.");
        assert_eq!(records[0].record_type, "PTR");
        assert_eq!(records[0].value, "router.example.");
        assert_eq!(records[0].ttl, 60);
        assert!(Message::from_vec(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn rejects_invalid_names_and_empty_forward_types() {
        for target in [
            "",
            "https://example.com",
            "example.com:53",
            "a b.example",
            "a..example",
        ] {
            assert!(
                parse_question(target, &[RecordType::A]).is_err(),
                "{target:?}"
            );
        }
        assert!(parse_question("example.com", &[]).is_err());
    }
}
