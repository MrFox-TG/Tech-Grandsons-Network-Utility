use super::*;

#[test]
fn reads_nbstat_names_workgroup_and_unit_id() {
    let mut bytes = b"\x12\x34\x84\0\0\0\0\x01\0\0\0\0\x01x\0\0\x21\0\x01\0\0\0\0\0\x2b\x02BOX            \0\x04\0WORKGROUP      \0\x84\0\x02\x11\x22\x33\x44\x55".to_vec();
    let info = parse_nbstat(&bytes, 0x1234).unwrap();
    assert_eq!(info.computer.as_deref(), Some("BOX"));
    assert_eq!(info.workgroup.as_deref(), Some("WORKGROUP"));
    assert_eq!(info.mac, Some([2, 17, 34, 51, 68, 85]));
    assert!(parse_nbstat(&bytes, 0x1235).is_none());
    bytes.pop();
    assert!(parse_nbstat(&bytes, 0x1234).is_none());
}

#[test]
fn reads_compressed_mdns_ptr_and_dns_sd_types() {
    let ip = "192.0.2.7".parse().unwrap();
    let bytes = b"\0\0\x84\0\0\0\0\x03\0\0\0\0\x06router\x05local\0\0\x01\x80\x01\0\0\0\x78\0\x04\xc0\0\x02\x07\x017\x012\x010\x03192\x07in-addr\x04arpa\0\0\x0c\0\x01\0\0\0\x78\0\x02\xc0\x0c\x09_services\x07_dns-sd\x04_udp\xc0\x13\0\x0c\0\x01\0\0\0\x78\0\x0c\x04_ipp\x04_tcp\xc0\x13";
    let end = bytes.len();
    let mut hosts = BTreeMap::from([(ip, MdnsHost::default())]);
    let mut followups = BTreeSet::new();
    assert!(collect_mdns_packet(bytes, ip, &mut hosts, &mut followups));
    assert_eq!(hosts[&ip].name.as_deref(), Some("router.local"));
    assert!(hosts[&ip].services.contains("_ipp._tcp.local"));
    assert!(followups.contains("_ipp._tcp.local"));
    assert!(!collect_mdns_packet(
        &bytes[..end - 1],
        ip,
        &mut hosts,
        &mut followups
    ));
}

#[test]
fn mdns_query_uses_zero_id_and_nonrecursive_ptr_question() {
    let bytes = mdns_question([Name::from(Ipv4Addr::new(192, 0, 2, 7))]).unwrap();
    assert_eq!(&bytes[..12], b"\0\0\0\0\0\x01\0\0\0\0\0\0");
    let question = Message::from_vec(&bytes).unwrap().queries.remove(0);
    assert_eq!(question.name.to_ascii(), "7.2.0.192.in-addr.arpa.");
    assert_eq!(question.query_type, RecordType::PTR);
}

#[test]
fn parses_http_server_header_as_bounded_plain_text() {
    use reqwest::header::{HeaderMap, HeaderValue, SERVER};
    let mut headers = HeaderMap::new();
    assert_eq!(http_server(&headers), None);
    headers.insert(
        SERVER,
        HeaderValue::from_bytes(b"  Example/1.0\t Proxy  ").unwrap(),
    );
    assert_eq!(http_server(&headers).as_deref(), Some("Example/1.0 Proxy"));
    headers.insert(SERVER, HeaderValue::from_bytes(b"\xff").unwrap());
    assert_eq!(http_server(&headers), None);
}

#[test]
fn extracts_case_insensitive_title_as_bounded_plain_text() {
    assert_eq!(html_title(b"<!-- <title>fake</title> --><script>const x='<title>fake</title>';</script><TiTlE lang='x>y'>  Hall &amp; &#x32;\r\n printer </tItLe>" ).as_deref(), Some("Hall & 2 printer"));
    assert_eq!(html_title(b"<titles>not a title</titles>"), None);
    assert_eq!(html_title(b"<title>incomplete"), None);
    assert_eq!(
        html_title(b"<title>literal <b> &lt; &gt;</title>").as_deref(),
        Some("literal <b> < >")
    );
}

#[test]
fn ttl_guess_does_not_claim_exact_os_or_guess_from_low_ttls() {
    assert_eq!(os_guess(63), Some("Linux / Unix / macOS"));
    assert_eq!(os_guess(128), Some("Windows"));
    assert_eq!(os_guess(254), Some("Network device"));
    assert_eq!(os_guess(31), None);
    assert_eq!(os_guess(65), None);
}

#[test]
fn device_hint_uses_ports_and_vendor_without_claiming_product_identity() {
    assert_eq!(device_hint(&[22, 9100], None), Some("Printer"));
    assert_eq!(
        device_hint(&[], Some("Hikvision Digital Technology")),
        Some("Camera / video device")
    );
    assert_eq!(
        device_hint(&[8006], None),
        Some("Hypervisor (possibly Proxmox)")
    );
    assert_eq!(device_hint(&[22], None), None);
}
