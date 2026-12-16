use tgnt_core::subnet::{calculate, split, summarize};

#[test]
fn calculates_ipv4_network_and_host_range() {
    let s = calculate("192.0.2.131 255.255.255.192").unwrap();
    assert_eq!(s.network, "192.0.2.128/26");
    assert_eq!(s.broadcast.as_deref(), Some("192.0.2.191"));
    assert_eq!(s.first_host, "192.0.2.129");
    assert_eq!(s.last_host, "192.0.2.190");
    assert_eq!(s.host_count, "62");
    assert_eq!(s.wildcard, "0.0.0.63");
    assert_eq!(s.mask, "255.255.255.192");
    assert_eq!(s.binary_mask, "11111111.11111111.11111111.11000000");
}

#[test]
fn handles_ipv4_singletons_and_point_to_point() {
    for (input, hosts, first, last) in [
        ("192.0.2.1/31", "2", "192.0.2.0", "192.0.2.1"),
        ("192.0.2.1/32", "1", "192.0.2.1", "192.0.2.1"),
    ] {
        let s = calculate(input).unwrap();
        assert_eq!(
            (&*s.host_count, &*s.first_host, &*s.last_host),
            (hosts, first, last)
        );
        assert_eq!(s.broadcast, None);
    }
}

#[test]
fn handles_ipv6_zero_prefix_and_explicit_mask() {
    let all = calculate("::/0").unwrap();
    assert_eq!(all.host_count, "340282366920938463463374607431768211456");
    assert_eq!(all.last_host, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
    assert_eq!(all.broadcast, None);
    let s = calculate("2001:db8::1234 ffff:ffff:ffff:ffff::").unwrap();
    assert_eq!(s.network, "2001:db8::/64");
    assert_eq!(s.binary_address.len(), 135);
}

#[test]
fn rejects_invalid_addresses_prefixes_and_noncontiguous_masks() {
    for input in [
        "foo/24",
        "192.0.2.1",
        "192.0.2.1/33",
        "::/129",
        "192.0.2.1/255.0.255.0",
        "::1/255.255.255.0",
        "192.0.2.1/24 extra",
    ] {
        assert!(calculate(input).is_err(), "{input}");
    }
}

#[test]
fn splits_complete_parent_into_equal_children() {
    assert_eq!(
        split("192.0.2.1/24", Some(4), None).unwrap(),
        [
            "192.0.2.0/26",
            "192.0.2.64/26",
            "192.0.2.128/26",
            "192.0.2.192/26"
        ]
    );
    assert_eq!(split("::/0", None, Some(1)).unwrap(), ["::/1", "8000::/1"]);
    assert_eq!(split("::/0", Some(1), None).unwrap(), ["::/0"]);
    assert!(split("::/0", Some(3), None).is_err());
    assert!(split("::/0", None, Some(128)).is_err());
    assert!(split("::/64", Some(2), Some(65)).is_err());
    assert!(split("::/128", Some(2), None).is_err());
}

#[test]
fn summarizes_exactly_across_adjacent_ranges_without_covering_gaps() {
    let result = summarize("192.0.2.0/26, 192.0.2.64/26\n192.0.2.128/25 192.0.2.200/32\n192.0.4.0/24\n2001:db8::/127 2001:db8::2/127").unwrap();
    assert_eq!(
        result.exact,
        ["192.0.2.0/24", "192.0.4.0/24", "2001:db8::/126"]
    );
    assert_eq!(result.covering, ["192.0.0.0/21", "2001:db8::/126"]);
    assert_eq!(summarize("::/1 8000::/1").unwrap().exact, ["::/0"]);
    assert_eq!(
        summarize("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128")
            .unwrap()
            .exact,
        ["ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"]
    );
    assert!(summarize("192.0.2.0/24 malformed").is_err());
}
