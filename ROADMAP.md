# Roadmap

Only DNS lookup is implemented today. Milestones describe planned scope, not delivery dates.

## 0.1 beta: Core tools

- [x] DNS lookup: system, preset, and custom resolvers; UDP/TCP; reverse PTR; TTLs; JSON copy.
- [ ] Ping, continuous latency graph, and traceroute/MTR.
- [ ] Port scanner.
- [ ] LAN scanner: ICMP/ARP with unprivileged TCP-connect fallback; MAC vendor OUI;
  rDNS, mDNS, and NetBIOS names; Wake-on-LAN.
- [ ] SSH and serial console: xterm.js, saved sessions, OS keyring via Secret Service,
  session logging, and serial hex view. SFTP follows initial SSH support.
- [ ] Local interface info: IPs, routes, gateway, DNS, and public IP.
- [ ] Subnet calculator.

## 0.2: Diagnostics

- [ ] DNS diagnostics: record checks, DNSSEC, and propagation across public resolvers.
  Identifying the upstream recursive resolver requires a later server-side authoritative component.
- [ ] Email DNS checks: MX, SPF, DKIM, DMARC, and DNSBL.
- [ ] TLS certificate inspection and HTTP header/redirect checks.
- [ ] WHOIS, RDAP, and ASN lookup.

## 0.3: Infrastructure tools

- [ ] LLDP/CDP neighbor listener.
- [ ] TFTP server and syslog receiver.
- [ ] SNMP get/walk.
- [ ] Wi-Fi scanner and iperf3 client.
- [ ] Shared CSV/JSON export and scan history diff.

## 1.0: Stable release

- [ ] Supported AUR, AppImage, and `.deb` distribution and upgrade paths.
- [ ] Accessibility, documentation, performance, and packaging polish.
