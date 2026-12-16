# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0-beta.4] - 2026-12-16

### Changed

- App renamed to TG Network Toolkit; existing installs update in place.

## [0.1.0-beta.3] - 2026-12-16

### Added

- Optional LAN deep scans with PTR, mDNS/DNS-SD, NetBIOS, TCP service details,
  HTTP metadata, SSH banners, OS/device guesses, and first/last-seen times.
- Per-host details and actions to copy addresses, open prefilled tools or
  detected network services, wake a device, and rescan one address.

### Changed

- LAN Scanner is first in the sidebar and opens by default. Scan results stay
  available when switching tools.

### Fixed

- SSH tabs close when a session ends, including errors during connection or
  authentication. Explicit serial disconnects and device removal close their tabs too.

## [0.1.0-beta.2] - 2026-12-16

### Added

- Signed in-app AppImage updates with release notes, download progress, and an
  optional daily check on startup.
- Linux desktop shell and a pure Rust network core.
- DNS lookup with multiple record types, IPv4/IPv6 reverse lookup, system,
  preset and custom resolvers, UDP/TCP, response timing, TTLs, and JSON copy.
- TCP port scanner with presets, ranges, passive banners, progress, and cancellation.
- LAN scanner with unprivileged TCP/ICMP discovery, reverse DNS, IPv4 ARP and vendor
  lookup, sortable results, CSV/JSON export, and Wake-on-LAN.
- IPv4/IPv6 ping with live latency, loss and jitter, plus native UDP traceroute
  with reverse DNS and repeated per-hop averages and loss.
- Local interfaces, routes, DNS and on-demand public IPv4/IPv6 lookups.
- IPv4/IPv6 subnet calculations, binary views, equal-size splitting, and CIDR
  summaries and covering supernets.
- Tabbed SSH terminals with OpenSSH host key verification, password/key/agent
  authentication, saved profiles, optional Secret Service credentials, and logs.
- Serial console with Linux port discovery, configurable framing and flow control,
  local echo, line endings, break signaling, hex view, and logs.
