# Tech Grandsons Network Utility

TG Network Utility is a Linux-only desktop toolkit for network troubleshooting,
from Tech Grandsons, LLC. This is an early **beta**. DNS lookup works; everything
else below is planned. The runtime version is shown in the sidebar footer.

## Features

- [x] DNS lookup: A, AAAA, CNAME, MX, NS, TXT, SOA, SRV, CAA, and PTR.
- [x] IPv4/IPv6 reverse lookup; system, Cloudflare, Google, Quad9, and custom DNS;
  UDP/TCP; TTL, responding server IP, elapsed time, and copy as JSON.
- [ ] Ping/continuous graph, traceroute/MTR, port checks, and LAN discovery.
- [ ] SSH, serial console, local interfaces and routes, and subnet calculator.
- [ ] DNS diagnostics, email DNS/DNSBL, WHOIS/RDAP/ASN, TLS and HTTP checks.
- [ ] LLDP/CDP, TFTP, syslog, SNMP, Wi-Fi, iperf3, shared export, and scan history.

See [ROADMAP.md](ROADMAP.md) for milestone scope.

DNS queries use port 53 and report the responder for each record type, which
may be a local stub rather than the upstream recursive resolver. System mode
uses the nameservers in `/etc/resolv.conf`; the lookup does not apply search
suffixes or `/etc/hosts`. Names are queried as absolute. UDP retries over TCP
when a response is truncated. Custom resolvers can be separated by commas or
whitespace. Public and custom resolvers receive the names you query.

## Build from source

Install stable Rust with `rustfmt` and `clippy` (for example, `rustup default stable`
and `rustup component add rustfmt clippy`) and Node.js 22.12 or newer with npm.
Install the Linux system packages for your distribution. See the
[Tauri v2 prerequisites](https://v2.tauri.app/start/prerequisites/#linux) for
other distributions.

### Arch Linux / Omarchy

```sh
sudo pacman -Syu --needed git base-devel webkit2gtk-4.1 curl wget file openssl \
  appmenu-gtk-module libappindicator-gtk3 librsvg xdotool patchelf
```

### Debian / Ubuntu

Use a release with `libwebkit2gtk-4.1-dev`, such as Debian 12 or Ubuntu 22.04 or newer.

```sh
sudo apt update
sudo apt install git build-essential pkg-config libwebkit2gtk-4.1-dev curl wget file \
  libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev patchelf
```

### Build, run, and test

```sh
git clone https://github.com/MrFox-TG/Tech-Grandsons-Network-Utility.git
cd Tech-Grandsons-Network-Utility
npm ci
npm run tauri -- dev                # Desktop development session
npm run tauri -- build --no-bundle   # Desktop binary: target/release/tg-netutil
npm run tauri -- build               # Bundles: target/release/bundle/
```

For AppImage builds, use a Linux build system no newer than the oldest target
system you intend to support; see the [Tauri AppImage guide](https://v2.tauri.app/distribute/appimage/).
The core crate does not need WebKitGTK. To verify it and the frontend without
building the desktop application:

```sh
cargo fmt --all --check
cargo clippy --locked -p tgnu-core -- -D warnings
cargo test --locked -p tgnu-core
npm ci
npm run check
npm run build
```

## Privileges and authorized use

DNS lookup needs no root or extra capabilities. Planned raw ICMP/ARP operations
may need `CAP_NET_RAW` on Linux. If an administrator explicitly authorizes it,
grant it only to a trusted, installed binary rather than running the app as root:

```sh
sudo setcap cap_net_raw=ep /path/to/tg-netutil
```

Capabilities can be lost when the binary is replaced. Do not grant them for the
current DNS-only build. Scan only networks and systems you own or are explicitly
authorized to test.

## Development and license

Tauri v2 connects a Svelte 5/TypeScript frontend to the async Rust core. See
[CONTRIBUTING.md](CONTRIBUTING.md) for checks, commits, and version bumps, and
[CHANGELOG.md](CHANGELOG.md) for changes. Licensed under [MIT](LICENSE).
