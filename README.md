# TG Network Toolkit

TG Network Toolkit is a Linux-only desktop toolkit for network troubleshooting,
from Tech Grandsons, LLC. This is an early **beta**. See the checklist below for
available tools. The runtime version is shown in the sidebar footer.

## Features

- [x] DNS lookup: A, AAAA, CNAME, MX, NS, TXT, SOA, SRV, CAA, and PTR.
- [x] IPv4/IPv6 reverse lookup; system, Cloudflare, Google, Quad9, and custom DNS;
  UDP/TCP; TTL, responding server IP, elapsed time, and copy as JSON.
- [x] IPv4/IPv6 ping with continuous graph and stats; native UDP traceroute with
  reverse DNS and repeated per-hop measurements.
- [x] TCP port scanner with common and well-known presets, ranges, and passive banners.
- [x] LAN scanner opens on launch. Open a host's details to see DNS PTR, IPv4
  mDNS/DNS-SD and NetBIOS, TCP services, HTTP metadata, SSH banners, and labeled
  device/OS guesses. Deep scanning is optional. Results include MAC/vendor,
  local/gateway flags, response times, first/last seen during this app session,
  CSV/JSON export, and per-host actions to copy, open tools/services, wake, or rescan.
- [x] SSH client and serial console with tabbed terminals and optional received-byte logs.
  SSH tabs close on disconnect; serial tabs close when disconnected or unplugged.
- [x] Local interfaces, routes, gateways, DNS, and on-demand public IPs.
- [x] IPv4/IPv6 subnet calculator, splitting, and CIDR summarization.
- [ ] DNS diagnostics, email DNS/DNSBL, WHOIS/RDAP/ASN, TLS and HTTP checks.
- [ ] LLDP/CDP, TFTP, syslog, SNMP, Wi-Fi, iperf3, shared export, and scan history.

See [ROADMAP.md](ROADMAP.md) for milestone scope.

DNS queries use port 53 and report the responder for each record type, which
may be a local stub rather than the upstream recursive resolver. System mode
uses the nameservers in `/etc/resolv.conf`; the lookup does not apply search
suffixes or `/etc/hosts`. Names are queried as absolute. UDP retries over TCP
when a response is truncated. Custom resolvers can be separated by commas or
whitespace. Public and custom resolvers receive the names you query.

SSH verifies the server against `~/.ssh/known_hosts`. For a first connection,
verify the displayed SHA256 fingerprint independently before choosing **Trust
once** or **Trust and save**. A known host with an unpinned key is blocked.
This client does not read OpenSSH client config or support host CAs; use a pinned
raw host key. Authenticate using a password, an OpenSSH private key (including
passphrase-protected keys), or the agent available through `SSH_AUTH_SOCK`.
Profiles are saved under `$XDG_CONFIG_HOME/tg-network-toolkit/sessions.json` (default
`~/.config/tg-network-toolkit/sessions.json`). Remembered passwords and passphrases are
stored only in the desktop Secret Service, which must be available and unlocked.

Serial lists `/dev/ttyS*`, `/dev/ttyUSB*`, and `/dev/ttyACM*`. Your account must
have access to the device, usually through the `uucp` group on Arch or `dialout`
on Debian/Ubuntu. Log out and back in after membership changes. Use the tab
controls to change local echo, Enter's line ending, or the received-byte hex view,
or to send a break. A session log records raw received bytes, which may include
sensitive content; use a new absolute file path and keep logs private.

## Updates

On Arch Linux, use the x86-64 AppImage from the
[versioned GitHub releases](https://github.com/MrFox-TG/Tech-Grandsons-Network-Toolkit/releases).
Move it to a location you own, such as `~/Applications` or `~/.local/bin`, and
make it executable with `chmod +x "/path/to/TG.Network.Toolkit_<version>_amd64.AppImage"`
(using the actual filename).
Keep the file and its directory writable by your user so the app can replace it.

Open **Check for updates** in the sidebar footer, review the release notes, and
choose **Download and install**. The app verifies the download and restarts after
installation. **Check on startup** looks for updates at most once every 24 hours;
it can be turned off and never installs an update without your approval.

If you installed the `.deb`, download the new `.deb` and install it locally with
APT (`sudo apt install "./<downloaded-file>.deb"`, using the actual filename).
Only the AppImage supports in-app updates.

On the first launch after the rename, the app copies the previous configuration
if the new directory does not already exist. It keeps the original and leaves
`README-MIGRATED.txt` there. Remembered SSH credentials are copied in Secret
Service when first used. Session logs saved outside the configuration directory
stay where you put them.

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
git clone https://github.com/MrFox-TG/Tech-Grandsons-Network-Toolkit.git
cd Tech-Grandsons-Network-Toolkit
npm ci
npm run tauri -- dev                # Desktop development session
npm run tauri -- build --no-bundle   # Desktop binary: target/release/tg-network-toolkit
npm run tauri -- build --config '{"bundle":{"createUpdaterArtifacts":false}}'  # Unsigned local bundles
```

For AppImage builds, use a Linux build system no newer than the oldest target
system you intend to support; see the [Tauri AppImage guide](https://v2.tauri.app/distribute/appimage/).
The core crate does not need WebKitGTK. To verify it and the frontend without
building the desktop application:

```sh
cargo fmt --all --check
cargo clippy --locked -p tgnt-core -- -D warnings
cargo test --locked -p tgnt-core
npm ci
npm run check
npm run build
```

## Privileges and authorized use

DNS lookup, TCP scanning, and Wake-on-LAN do not need root or extra capabilities.
LAN discovery uses Linux datagram ICMP only when `net.ipv4.ping_group_range`
permits it; TCP probes work without it. `/proc/net/arp` supplies best-effort MAC
addresses for IPv4 neighbors only; cached entries may be stale. Vendor names
come from the [bundled IEEE MA-L snapshot](crates/tgnt-core/data/lan-oui.md).
Wake-on-LAN uses IPv4 limited broadcast; delivery and wake are not confirmed.

Ping prefers unprivileged ICMP datagram sockets. If denied, ask an administrator
to include your group in `net.ipv4.ping_group_range` (also used for IPv6). Raw
ICMP is a fallback only. If an administrator explicitly authorizes it, grant
`CAP_NET_RAW` only to a trusted, installed binary rather than running as root:

```sh
sudo setcap cap_net_raw=ep /path/to/tg-network-toolkit
```

Capabilities can be lost when the binary is replaced. DNS, SSH, and serial do
not need `CAP_NET_RAW`. Native UDP traceroute needs no extra capabilities and
does not call `traceroute` or `tracepath`.
Missing hop replies do not necessarily indicate forwarding loss. Only scan or
probe systems you own or are authorized to test.

Local network refresh reads local files and interfaces only. **Fetch public IPs**
contacts ipify over HTTPS, once for IPv4 and once for IPv6, and reports what the
service sees (which can be a VPN or proxy address).

## Development and license

Tauri v2 connects a Svelte 5/TypeScript frontend to the async Rust core. See
[CONTRIBUTING.md](CONTRIBUTING.md) for checks, commits, and version bumps, and
[CHANGELOG.md](CHANGELOG.md) for changes. Licensed under [MIT](LICENSE).
