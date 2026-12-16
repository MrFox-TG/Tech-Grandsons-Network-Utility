//! Network operations for TG Network Utility.

extern crate critical_section as _;

pub mod dns;
pub mod dns_diagnostics;
pub mod email_dns;
pub mod export;
pub mod history;
pub mod http;
pub mod interfaces;
pub mod iperf;
mod lan_details;
pub mod lan_scan;
pub mod neighbors;
pub mod ping;
pub mod port_scan;
pub mod scan_progress;
pub mod serial;
pub mod snmp;
pub mod ssh;
pub mod ssh_profiles;
pub mod subnet;
pub mod syslog;
pub mod terminal;
pub mod tftp;
pub mod tls;
pub mod traceroute;
pub mod whois;
pub mod wifi;
