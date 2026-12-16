//! IPv4 and IPv6 subnet calculations.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;

const MAX_SUBNETS: u32 = 4096;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Subnet {
    pub network: String,
    pub broadcast: Option<String>,
    pub first_host: String,
    pub last_host: String,
    /// Decimal text preserves exact integers in JavaScript (including 2^128).
    pub host_count: String,
    pub wildcard: String,
    pub mask: String,
    pub binary_address: String,
    pub binary_network: String,
    pub binary_mask: String,
}

#[derive(Debug, Serialize)]
pub struct Summary {
    pub exact: Vec<String>,
    pub covering: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Cidr {
    width: u8,
    network: u128,
    prefix: u8,
}

impl Cidr {
    fn parse(input: &str) -> Result<(Self, u128), String> {
        let input = input.trim();
        let (address, mask) = input
            .split_once('/')
            .or_else(|| input.split_once(char::is_whitespace))
            .ok_or("Enter an IP with a /prefix or a space-separated netmask.")?;
        let (width, bits) = address_bits(address.trim())?;
        let prefix = match mask.trim().parse::<u8>() {
            Ok(prefix) if prefix <= width => prefix,
            Ok(_) => return Err(format!("Prefix must be in 0–{width}.")),
            Err(_) => {
                let (mask_width, mask_bits) = address_bits(mask.trim())?;
                if mask_width != width {
                    return Err("Address and mask must use the same IP version.".into());
                }
                let prefix = mask_bits.count_ones() as u8;
                if mask_bits != low_bits(width) ^ low_bits(width - prefix) {
                    return Err("The netmask must have contiguous leading ones.".into());
                }
                prefix
            }
        };
        Ok((Self::new(width, bits, prefix), bits))
    }

    fn new(width: u8, address: u128, prefix: u8) -> Self {
        Self {
            width,
            network: address & !low_bits(width - prefix),
            prefix,
        }
    }

    fn end(self) -> u128 {
        self.network | low_bits(self.width - self.prefix)
    }

    fn text(self) -> String {
        format!("{}/{}", ip(self.width, self.network), self.prefix)
    }
}

fn address_bits(address: &str) -> Result<(u8, u128), String> {
    match address.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => Ok((32, u32::from(ip).into())),
        Ok(IpAddr::V6(ip)) => Ok((128, u128::from(ip))),
        Err(_) => Err(format!("Invalid IP address or mask: {address}")),
    }
}

fn low_bits(count: u8) -> u128 {
    if count == 128 {
        u128::MAX
    } else {
        (1u128 << count) - 1
    }
}

fn ip(width: u8, bits: u128) -> IpAddr {
    if width == 32 {
        Ipv4Addr::from(bits as u32).into()
    } else {
        Ipv6Addr::from(bits).into()
    }
}

fn binary(width: u8, bits: u128) -> String {
    let (group, separator) = if width == 32 { (8, ".") } else { (16, ":") };
    (0..width / group)
        .rev()
        .map(|i| {
            format!(
                "{:0n$b}",
                (bits >> (i * group)) & low_bits(group),
                n = usize::from(group)
            )
        })
        .collect::<Vec<_>>()
        .join(separator)
}

pub fn calculate(input: &str) -> Result<Subnet, String> {
    let (cidr, address) = Cidr::parse(input)?;
    let host_bits = cidr.width - cidr.prefix;
    let wildcard = low_bits(host_bits);
    let mask = low_bits(cidr.width) ^ wildcard;
    let reserved_ends = cidr.width == 32 && host_bits >= 2;
    let first = cidr.network + u128::from(reserved_ends);
    let last = cidr.end() - u128::from(reserved_ends);
    let host_count = match host_bits {
        128 => "340282366920938463463374607431768211456".into(),
        _ => (last - first + 1).to_string(),
    };
    Ok(Subnet {
        network: cidr.text(),
        broadcast: reserved_ends.then(|| ip(cidr.width, cidr.end()).to_string()),
        first_host: ip(cidr.width, first).to_string(),
        last_host: ip(cidr.width, last).to_string(),
        host_count,
        wildcard: ip(cidr.width, wildcard).to_string(),
        mask: ip(cidr.width, mask).to_string(),
        binary_address: binary(cidr.width, address),
        binary_network: binary(cidr.width, cidr.network),
        binary_mask: binary(cidr.width, mask),
    })
}

/// Partition a parent completely into equal-size child CIDRs.
pub fn split(input: &str, count: Option<u32>, prefix: Option<u8>) -> Result<Vec<String>, String> {
    let (parent, _) = Cidr::parse(input)?;
    let prefix = match (count, prefix) {
        (Some(count), None) if count.is_power_of_two() && count <= MAX_SUBNETS => {
            parent.prefix + count.ilog2() as u8
        }
        (Some(_), None) => {
            return Err(format!("Count must be a power of two up to {MAX_SUBNETS}."));
        }
        (None, Some(prefix)) => prefix,
        _ => return Err("Enter either a subnet count or a new prefix.".into()),
    };
    if !(parent.prefix..=parent.width).contains(&prefix) {
        return Err(format!(
            "New prefix must be in {}–{}.",
            parent.prefix, parent.width
        ));
    }
    let count = 1u32
        .checked_shl(u32::from(prefix - parent.prefix))
        .filter(|&count| count <= MAX_SUBNETS)
        .ok_or_else(|| format!("A split can list up to {MAX_SUBNETS} subnets."))?;
    if count == 1 {
        return Ok(vec![parent.text()]);
    }
    Ok((0..count)
        .map(|i| {
            Cidr {
                network: parent.network | (u128::from(i) << (parent.width - prefix)),
                prefix,
                ..parent
            }
            .text()
        })
        .collect())
}

/// Return the exact minimal union and one covering supernet per address family.
pub fn summarize(input: &str) -> Result<Summary, String> {
    let mut blocks = Vec::new();
    for token in input
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|s| !s.is_empty())
    {
        if blocks.len() >= MAX_SUBNETS as usize {
            return Err(format!("Enter no more than {MAX_SUBNETS} CIDRs."));
        }
        blocks.push(Cidr::parse(token)?.0);
    }
    if blocks.is_empty() {
        return Err("Enter at least one CIDR.".into());
    }
    blocks.sort_unstable();
    let mut exact = Vec::new();
    let mut covering = Vec::new();
    for group in blocks.chunk_by(|a, b| a.width == b.width) {
        let mut merged: Vec<Cidr> = Vec::new();
        for mut block in group.iter().copied() {
            if merged.last().is_some_and(|last| last.end() >= block.end()) {
                continue;
            }
            while let Some(last) = merged.last() {
                if last.prefix != block.prefix || block.prefix == 0 {
                    break;
                }
                let parent = Cidr::new(block.width, block.network, block.prefix - 1);
                if parent.network != last.network {
                    break;
                }
                merged.pop();
                block = parent;
            }
            merged.push(block);
        }
        let first = merged[0];
        let last = merged.last().expect("nonempty family group");
        let prefix = (first.network ^ last.end()).leading_zeros() as u8 - (128 - first.width);
        covering.push(Cidr::new(first.width, first.network, prefix).text());
        exact.extend(merged.into_iter().map(Cidr::text));
    }
    Ok(Summary { exact, covering })
}
