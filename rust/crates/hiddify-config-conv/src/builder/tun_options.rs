//! TUN route-exclude-address parsing, CIDR range merging/subtraction, and virtual network helpers.
//!
//! Mirrors `v2/config/tun_options.go`.

use crate::builder::options::{
    tun_auto_redirect, BuildContext, HiddifyOptions, FAKE_IP_RANGES, TUN_ADDRESSES,
    VIRTUAL_NETWORK_PREFIXES,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpPrefix {
    V4(u32, u8),
    V6(u128, u8),
}

impl IpPrefix {
    pub fn to_range_v4(self) -> Option<(u32, u32)> {
        match self {
            IpPrefix::V4(net, bits) => {
                let mask = if bits == 0 {
                    0u32
                } else {
                    !0u32 << (32 - bits)
                };
                let start = net & mask;
                let end = start | !mask;
                Some((start, end))
            }
            IpPrefix::V6(_, _) => None,
        }
    }

    pub fn to_range_v6(self) -> Option<(u128, u128)> {
        match self {
            IpPrefix::V6(net, bits) => {
                let mask = if bits == 0 {
                    0u128
                } else {
                    !0u128 << (128 - bits)
                };
                let start = net & mask;
                let end = start | !mask;
                Some((start, end))
            }
            IpPrefix::V4(_, _) => None,
        }
    }

    pub fn format_canonical(self) -> String {
        match self {
            IpPrefix::V4(net, bits) => format!("{}/{}", Ipv4Addr::from(net), bits),
            IpPrefix::V6(net, bits) => format!("{}/{}", Ipv6Addr::from(net), bits),
        }
    }
}

pub fn parse_cidr_or_ip_masked(address: &str) -> Result<IpPrefix, &'static str> {
    if let Some((ip_part, bits_part)) = address.split_once('/') {
        if ip_part.contains('%') {
            return Err("is not an IP or a CIDR prefix");
        }
        let ip: IpAddr = ip_part.parse().map_err(|_| "is not an IP or a CIDR prefix")?;
        let bits: u8 = bits_part
            .parse()
            .map_err(|_| "is not an IP or a CIDR prefix")?;
        match ip {
            IpAddr::V4(v4) if bits <= 32 => {
                let raw = u32::from(v4);
                let mask = if bits == 0 { 0 } else { !0u32 << (32 - bits) };
                Ok(IpPrefix::V4(raw & mask, bits))
            }
            IpAddr::V6(v6) if bits <= 128 => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    if bits < 96 {
                        return Err("mixes IPv4-mapped and plain IPv6 addresses");
                    }
                    let v4_bits = bits - 96;
                    let raw = u32::from(v4);
                    let mask = if v4_bits == 0 {
                        0
                    } else {
                        !0u32 << (32 - v4_bits)
                    };
                    return Ok(IpPrefix::V4(raw & mask, v4_bits));
                }
                let raw = u128::from(v6);
                let mask = if bits == 0 { 0 } else { !0u128 << (128 - bits) };
                Ok(IpPrefix::V6(raw & mask, bits))
            }
            _ => Err("is not an IP or a CIDR prefix"),
        }
    } else {
        if address.contains('%') {
            return Err("is not an IP or a CIDR prefix");
        }
        let ip: IpAddr = address.parse().map_err(|_| "is not an IP or a CIDR prefix")?;
        match ip {
            IpAddr::V4(v4) => Ok(IpPrefix::V4(u32::from(v4), 32)),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    Ok(IpPrefix::V4(u32::from(v4), 32))
                } else {
                    Ok(IpPrefix::V6(u128::from(v6), 128))
                }
            }
        }
    }
}

fn parse_route_exclude(address: &str) -> Result<IpPrefix, &'static str> {
    let prefix = parse_cidr_or_ip_masked(address)?;
    match prefix {
        IpPrefix::V4(_, 0) | IpPrefix::V6(_, 0) => {
            Err("would take every address of its family out of the VPN")
        }
        _ => Ok(prefix),
    }
}

#[derive(Default)]
struct RangeSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl RangeSet {
    fn add_prefix(&mut self, prefix: IpPrefix) {
        if let Some(r) = prefix.to_range_v4() {
            self.v4.push(r);
        } else if let Some(r) = prefix.to_range_v6() {
            self.v6.push(r);
        }
    }

    fn normalize(&mut self) {
        merge_u32(&mut self.v4);
        merge_u128(&mut self.v6);
    }

    fn remove_prefix(&mut self, prefix: IpPrefix) {
        if let Some((rs, re)) = prefix.to_range_v4() {
            let mut next = Vec::with_capacity(self.v4.len());
            for &(a, b) in &self.v4 {
                if b < rs || a > re {
                    next.push((a, b));
                } else {
                    if a < rs {
                        next.push((a, rs - 1));
                    }
                    if b > re {
                        next.push((re + 1, b));
                    }
                }
            }
            self.v4 = next;
        } else if let Some((rs, re)) = prefix.to_range_v6() {
            let mut next = Vec::with_capacity(self.v6.len());
            for &(a, b) in &self.v6 {
                if b < rs || a > re {
                    next.push((a, b));
                } else {
                    if a < rs {
                        next.push((a, rs - 1));
                    }
                    if b > re {
                        next.push((re + 1, b));
                    }
                }
            }
            self.v6 = next;
        }
    }

    fn into_prefixes(mut self) -> Vec<String> {
        self.normalize();
        let mut out = Vec::new();
        for (a, b) in self.v4 {
            emit_cidrs(a as u128, b as u128, 32, &mut |net, bits| {
                out.push(format!("{}/{}", Ipv4Addr::from(net as u32), bits));
            });
        }
        for (a, b) in self.v6 {
            emit_cidrs(a, b, 128, &mut |net, bits| {
                out.push(format!("{}/{}", Ipv6Addr::from(net), bits));
            });
        }
        out
    }
}

fn merge_u32(ranges: &mut Vec<(u32, u32)>) {
    if ranges.len() <= 1 {
        return;
    }
    ranges.sort_unstable();
    let mut write = 0usize;
    for read in 1..ranges.len() {
        let (ns, ne) = ranges[read];
        let (_, ref mut ce) = ranges[write];
        if ns <= ce.saturating_add(1) {
            if ne > *ce {
                *ce = ne;
            }
        } else {
            write += 1;
            ranges[write] = (ns, ne);
        }
    }
    ranges.truncate(write + 1);
}

fn merge_u128(ranges: &mut Vec<(u128, u128)>) {
    if ranges.len() <= 1 {
        return;
    }
    ranges.sort_unstable();
    let mut write = 0usize;
    for read in 1..ranges.len() {
        let (ns, ne) = ranges[read];
        let (_, ref mut ce) = ranges[write];
        if ns <= ce.saturating_add(1) {
            if ne > *ce {
                *ce = ne;
            }
        } else {
            write += 1;
            ranges[write] = (ns, ne);
        }
    }
    ranges.truncate(write + 1);
}

fn emit_cidrs(start: u128, end: u128, bit_len: u8, emit: &mut impl FnMut(u128, u8)) {
    let mut cur = start;
    loop {
        let trailing = if cur == 0 {
            bit_len
        } else {
            (cur.trailing_zeros() as u8).min(bit_len)
        };
        let rem_minus_1 = end - cur;
        let max_host_bits = if rem_minus_1 == u128::MAX {
            128u8
        } else {
            let count = rem_minus_1 + 1;
            (127 - count.leading_zeros()) as u8
        };
        let host_bits = trailing.min(max_host_bits);
        emit(cur, bit_len - host_bits);
        let step_minus_1 = if host_bits == 128 {
            u128::MAX
        } else {
            (1u128 << host_bits) - 1
        };
        let block_end = cur + step_minus_1;
        if block_end == end {
            break;
        }
        cur = block_end + 1;
    }
}

/// Mirrors `routeExcludePrefixes` in `v2/config/tun_options.go`.
pub fn route_exclude_prefixes(
    addresses: &[String],
    extra: &[&str],
    keep: &[&str],
) -> Result<Vec<String>, String> {
    let mut set = RangeSet::default();
    for raw in extra {
        if let Ok(prefix) = parse_cidr_or_ip_masked(raw) {
            set.add_prefix(prefix);
        }
    }
    for raw in addresses {
        let address = raw.trim();
        if address.is_empty() {
            continue;
        }
        let prefix = parse_route_exclude(address)
            .map_err(|e| format!("route-exclude-address: {address:?} {e}"))?;
        set.add_prefix(prefix);
    }
    set.normalize();
    for own in TUN_ADDRESSES {
        if let Ok(prefix) = parse_cidr_or_ip_masked(own) {
            set.remove_prefix(prefix);
        }
    }
    for raw in keep {
        if let Ok(prefix) = parse_cidr_or_ip_masked(raw) {
            set.remove_prefix(prefix);
        }
    }
    Ok(set.into_prefixes())
}

/// Mirrors `tunRouteExcludeAddress` / `tunRouteExcludeAddressOn` in `v2/config/tun_options.go`.
pub fn tun_route_exclude_address(
    hopt: &HiddifyOptions,
    ctx: &BuildContext,
) -> Result<(Vec<String>, Option<String>), String> {
    let plain_linux_tun = ctx.is_linux() && !ctx.is_android() && !tun_auto_redirect(hopt, ctx);
    let extra = if hopt.tun_exclude_virtual_networks {
        VIRTUAL_NETWORK_PREFIXES
    } else {
        &[]
    };
    let keep = if hopt.enable_fake_dns {
        FAKE_IP_RANGES
    } else {
        &[]
    };
    let excluded = route_exclude_prefixes(&hopt.route_exclude_address, extra, keep)?;
    if excluded.is_empty() {
        return Ok((Vec::new(), None));
    }
    if !hopt.kill_switch && !plain_linux_tun {
        return Ok((excluded, None));
    }
    let user = route_exclude_prefixes(&hopt.route_exclude_address, &[], keep).unwrap_or_default();
    let warning = if !user.is_empty() {
        if hopt.kill_switch {
            Some("route-exclude-address is ignored while the kill switch is on: it keeps everything in the tunnel".to_string())
        } else {
            Some("route-exclude-address is ignored on a Linux TUN without auto_redirect: the system's own routes there already come before the TUN's".to_string())
        }
    } else {
        None
    };
    Ok((Vec::new(), warning))
}
