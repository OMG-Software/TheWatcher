//! Per-interface traffic rates, errors, drops, addresses and state (port of
//! `agent/collectors/network_collector.*`).
//!
//! Linux uses `getifaddrs` (flags, addresses, MAC via `AF_PACKET`) plus `/proc/net/dev`
//! (64-bit counters). Windows uses `GetAdaptersAddresses` for the adapters and `GetIfEntry2`
//! (`MIB_IF_ROW2`) for 64-bit counters.

use std::collections::HashMap;
use std::time::Instant;

use super::Collector;
use crate::metrics::{NetworkMetrics, SystemMetrics};

/// Growth of a monotonically increasing counter between two samples. A counter that went
/// backwards was reset (driver reload, interface re-created), so the new value is what
/// accumulated since the reset.
pub fn counter_delta(previous: u64, current: u64) -> u64 {
    if current >= previous {
        current - previous
    } else {
        current
    }
}

/// [`counter_delta`] divided by the elapsed seconds; 0 when no time has passed.
pub fn per_second(previous: u64, current: u64, elapsed_seconds: f64) -> u64 {
    if elapsed_seconds <= 0.0 {
        return 0;
    }
    (counter_delta(previous, current) as f64 / elapsed_seconds) as u64
}

/// Formats a hardware address as lower-case `aa:bb:cc:dd:ee:ff`. Returns an empty string
/// unless it is exactly six bytes and not all zero.
pub fn format_mac(address: &[u8]) -> String {
    if address.len() != 6 || address.iter().all(|&byte| byte == 0) {
        return String::new();
    }
    address
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Picks the address to display from an interface's textual addresses: global IPv4, then
/// global IPv6, then link-local IPv4, then link-local IPv6. Ties keep the first address seen.
pub fn choose_primary_address(addresses: &[String]) -> String {
    // IPv6 link-local is fe80::/10: the first 10 bits are 1111111010, so the first group
    // masked with 0xFFC0 equals 0xFE80 (fe80 to febf).
    let rank = |address: &String| {
        let v6 = address.contains(':');
        let link_local = if v6 {
            let first_group = address.split(':').next().unwrap_or_default();
            first_group.len() <= 4 && u32::from_str_radix(first_group, 16).is_ok_and(|group| group & 0xFFC0 == 0xFE80)
        } else {
            address.starts_with("169.254.")
        };
        (if link_local { 2 } else { 0 }) + usize::from(v6)
    };
    addresses
        .iter()
        .min_by_key(|address| rank(address))
        .cloned()
        .unwrap_or_default()
}

/// True for adapters that line up with `ipconfig` output. Lower-layer devices such as packet
/// schedulers, WFP native MAC layer filters, Hyper-V virtual switch plumbing, 6to4/tunnel
/// adapters and bridge devices are filtered out.
pub fn is_windows_ipconfig_adapter_name(name: &str, description: &str) -> bool {
    const PLUMBING: &[&str] = &[
        "packet scheduler",
        "wfp native mac layer",
        "lightweight filter",
        "hyper-v virtual switch",
        "network bridge",
        "6to4 adapter",
        "isatap",
        "teredo",
        "wan miniport",
    ];
    let haystack = format!("{name} {description}").to_lowercase();
    !PLUMBING.iter().any(|needle| haystack.contains(needle))
}

/// True for user-visible link types: Ethernet, PPP, Wi-Fi and software loopback. Loopback is
/// kept so it is reported with `is_loopback` set; the server's default evaluation skips it,
/// an explicit config can still select it.
pub fn is_windows_reportable_if_type(if_type: u32) -> bool {
    const ETHERNET_CSMACD: u32 = 6;
    const PPP: u32 = 23;
    const SOFTWARE_LOOPBACK: u32 = 24;
    const IEEE80211: u32 = 71;
    matches!(if_type, ETHERNET_CSMACD | PPP | IEEE80211 | SOFTWARE_LOOPBACK)
}

/// Cumulative 64-bit counters of one interface from `/proc/net/dev`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProcCounters {
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub rx_errors: u64,
    pub rx_drops: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub tx_errors: u64,
    pub tx_drops: u64,
}

/// Parses `/proc/net/dev` text. The two header lines are skipped. A malformed row is left
/// out so its interface is marked unreadable instead of reporting zeros.
pub fn parse_proc_net_dev(text: &str) -> HashMap<String, ProcCounters> {
    let mut interfaces = HashMap::new();
    for line in text.lines().skip(2) {
        let Some((name, counters)) = line.split_once(':') else {
            continue;
        };
        let name: String = name.chars().filter(|ch| !ch.is_whitespace()).collect();
        // Receive: bytes packets errs drop fifo frame compressed multicast, then transmit:
        // bytes packets errs drop ...; only the first four of each are used.
        let fields: Vec<u64> = counters
            .split_whitespace()
            .map_while(|field| field.parse().ok())
            .collect();
        if name.is_empty() || fields.len() < 12 {
            continue;
        }
        interfaces.insert(
            name,
            ProcCounters {
                rx_bytes: fields[0],
                rx_packets: fields[1],
                rx_errors: fields[2],
                rx_drops: fields[3],
                tx_bytes: fields[8],
                tx_packets: fields[9],
                tx_errors: fields[10],
                tx_drops: fields[11],
            },
        );
    }
    interfaces
}

/// One interface as read from the OS: cumulative counters plus identity and state.
/// [`NetworkCollector::process_readings`] turns these into per-interval [`NetworkMetrics`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceReading {
    pub name: String,
    /// Stable identity used to track counters between samples (Windows `IfIndex`); the
    /// display name can change. Empty means use `name`.
    pub key: String,
    /// False when the OS counters could not be read; the sample is then skipped and the
    /// previous baseline kept rather than diffing zeros.
    pub counters_valid: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_drops: u64,
    pub tx_drops: u64,
    pub ip_address: String,
    pub mac_address: String,
    pub is_up: bool,
    pub is_loopback: bool,
}

impl Default for InterfaceReading {
    fn default() -> Self {
        Self {
            name: String::new(),
            key: String::new(),
            counters_valid: true,
            rx_bytes: 0,
            tx_bytes: 0,
            rx_packets: 0,
            tx_packets: 0,
            rx_errors: 0,
            tx_errors: 0,
            rx_drops: 0,
            tx_drops: 0,
            ip_address: String::new(),
            mac_address: String::new(),
            is_up: false,
            is_loopback: false,
        }
    }
}

/// Counters of one interface at the previous sample.
#[derive(Debug, Clone, Copy)]
struct InterfaceSample {
    rx_bytes: u64,
    tx_bytes: u64,
    rx_packets: u64,
    tx_packets: u64,
    rx_errors: u64,
    tx_errors: u64,
    rx_drops: u64,
    tx_drops: u64,
    sampled_at: Instant,
}

#[derive(Debug, Default)]
pub struct NetworkCollector {
    previous: HashMap<String, InterfaceSample>,
}

impl NetworkCollector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Converts cumulative OS readings taken at `now` into metrics: byte and packet rates per
    /// second, and error/drop counts as the change since the previous call (0 on the first
    /// sample of an interface), then remembers the readings for the next call.
    pub fn process_readings(&mut self, readings: &[InterfaceReading], now: Instant) -> Vec<NetworkMetrics> {
        let mut result = Vec::with_capacity(readings.len());
        let mut current: HashMap<String, InterfaceSample> = HashMap::new();

        for reading in readings {
            let mut network = NetworkMetrics {
                interface_name: reading.name.clone(),
                ip_address: reading.ip_address.clone(),
                mac_address: reading.mac_address.clone(),
                is_up: reading.is_up,
                is_loopback: reading.is_loopback,
                ..NetworkMetrics::default()
            };

            let key = if reading.key.is_empty() {
                &reading.name
            } else {
                &reading.key
            };
            let previous = self.previous.get(key);
            if !reading.counters_valid {
                // Unreadable counters: report no rates and keep the old baseline so the next
                // good sample is not diffed against zeros.
                if let Some(previous) = previous {
                    current.insert(key.clone(), *previous);
                }
                result.push(network);
                continue;
            }
            if let Some(before) = previous {
                let elapsed = now.saturating_duration_since(before.sampled_at).as_secs_f64();
                network.bytes_recv_per_sec = per_second(before.rx_bytes, reading.rx_bytes, elapsed);
                network.bytes_sent_per_sec = per_second(before.tx_bytes, reading.tx_bytes, elapsed);
                network.packets_recv_per_sec = per_second(before.rx_packets, reading.rx_packets, elapsed);
                network.packets_sent_per_sec = per_second(before.tx_packets, reading.tx_packets, elapsed);
                // Errors and drops are reported as the change since the last sample so a
                // historic blip does not look like a live fault (#152).
                network.errors_in = counter_delta(before.rx_errors, reading.rx_errors);
                network.errors_out = counter_delta(before.tx_errors, reading.tx_errors);
                network.drops_in = counter_delta(before.rx_drops, reading.rx_drops);
                network.drops_out = counter_delta(before.tx_drops, reading.tx_drops);
            }

            current.insert(
                key.clone(),
                InterfaceSample {
                    rx_bytes: reading.rx_bytes,
                    tx_bytes: reading.tx_bytes,
                    rx_packets: reading.rx_packets,
                    tx_packets: reading.tx_packets,
                    rx_errors: reading.rx_errors,
                    tx_errors: reading.tx_errors,
                    rx_drops: reading.rx_drops,
                    tx_drops: reading.tx_drops,
                    sampled_at: now,
                },
            );
            result.push(network);
        }

        // Replacing the map also forgets interfaces that have disappeared.
        self.previous = current;
        result
    }
}

impl Collector for NetworkCollector {
    fn name(&self) -> &'static str {
        "network"
    }

    fn update(&mut self, metrics: &mut SystemMetrics) -> anyhow::Result<()> {
        metrics.networks.clear();
        metrics.networks = self.process_readings(&read_interfaces()?, Instant::now());
        log::trace!("Network collector updated interfaces={}", metrics.networks.len());
        Ok(())
    }
}

// ── Linux ────────────────────────────────────────────────────────────────────

/// Owns the list `getifaddrs` allocated and frees it with `freeifaddrs`.
#[cfg(target_os = "linux")]
struct IfAddrsList(*mut libc::ifaddrs);

#[cfg(target_os = "linux")]
impl IfAddrsList {
    fn read() -> Option<Self> {
        let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: `list` is a valid out-pointer; on success it receives a list we own.
        (unsafe { libc::getifaddrs(&mut list) } == 0).then_some(Self(list))
    }

    fn entries(&self) -> impl Iterator<Item = &libc::ifaddrs> {
        let mut next = self.0;
        std::iter::from_fn(move || {
            // SAFETY: `next` is null or points to a list node that lives as long as `self`.
            let entry = unsafe { next.as_ref() }?;
            next = entry.ifa_next;
            Some(entry)
        })
    }
}

#[cfg(target_os = "linux")]
impl Drop for IfAddrsList {
    fn drop(&mut self) {
        // SAFETY: `self.0` came from a successful getifaddrs and is freed exactly once.
        unsafe { libc::freeifaddrs(self.0) };
    }
}

/// What `getifaddrs` knows about one entry's address.
#[cfg(target_os = "linux")]
enum LinkAddress {
    Ip(std::net::IpAddr),
    Mac(String),
}

#[cfg(target_os = "linux")]
fn link_address(entry: &libc::ifaddrs) -> Option<LinkAddress> {
    use std::net::{Ipv4Addr, Ipv6Addr};

    // SAFETY: `ifa_addr` is null or points to a sockaddr of the family it declares.
    let address = unsafe { entry.ifa_addr.as_ref() }?;
    match i32::from(address.sa_family) {
        libc::AF_INET => {
            // SAFETY: the family says this sockaddr is a sockaddr_in.
            let v4 = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in>() };
            Some(LinkAddress::Ip(Ipv4Addr::from(u32::from_be(v4.sin_addr.s_addr)).into()))
        }
        libc::AF_INET6 => {
            // SAFETY: the family says this sockaddr is a sockaddr_in6.
            let v6 = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in6>() };
            Some(LinkAddress::Ip(Ipv6Addr::from(v6.sin6_addr.s6_addr).into()))
        }
        libc::AF_PACKET => {
            // SAFETY: the family says this sockaddr is a sockaddr_ll.
            let link = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_ll>() };
            let length = usize::from(link.sll_halen).min(link.sll_addr.len());
            Some(LinkAddress::Mac(format_mac(&link.sll_addr[..length])))
        }
        _ => None,
    }
}

/// Reads every interface through `getifaddrs`: link state from the flags, IPv4/IPv6
/// addresses from `AF_INET`/`AF_INET6` entries and the MAC from the `AF_PACKET` entry.
/// Counters are filled in from `/proc/net/dev` by the caller.
#[cfg(target_os = "linux")]
fn read_getifaddrs() -> Vec<InterfaceReading> {
    let Some(list) = IfAddrsList::read() else {
        return Vec::new();
    };

    let mut readings: Vec<InterfaceReading> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut addresses: HashMap<String, Vec<String>> = HashMap::new();
    for entry in list.entries() {
        if entry.ifa_name.is_null() {
            continue;
        }
        // SAFETY: `ifa_name` is a NUL-terminated string owned by the list.
        let name = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }
            .to_string_lossy()
            .into_owned();

        let slot = *index.entry(name.clone()).or_insert_with(|| {
            let flags = entry.ifa_flags;
            readings.push(InterfaceReading {
                name: name.clone(),
                is_up: flags & libc::IFF_UP as u32 != 0 && flags & libc::IFF_RUNNING as u32 != 0,
                is_loopback: flags & libc::IFF_LOOPBACK as u32 != 0,
                counters_valid: false, // set once counters are read
                ..InterfaceReading::default()
            });
            readings.len() - 1
        });

        match link_address(entry) {
            Some(LinkAddress::Ip(ip)) => addresses.entry(name).or_default().push(ip.to_string()),
            Some(LinkAddress::Mac(mac)) => readings[slot].mac_address = mac,
            None => {}
        }
    }

    for reading in &mut readings {
        if let Some(found) = addresses.get(&reading.name) {
            reading.ip_address = choose_primary_address(found);
        }
    }
    readings
}

#[cfg(target_os = "linux")]
fn read_interfaces() -> anyhow::Result<Vec<InterfaceReading>> {
    let mut readings = read_getifaddrs();
    let counters = std::fs::read("/proc/net/dev")
        .map(|bytes| parse_proc_net_dev(&String::from_utf8_lossy(&bytes)))
        .unwrap_or_default();

    if readings.is_empty() {
        // getifaddrs failed: fall back to the interfaces /proc knows about. The link state is
        // unknown, so report them down: a configured interface then fails closed (red)
        // instead of looking healthy.
        readings = counters
            .keys()
            .map(|name| InterfaceReading {
                name: name.clone(),
                ..InterfaceReading::default()
            })
            .collect();
    }
    for reading in &mut readings {
        // Interfaces /proc does not list stay unreadable (counters_valid false).
        let Some(found) = counters.get(&reading.name) else {
            continue;
        };
        reading.counters_valid = true;
        reading.rx_bytes = found.rx_bytes;
        reading.rx_packets = found.rx_packets;
        reading.rx_errors = found.rx_errors;
        reading.rx_drops = found.rx_drops;
        reading.tx_bytes = found.tx_bytes;
        reading.tx_packets = found.tx_packets;
        reading.tx_errors = found.tx_errors;
        reading.tx_drops = found.tx_drops;
    }
    Ok(readings)
}

// ── Windows ──────────────────────────────────────────────────────────────────

/// An adapter as `GetAdaptersAddresses` describes it.
#[cfg(windows)]
struct WindowsAdapter {
    if_index: u32,
    if_type: u32,
    name: String,
    ip_address: String,
    mac_address: String,
}

/// Decodes the IP address of a `SOCKADDR_IN` or `SOCKADDR_IN6` given as raw bytes.
#[cfg(windows)]
fn ip_from_sockaddr_bytes(bytes: &[u8]) -> Option<std::net::IpAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 23;
    // sockaddr_in: family(2) port(2) addr(4). sockaddr_in6: family(2) port(2) flowinfo(4) addr(16).
    let family = u16::from_ne_bytes([*bytes.first()?, *bytes.get(1)?]);
    match family {
        AF_INET => Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(bytes.get(4..8)?).ok()?))),
        AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(bytes.get(8..24)?).ok()?,
        ))),
        _ => None,
    }
}

/// Reads a NUL-terminated UTF-16 string; empty for a null pointer.
///
/// # Safety
/// `text` must be null or point to a NUL-terminated UTF-16 string that stays valid for the call.
#[cfg(windows)]
unsafe fn wide_to_string(text: *const u16) -> String {
    if text.is_null() {
        return String::new();
    }
    let mut length = 0;
    // SAFETY: the caller guarantees NUL termination, so every offset up to and including the terminator is readable.
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    // SAFETY: `length` units were just read from `text`.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) })
}

/// Lists the adapters that line up with `ipconfig`, with their primary IP and MAC.
#[cfg(windows)]
fn read_windows_adapters() -> anyhow::Result<Vec<WindowsAdapter>> {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    // The adapter list can change between the size query and the read, so retry a few times.
    // The buffer is u64-backed so the 8-byte-aligned IP_ADAPTER_ADDRESSES structs fit in it.
    let mut size: u32 = 15 * 1024;
    let mut buffer: Vec<u64> = Vec::new();
    let mut status = ERROR_BUFFER_OVERFLOW;
    for _ in 0..4 {
        buffer.resize((size as usize).div_ceil(8), 0);
        // SAFETY: `buffer` is writable for `size` bytes and `size` is a valid in/out pointer.
        status = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                std::ptr::null(),
                buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            )
        };
        if status != ERROR_BUFFER_OVERFLOW {
            break;
        }
    }
    if status != NO_ERROR {
        anyhow::bail!("GetAdaptersAddresses failed with error {status}");
    }

    let mut adapters = Vec::new();
    let mut next: *const IP_ADAPTER_ADDRESSES_LH = buffer.as_ptr().cast();
    // SAFETY: on success the buffer holds a linked list of adapters whose nodes and strings live in `buffer`.
    while let Some(adapter) = unsafe { next.as_ref() } {
        next = adapter.Next;

        // SAFETY: FriendlyName and Description are null or NUL-terminated strings inside `buffer`.
        let (friendly, description) = unsafe {
            (
                wide_to_string(adapter.FriendlyName),
                wide_to_string(adapter.Description),
            )
        };
        let name = if friendly.is_empty() {
            description.clone()
        } else {
            friendly
        };
        if !is_windows_reportable_if_type(adapter.IfType) || !is_windows_ipconfig_adapter_name(&name, &description) {
            continue;
        }

        let mut ips = Vec::new();
        let mut unicast = adapter.FirstUnicastAddress.cast_const();
        // SAFETY: the unicast list is part of the same `buffer`; each node's sockaddr is
        // `iSockaddrLength` readable bytes.
        while let Some(address) = unsafe { unicast.as_ref() } {
            unicast = address.Next;
            let socket = &address.Address;
            if socket.lpSockaddr.is_null() || socket.iSockaddrLength <= 0 {
                continue;
            }
            // SAFETY: see above; the length is positive and the pointer non-null.
            let raw =
                unsafe { std::slice::from_raw_parts(socket.lpSockaddr.cast::<u8>(), socket.iSockaddrLength as usize) };
            if let Some(ip) = ip_from_sockaddr_bytes(raw) {
                if !ip.is_loopback() {
                    ips.push(ip.to_string());
                }
            }
        }

        // SAFETY: Anonymous1 is a union of u64 and a struct of two u32; reading IfIndex is always valid.
        let if_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
        let mac_length = (adapter.PhysicalAddressLength as usize).min(adapter.PhysicalAddress.len());
        adapters.push(WindowsAdapter {
            if_index,
            if_type: adapter.IfType,
            name,
            ip_address: choose_primary_address(&ips),
            mac_address: format_mac(&adapter.PhysicalAddress[..mac_length]),
        });
    }
    Ok(adapters)
}

/// Reads 64-bit counters with `GetIfEntry2` (`MIB_IF_ROW2`). The legacy `GetIfEntry` counters
/// are 32-bit and wrap every ~34 s at 1 Gbit/s.
#[cfg(windows)]
fn read_interfaces() -> anyhow::Result<Vec<InterfaceReading>> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetIfEntry2, MIB_IF_ROW2};
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;

    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

    let mut readings = Vec::new();
    for adapter in read_windows_adapters()? {
        // SAFETY: MIB_IF_ROW2 is plain data for which all-zero bytes are a valid value.
        let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
        row.InterfaceIndex = adapter.if_index;
        // SAFETY: `row` is a valid, writable MIB_IF_ROW2 with its InterfaceIndex set.
        let status = unsafe { GetIfEntry2(&mut row) };
        if status != NO_ERROR {
            log::debug!(
                "Network collector: GetIfEntry2 failed for '{}' with error {status}",
                adapter.name
            );
            continue;
        }

        readings.push(InterfaceReading {
            name: adapter.name,
            key: adapter.if_index.to_string(), // friendly names can change
            ip_address: adapter.ip_address,
            mac_address: adapter.mac_address,
            is_up: row.OperStatus == IfOperStatusUp,
            is_loopback: adapter.if_type == IF_TYPE_SOFTWARE_LOOPBACK,
            rx_bytes: row.InOctets,
            tx_bytes: row.OutOctets,
            // Include non-unicast (broadcast/multicast) packets.
            rx_packets: row.InUcastPkts.saturating_add(row.InNUcastPkts),
            tx_packets: row.OutUcastPkts.saturating_add(row.OutNUcastPkts),
            rx_errors: row.InErrors,
            tx_errors: row.OutErrors,
            rx_drops: row.InDiscards,
            tx_drops: row.OutDiscards,
            ..InterfaceReading::default()
        });
    }
    Ok(readings)
}

#[cfg(all(test, windows))]
mod tests {
    use super::ip_from_sockaddr_bytes;

    #[test]
    fn given_a_sockaddr_in_when_decoded_then_the_ipv4_address_is_returned() {
        // GIVEN the bytes of a SOCKADDR_IN for 192.0.2.10
        let bytes = [2, 0, 0, 0, 192, 0, 2, 10, 0, 0, 0, 0, 0, 0, 0, 0];

        // WHEN decoded
        // THEN
        assert_eq!(ip_from_sockaddr_bytes(&bytes).unwrap().to_string(), "192.0.2.10");
    }

    #[test]
    fn given_a_sockaddr_in6_when_decoded_then_the_ipv6_address_is_returned() {
        // GIVEN the bytes of a SOCKADDR_IN6 for fe80::1
        let mut bytes = [0u8; 28];
        bytes[0] = 23;
        bytes[8] = 0xfe;
        bytes[9] = 0x80;
        bytes[23] = 1;

        // WHEN decoded
        // THEN
        assert_eq!(ip_from_sockaddr_bytes(&bytes).unwrap().to_string(), "fe80::1");
    }

    #[test]
    fn given_truncated_or_unknown_sockaddrs_when_decoded_then_nothing_is_returned() {
        // GIVEN a truncated IPv4 sockaddr, an unknown family and an empty slice
        // WHEN / THEN
        assert!(ip_from_sockaddr_bytes(&[2, 0, 0, 0, 1]).is_none());
        assert!(ip_from_sockaddr_bytes(&[99, 0, 0, 0, 1, 2, 3, 4]).is_none());
        assert!(ip_from_sockaddr_bytes(&[]).is_none());
    }
}
