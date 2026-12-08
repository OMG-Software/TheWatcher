//! Behaviour of the network collector (port of `agent_tests/network_collector_test.cpp` and the
//! Windows adapter scenarios in `agent_tests/collector_contract_test.cpp`).

use std::time::{Duration, Instant};

use thewatcher::collectors::Collector;
use thewatcher::collectors::network::{
    InterfaceReading, NetworkCollector, choose_primary_address, counter_delta, format_mac,
    is_windows_ipconfig_adapter_name, is_windows_reportable_if_type, parse_proc_net_dev, per_second,
};
use thewatcher::metrics::SystemMetrics;

fn reading(rx_bytes: u64, tx_bytes: u64, errors: u64, drops: u64) -> InterfaceReading {
    InterfaceReading {
        name: "eth0".into(),
        rx_bytes,
        tx_bytes,
        rx_packets: rx_bytes / 100,
        tx_packets: tx_bytes / 100,
        rx_errors: errors,
        tx_errors: errors,
        rx_drops: drops,
        tx_drops: drops,
        ip_address: "192.0.2.10".into(),
        mac_address: "aa:bb:cc:dd:ee:ff".into(),
        is_up: true,
        ..InterfaceReading::default()
    }
}

fn addresses(list: &[&str]) -> Vec<String> {
    list.iter().map(|a| a.to_string()).collect()
}

#[test]
fn given_a_counter_that_grew_when_the_delta_is_taken_then_it_is_the_difference() {
    assert_eq!(counter_delta(100, 150), 50);
}

#[test]
fn given_a_counter_that_went_backwards_when_the_delta_is_taken_then_it_is_the_value_since_the_reset() {
    // GIVEN a counter that went backwards because the interface was reset
    // WHEN / THEN the delta is what was counted since the reset, not zero and not a huge unsigned wrap
    assert_eq!(counter_delta(150, 40), 40);
}

#[test]
fn given_a_64_bit_counter_crossing_the_32_bit_boundary_when_the_delta_is_taken_then_it_is_exact() {
    // GIVEN a 64-bit octet counter that crosses the 32-bit boundary
    // WHEN / THEN the delta is the true difference, not a 32-bit wrapped value
    assert_eq!(counter_delta(0xFFFF_FF00, 0x1_0000_0100), 0x200);
}

#[test]
fn given_no_elapsed_time_when_a_rate_is_taken_then_it_is_zero() {
    assert_eq!(per_second(0, 1000, 0.0), 0);
    assert_eq!(per_second(0, 1000, 2.0), 500);
}

#[test]
fn given_one_sample_when_a_second_arrives_then_rates_are_per_second_and_errors_are_deltas() {
    // GIVEN a collector that has seen one sample of an interface
    let mut collector = NetworkCollector::new();
    let t0 = Instant::now();
    let first = collector.process_readings(&[reading(1_000, 2_000, 7, 3)], t0);

    // THEN the first sample reports zero rates and zero error and drop deltas
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].bytes_recv_per_sec, 0);
    assert_eq!(first[0].bytes_sent_per_sec, 0);
    assert_eq!(first[0].errors_in, 0);
    assert_eq!(first[0].drops_out, 0);

    // WHEN a second sample arrives two seconds later with more traffic, errors and drops
    let second = collector.process_readings(&[reading(5_000, 2_400, 12, 4)], t0 + Duration::from_secs(2));

    // THEN rates are the byte delta divided by the elapsed time
    assert_eq!(second[0].bytes_recv_per_sec, 2_000);
    assert_eq!(second[0].bytes_sent_per_sec, 200);
    assert_eq!(second[0].packets_recv_per_sec, 20);
    assert_eq!(second[0].packets_sent_per_sec, 2);
    // AND errors and drops are the change since the previous sample, not the running total
    assert_eq!(second[0].errors_in, 5);
    assert_eq!(second[0].errors_out, 5);
    assert_eq!(second[0].drops_in, 1);
    assert_eq!(second[0].drops_out, 1);

    // WHEN a third sample has no new errors
    let third = collector.process_readings(&[reading(5_000, 2_400, 12, 4)], t0 + Duration::from_secs(4));

    // THEN the deltas and rates return to zero
    assert_eq!(third[0].errors_in, 0);
    assert_eq!(third[0].drops_in, 0);
    assert_eq!(third[0].bytes_recv_per_sec, 0);
}

#[test]
fn given_counters_that_reset_when_the_next_sample_arrives_then_the_rate_counts_what_accumulated_since() {
    // GIVEN a collector with a baseline
    let mut collector = NetworkCollector::new();
    let t0 = Instant::now();
    collector.process_readings(&[reading(1_000, 2_000, 7, 3)], t0);

    // WHEN the interface counters reset below their previous values
    let second = collector.process_readings(&[reading(400, 600, 1, 0)], t0 + Duration::from_secs(2));

    // THEN the rate counts what accumulated since the reset instead of reporting zero
    assert_eq!(second[0].bytes_recv_per_sec, 200);
    assert_eq!(second[0].bytes_sent_per_sec, 300);
    assert_eq!(second[0].errors_in, 1);
}

#[test]
fn given_address_mac_state_and_loopback_flag_when_processed_then_identity_fields_pass_through() {
    // GIVEN a loopback reading and a normal reading
    let mut collector = NetworkCollector::new();
    let lo = InterfaceReading {
        name: "lo0".into(),
        is_loopback: true,
        is_up: false,
        ..reading(0, 0, 0, 0)
    };

    // WHEN processed
    let out = collector.process_readings(&[lo, reading(0, 0, 0, 0)], Instant::now());

    // THEN identity and state fields pass through unchanged
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].interface_name, "lo0");
    assert!(out[0].is_loopback);
    assert!(!out[0].is_up);
    assert_eq!(out[1].ip_address, "192.0.2.10");
    assert_eq!(out[1].mac_address, "aa:bb:cc:dd:ee:ff");
    assert!(out[1].is_up);
    assert!(!out[1].is_loopback);
}

#[test]
fn given_an_adapter_with_a_stable_key_when_its_name_changes_then_history_follows_the_key() {
    // GIVEN a Windows-style adapter identified by a stable key
    let mut collector = NetworkCollector::new();
    let t0 = Instant::now();
    let first = InterfaceReading {
        key: "12".into(),
        name: "Ethernet".into(),
        ..reading(1_000, 0, 0, 0)
    };
    collector.process_readings(&[first], t0);

    // WHEN the adapter is renamed between samples
    let second = InterfaceReading {
        key: "12".into(),
        name: "Ethernet (renamed)".into(),
        ..reading(3_000, 0, 0, 0)
    };
    let out = collector.process_readings(&[second], t0 + Duration::from_secs(2));

    // THEN its rate is computed against the earlier sample and the new name is shown
    assert_eq!(out[0].interface_name, "Ethernet (renamed)");
    assert_eq!(out[0].bytes_recv_per_sec, 1_000);
}

#[test]
fn given_a_sample_with_unreadable_counters_when_the_next_good_one_arrives_then_the_old_baseline_is_used() {
    // GIVEN a collector with a baseline sample
    let mut collector = NetworkCollector::new();
    let t0 = Instant::now();
    collector.process_readings(&[reading(1_000, 0, 5, 5)], t0);

    // WHEN one sample has unreadable counters (zeros that are not real)
    let bad = InterfaceReading {
        counters_valid: false,
        ..reading(0, 0, 0, 0)
    };
    let skipped = collector.process_readings(&[bad], t0 + Duration::from_secs(2));
    let next = collector.process_readings(&[reading(5_000, 0, 5, 5)], t0 + Duration::from_secs(4));

    // THEN the bad sample reports no rates or deltas
    assert_eq!(skipped[0].bytes_recv_per_sec, 0);
    assert_eq!(skipped[0].errors_in, 0);
    // AND the next good sample is measured against the old baseline and its timestamp (4000 bytes over 4 seconds)
    assert_eq!(next[0].bytes_recv_per_sec, 1_000);
    assert_eq!(next[0].errors_in, 0);
}

#[test]
fn given_an_interface_that_disappears_when_it_returns_then_it_starts_over_with_zero_rates() {
    // GIVEN an interface seen once, then absent from a sample
    let mut collector = NetworkCollector::new();
    let t0 = Instant::now();
    collector.process_readings(&[reading(1_000, 0, 0, 0)], t0);
    collector.process_readings(&[], t0 + Duration::from_secs(1));

    // WHEN it returns
    let out = collector.process_readings(&[reading(9_000, 0, 0, 0)], t0 + Duration::from_secs(2));

    // THEN history was forgotten and it reports 0 like a first sample
    assert_eq!(out[0].bytes_recv_per_sec, 0);
}

#[test]
fn given_a_six_byte_hardware_address_when_formatted_then_it_is_lower_case_colon_separated_hex() {
    // GIVEN a six-byte hardware address
    // WHEN / THEN
    assert_eq!(format_mac(&[0x00, 0x1A, 0x2b, 0xCC, 0x0d, 0xFF]), "00:1a:2b:cc:0d:ff");
}

#[test]
fn given_an_all_zero_or_wrong_length_hardware_address_when_formatted_then_no_mac_is_reported() {
    assert!(format_mac(&[0; 6]).is_empty());
    assert!(format_mac(&[1, 2, 3]).is_empty());
    assert!(format_mac(&[]).is_empty());
}

#[test]
fn given_several_addresses_when_choosing_then_global_ipv4_beats_global_ipv6_beats_link_local() {
    // GIVEN several addresses on one interface
    // WHEN / THEN a global IPv4 address is preferred over IPv6 and link-local addresses
    assert_eq!(
        choose_primary_address(&addresses(&["fe80::1", "2001:db8::5", "192.0.2.10"])),
        "192.0.2.10"
    );
    // a global IPv6 address is preferred over a link-local one when there is no IPv4
    assert_eq!(
        choose_primary_address(&addresses(&["fe80::1", "2001:db8::5"])),
        "2001:db8::5"
    );
    // a link-local address is used when it is all there is (IPv4 link-local first)
    assert_eq!(
        choose_primary_address(&addresses(&["fe80::1", "169.254.3.4"])),
        "169.254.3.4"
    );
    // no addresses yields an empty string
    assert_eq!(choose_primary_address(&[]), "");
}

#[test]
fn given_ipv6_addresses_near_the_link_local_range_when_choosing_then_only_fe80_slash_10_is_link_local() {
    // febf::1 is inside fe80::/10 (link-local); fec0::1 and fe8::1 are outside it
    assert_eq!(
        choose_primary_address(&addresses(&["febf::1", "2001:db8::7"])),
        "2001:db8::7"
    );
    assert_eq!(choose_primary_address(&addresses(&["fec0::1", "febf::1"])), "fec0::1");
    assert_eq!(choose_primary_address(&addresses(&["fe8::1", "febf::1"])), "fe8::1");
}

#[test]
fn given_equally_ranked_addresses_when_choosing_then_the_first_seen_wins() {
    assert_eq!(
        choose_primary_address(&addresses(&["192.0.2.2", "192.0.2.1"])),
        "192.0.2.2"
    );
}

const PROC_NET_DEV: &str = concat!(
    "Inter-|   Receive                                                |  Transmit
",
    " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
",
    "    lo:  123456     789    1    2    0     0          0         0   123456     789    3    4    0     0       0          0
",
    "  eth0: 9000000   6000    5    6    7     8          9        10  4000000    3000   11   12   13    14      15         16
",
    "bad: 1 2 3
",
);

#[test]
fn given_proc_net_dev_text_when_parsed_then_counters_are_keyed_by_interface_name() {
    // GIVEN /proc/net/dev text with two interfaces and a truncated row
    // WHEN parsed
    let counters = parse_proc_net_dev(PROC_NET_DEV);

    // THEN the truncated row is left out so its interface reads as unreadable
    assert_eq!(counters.len(), 2);
    let eth0 = &counters["eth0"];
    assert_eq!(
        (eth0.rx_bytes, eth0.rx_packets, eth0.rx_errors, eth0.rx_drops),
        (9_000_000, 6000, 5, 6)
    );
    assert_eq!(
        (eth0.tx_bytes, eth0.tx_packets, eth0.tx_errors, eth0.tx_drops),
        (4_000_000, 3000, 11, 12)
    );
    assert_eq!(counters["lo"].rx_bytes, 123_456);
    assert!(!counters.contains_key("bad"));
}

#[test]
fn given_a_counter_glued_to_the_colon_when_parsed_then_it_is_still_read() {
    // GIVEN a row where a wide counter leaves no space after the colon
    let text = "h\nh\neth1:123456789012 1 2 3 0 0 0 0 5 6 7 8 0 0 0 0\n";

    // WHEN parsed
    let counters = parse_proc_net_dev(text);

    // THEN it is read
    assert_eq!(counters["eth1"].rx_bytes, 123_456_789_012);
}

#[test]
fn given_visible_adapters_when_classified_then_they_are_reportable() {
    // GIVEN adapter names and descriptions that appear in ipconfig output
    // WHEN / THEN they are treated as reportable adapters
    assert!(is_windows_ipconfig_adapter_name(
        "Ethernet",
        "Realtek PCIe 5GbE Family Controller"
    ));
    assert!(is_windows_ipconfig_adapter_name(
        "vEthernet (External Switch)",
        "Hyper-V Virtual Ethernet Adapter #3"
    ));
    assert!(is_windows_ipconfig_adapter_name(
        "WiFi 2",
        "Qualcomm FastConnect 7800 Wi-Fi 7 High Band Simultaneous Network Adapter"
    ));
    assert!(is_windows_ipconfig_adapter_name(
        "Bluetooth Network Connection",
        "Bluetooth Device (Personal Area Network)"
    ));
}

#[test]
fn given_lower_layer_windows_devices_when_classified_then_they_are_filtered_out() {
    // GIVEN lower-layer Windows networking devices
    // WHEN / THEN they are filtered out before metrics are reported
    assert!(!is_windows_ipconfig_adapter_name(
        "QoS Packet Scheduler",
        "Packet Scheduler Miniport"
    ));
    assert!(!is_windows_ipconfig_adapter_name(
        "WFP Native MAC Layer LightWeight Filter",
        "WFP Native MAC Layer LightWeight Filter"
    ));
    assert!(!is_windows_ipconfig_adapter_name(
        "Hyper-V Virtual Switch",
        "Hyper-V Virtual Switch Extension Adapter"
    ));
    assert!(!is_windows_ipconfig_adapter_name(
        "6to4 Adapter",
        "Microsoft 6to4 Adapter"
    ));
    assert!(!is_windows_ipconfig_adapter_name(
        "Network Bridge",
        "Microsoft Network Bridge"
    ));
    assert!(!is_windows_ipconfig_adapter_name(
        "Teredo Tunneling Pseudo-Interface",
        "Teredo Tunneling Pseudo-Interface"
    ));
    assert!(!is_windows_ipconfig_adapter_name(
        "Local Area Connection* 1",
        "WAN Miniport (IP)"
    ));
}

#[test]
fn given_windows_interface_types_when_classified_then_user_visible_links_and_loopback_are_kept() {
    // GIVEN Windows interface type identifiers
    // WHEN the type is a user-visible link type
    // THEN the collector allows it
    assert!(is_windows_reportable_if_type(6)); // Ethernet
    assert!(is_windows_reportable_if_type(71)); // IEEE 802.11 Wi-Fi
    assert!(is_windows_reportable_if_type(23)); // PPP

    // WHEN the type is loopback or tunnel plumbing
    // THEN loopback is kept (flagged is_loopback) and tunnel plumbing is filtered out
    assert!(is_windows_reportable_if_type(24));
    assert!(!is_windows_reportable_if_type(131));
}

#[test]
fn given_a_fresh_network_collector_when_it_runs_twice_then_real_named_adapters_are_reported_with_sane_values() {
    // GIVEN a fresh NetworkCollector on the host
    let mut collector = NetworkCollector::new();
    let mut metrics = SystemMetrics::default();

    // WHEN the collector runs, twice so rates exist
    collector.update(&mut metrics).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    collector.update(&mut metrics).unwrap();

    // THEN at least one interface is reported and every one has a name
    assert!(!metrics.networks.is_empty(), "no network interfaces were reported");
    assert!(metrics.networks.iter().all(|n| !n.interface_name.is_empty()));
    // AND names are unique, so the dashboard can key on them
    let mut names: Vec<_> = metrics.networks.iter().map(|n| n.interface_name.clone()).collect();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), metrics.networks.len());
    // AND MAC addresses are either empty or well formed
    for net in &metrics.networks {
        assert!(
            net.mac_address.is_empty() || (net.mac_address.len() == 17 && net.mac_address.matches(':').count() == 5)
        );
    }
    assert_eq!(collector.name(), "network");
}

#[test]
fn given_a_second_update_when_it_runs_then_the_interface_list_is_replaced_not_appended() {
    // GIVEN a collector that has run once
    let mut collector = NetworkCollector::new();
    let mut metrics = SystemMetrics::default();
    collector.update(&mut metrics).unwrap();
    let first = metrics.networks.len();

    // WHEN it runs again into the same snapshot
    collector.update(&mut metrics).unwrap();

    // THEN the list is not doubled
    assert_eq!(metrics.networks.len(), first);
}

#[cfg(target_os = "linux")]
#[test]
fn given_a_linux_host_when_the_network_collector_runs_then_loopback_is_up_with_127_0_0_1() {
    // GIVEN a fresh NetworkCollector on a Linux host
    let mut collector = NetworkCollector::new();
    let mut metrics = SystemMetrics::default();

    // WHEN the collector runs
    collector.update(&mut metrics).unwrap();

    // THEN a loopback interface is reported as up with 127.0.0.1
    let loopbacks: Vec<_> = metrics.networks.iter().filter(|n| n.is_loopback).collect();
    assert!(!loopbacks.is_empty());
    for lo in loopbacks {
        assert!(lo.is_up);
        assert_eq!(lo.ip_address, "127.0.0.1");
    }
}
