//! Metrics messages (port of the metrics scenarios of
//! `common_tests/protocol_test.cpp` and `protocol_compat_test.cpp`).

mod proto_common;

use proto_common::*;
use thewatcher::metrics::{
    CpuMetrics, DiskMetrics, LoginMetrics, LoginSession, MemoryMetrics, NetworkMetrics, ProcessInfo, SystemMetrics,
    TemperatureMetrics,
};
use thewatcher::proto::{Frame, FrameType, ProtoError, Wire, decode_frame, encode_frame, pack, unpack};

fn message<T: std::fmt::Debug>(result: Result<T, ProtoError>) -> String {
    result.expect_err("expected a decode error").0
}

fn round_trip<T: Wire>(value: &T) -> T {
    unpack(&pack(value)).expect("round trip")
}

fn cpu() -> CpuMetrics {
    CpuMetrics {
        usage_percent: 42.5,
        user_percent: 30.25,
        system_percent: 12.25,
        idle_percent: 57.5,
        iowait_percent: 1.5,
        per_core_usage: vec![10.0, 20.5, 99.9, 0.0],
        frequency_mhz: 3600.0,
        num_physical_cores: 4,
        num_logical_cores: 8,
        load_avg_1m: 0.5,
        load_avg_5m: 1.25,
        load_avg_15m: 2.0,
    }
}

fn memory() -> MemoryMetrics {
    MemoryMetrics {
        total_bytes: 17_179_869_184,
        used_bytes: 8_589_934_592,
        free_bytes: 4_294_967_296,
        available_bytes: 6_442_450_944,
        cached_bytes: 2_147_483_648,
        buffers_bytes: 1_073_741_824,
        usage_percent: 50.0,
        swap_total_bytes: u64::MAX,
        swap_used_bytes: 1,
        swap_free_bytes: u64::MAX - 1,
    }
}

fn disk(name: &str) -> DiskMetrics {
    DiskMetrics {
        device: format!("/dev/{name}"),
        mount_point: "/".to_string(),
        filesystem: "ext4".to_string(),
        total_bytes: 500_000_000_000,
        used_bytes: 250_000_000_000,
        free_bytes: 250_000_000_000,
        usage_percent: 50.0,
        read_bytes_per_sec: 1024,
        write_bytes_per_sec: 2048,
    }
}

fn process() -> ProcessInfo {
    ProcessInfo {
        pid: 4_000_000_000,
        name: "nginx".to_string(),
        status: "running".to_string(),
        cpu_percent: 3.75,
        memory_rss_bytes: 123_456_789,
        memory_vms_bytes: 987_654_321,
        username: "www-data".to_string(),
        num_threads: 16,
    }
}

fn network() -> NetworkMetrics {
    NetworkMetrics {
        interface_name: "eth0".to_string(),
        bytes_sent_per_sec: 1000,
        bytes_recv_per_sec: 2000,
        packets_sent_per_sec: 10,
        packets_recv_per_sec: 20,
        errors_in: 1,
        errors_out: 2,
        drops_in: 3,
        drops_out: 4,
        ip_address: "192.168.1.10".to_string(),
        mac_address: "aa:bb:cc:dd:ee:ff".to_string(),
        is_up: true,
        is_loopback: true,
    }
}

fn logins() -> LoginMetrics {
    LoginMetrics {
        available: true,
        sessions: vec![LoginSession {
            username: "alice".to_string(),
            terminal: "pts/0".to_string(),
            remote_host: "192.0.2.7".to_string(),
            login_time_ms: 1_790_000_000_000,
        }],
    }
}

fn system() -> SystemMetrics {
    SystemMetrics {
        cpu: cpu(),
        memory: memory(),
        disks: vec![disk("sda1"), disk("sdb1")],
        temperatures: vec![TemperatureMetrics {
            sensor_name: "coretemp".to_string(),
            sensor_label: "Package id 0".to_string(),
            temperature_celsius: -3.5,
        }],
        top_processes: vec![process()],
        networks: vec![network()],
        os_name: "Ubuntu".to_string(),
        os_version: "24.04 \u{2013} noble".to_string(),
        hostname: "h\u{f6}st-01".to_string(),
        platform: "linux".to_string(),
        uptime_seconds: 123_456.789,
        logins: logins(),
        watched_processes: vec!["nginx".to_string(), "sshd".to_string()],
    }
}

// ── Round trips ──────────────────────────────────────────────────────────────

#[test]
fn given_every_metric_struct_with_non_default_values_when_round_tripped_then_all_fields_survive() {
    // GIVEN populated values of each struct
    // WHEN each is packed and unpacked
    // THEN it equals the original
    assert_eq!(round_trip(&cpu()), cpu());
    assert_eq!(round_trip(&memory()), memory());
    assert_eq!(round_trip(&disk("sda1")), disk("sda1"));
    assert_eq!(round_trip(&process()), process());
    assert_eq!(round_trip(&network()), network());
    assert_eq!(round_trip(&system()), system());
    assert_eq!(
        round_trip(&TemperatureMetrics {
            sensor_name: "a".into(),
            sensor_label: "b".into(),
            temperature_celsius: 71.5
        }),
        TemperatureMetrics {
            sensor_name: "a".into(),
            sensor_label: "b".into(),
            temperature_celsius: 71.5
        }
    );
}

#[test]
fn given_default_metrics_when_round_tripped_then_empty_vectors_and_zeroes_survive() {
    // GIVEN a default SystemMetrics: empty vectors, empty strings, zero numbers
    let empty = SystemMetrics::default();

    // WHEN it is round-tripped
    let decoded = round_trip(&empty);

    // THEN it is unchanged
    assert_eq!(decoded, empty);
}

#[test]
fn given_a_system_metrics_in_a_frame_payload_when_the_frame_is_round_tripped_then_the_metrics_survive() {
    // GIVEN a METRICS frame carrying packed metrics
    let frame = Frame {
        frame_type: FrameType::Metrics as u8,
        payload: pack(&system()),
        ..Frame::default()
    };

    // WHEN the frame is encoded, decoded and its payload unpacked
    let decoded = decode_frame(&encode_frame(&frame)).unwrap();
    let metrics: SystemMetrics = unpack(&decoded.payload).unwrap();

    // THEN the metrics are intact
    assert_eq!(metrics, system());
}

#[test]
fn given_negative_core_counts_when_round_tripped_then_the_sign_survives() {
    // GIVEN cpu and process counters at the int32 limits
    let cpu = CpuMetrics {
        num_physical_cores: -1,
        num_logical_cores: i32::MIN,
        ..CpuMetrics::default()
    };
    let process = ProcessInfo {
        num_threads: i32::MAX,
        ..ProcessInfo::default()
    };

    // WHEN they are round-tripped
    // THEN they are unchanged
    assert_eq!(round_trip(&cpu), cpu);
    assert_eq!(round_trip(&process), process);
}

#[test]
fn given_many_per_core_values_when_round_tripped_then_the_vector_is_intact() {
    // GIVEN 300 cores, which needs a two-byte array header
    let cpu = CpuMetrics {
        per_core_usage: (0..300).map(f64::from).collect(),
        ..CpuMetrics::default()
    };

    // WHEN it is round-tripped
    // THEN all 300 values come back
    assert_eq!(round_trip(&cpu).per_core_usage.len(), 300);
    assert_eq!(round_trip(&cpu), cpu);
}

// ── Floating point values ────────────────────────────────────────────────────

#[test]
fn given_infinities_and_negative_zero_when_round_tripped_then_the_bits_survive() {
    // GIVEN usage values of +inf, -inf and -0.0
    let cpu = CpuMetrics {
        usage_percent: f64::INFINITY,
        user_percent: f64::NEG_INFINITY,
        system_percent: -0.0,
        ..CpuMetrics::default()
    };

    // WHEN it is round-tripped
    let decoded = round_trip(&cpu);

    // THEN each is preserved exactly
    assert_eq!(decoded.usage_percent, f64::INFINITY);
    assert_eq!(decoded.user_percent, f64::NEG_INFINITY);
    assert_eq!(decoded.system_percent.to_bits(), (-0.0f64).to_bits());
}

#[test]
fn given_a_nan_when_encoded_then_it_is_libcbors_canonical_quiet_nan() {
    // GIVEN NaNs with different payloads and sign
    for bits in [f64::NAN.to_bits(), 0x7FF0_0000_0000_0001, 0xFFF8_0000_0000_1234] {
        let temperature = TemperatureMetrics {
            temperature_celsius: f64::from_bits(bits),
            ..Default::default()
        };

        // WHEN it is encoded
        let encoded = pack(&temperature);

        // THEN it is written as 0x7FF8000000000000 like cbor_encode_double does,
        // and decodes back to a NaN
        assert_eq!(&encoded[encoded.len() - 9..], &[0xFB, 0x7F, 0xF8, 0, 0, 0, 0, 0, 0]);
        assert!(round_trip(&temperature).temperature_celsius.is_nan());
    }
}

#[test]
fn given_a_double_when_encoded_then_it_is_always_the_eight_byte_float_form() {
    // GIVEN 1.5, which would fit a half float
    let temperature = TemperatureMetrics {
        temperature_celsius: 1.5,
        ..Default::default()
    };

    // WHEN it is encoded
    let encoded = pack(&temperature);

    // THEN it is FB plus the 8 bytes of the double (cbor_build_float8)
    assert_eq!(encoded, array(&[text(""), text(""), double(1.5)]));
}

// ── Golden bytes in libcbor's encoding ───────────────────────────────────────

#[test]
fn given_memory_metrics_when_encoded_then_counters_use_the_nine_byte_uint_form() {
    // GIVEN memory metrics
    let encoded = pack(&memory());

    // WHEN compared with what libcbor builds (cbor_build_uint64 for every counter)
    let expected = array(&[
        uint_wide(17_179_869_184),
        uint_wide(8_589_934_592),
        uint_wide(4_294_967_296),
        uint_wide(6_442_450_944),
        uint_wide(2_147_483_648),
        uint_wide(1_073_741_824),
        double(50.0),
        uint_wide(u64::MAX),
        uint_wide(1),
        uint_wide(u64::MAX - 1),
    ]);

    // THEN the bytes are identical
    assert_eq!(encoded, expected);
}

#[test]
fn given_cpu_metrics_when_encoded_then_it_matches_the_libcbor_layout() {
    // GIVEN cpu metrics with a negative core count
    let cpu = CpuMetrics {
        num_physical_cores: -2,
        ..cpu()
    };

    // WHEN it is encoded
    let encoded = pack(&cpu);

    // THEN doubles are FB, ints are 9-byte uint/negint, the per-core vector is a definite array
    let expected = array(&[
        double(42.5),
        double(30.25),
        double(12.25),
        double(57.5),
        double(1.5),
        array(&[double(10.0), double(20.5), double(99.9), double(0.0)]),
        double(3600.0),
        wide(1, 1), // -1 - 1 = -2
        uint_wide(8),
        double(0.5),
        double(1.25),
        double(2.0),
    ]);
    assert_eq!(encoded, expected);
}

#[test]
fn given_a_network_interface_when_encoded_then_it_has_thirteen_elements_ending_in_two_bools() {
    // GIVEN an up loopback interface
    let encoded = pack(&network());

    // WHEN inspected
    // THEN the array header is 0x8D and the last two items are true, true
    assert_eq!(encoded[0], 0x8D);
    assert_eq!(&encoded[encoded.len() - 2..], &[0xF5, 0xF5]);
}

#[test]
fn given_libcbor_bytes_for_a_disk_when_unpacked_then_the_fields_match() {
    // GIVEN a disk record as the C++ agent writes it
    let bytes = array(&[
        text("/dev/sda1"),
        text("/"),
        text("ext4"),
        uint_wide(1000),
        uint_wide(400),
        uint_wide(600),
        double(40.0),
        uint_wide(5),
        uint_wide(6),
    ]);

    // WHEN it is unpacked
    let decoded: DiskMetrics = unpack(&bytes).unwrap();

    // THEN the fields are as sent
    assert_eq!(decoded.total_bytes, 1000);
    assert_eq!(decoded.usage_percent, 40.0);
    assert_eq!(decoded.write_bytes_per_sec, 6);
}

#[test]
fn given_integers_of_every_width_when_a_memory_record_is_unpacked_then_all_are_accepted() {
    // GIVEN counters in the 1-, 2-, 4- and 8-byte forms
    let bytes = array(&[
        vec![0x18, 200],
        vec![0x19, 0x01, 0x00],
        vec![0x1A, 0x00, 0x01, 0x00, 0x00],
        uint_wide(1 << 40),
        uint(7),
        uint(8),
        double(1.0),
        uint(0),
        uint(0),
        uint(0),
    ]);

    // WHEN it is unpacked
    let decoded: MemoryMetrics = unpack(&bytes).unwrap();

    // THEN the values are read regardless of width
    assert_eq!(
        (
            decoded.total_bytes,
            decoded.used_bytes,
            decoded.free_bytes,
            decoded.available_bytes
        ),
        (200, 256, 65536, 1 << 40)
    );
}

// ── Legacy shapes and forward compatibility ──────────────────────────────────

fn network_elements() -> Vec<Vec<u8>> {
    vec![
        text("eth0"),
        uint(1),
        uint(2),
        uint(3),
        uint(4),
        uint(5),
        uint(6),
        uint(7),
        uint(8),
        text("10.0.0.1"),
        text("aa:bb"),
        boolean(true),
    ]
}

#[test]
fn given_a_legacy_twelve_element_interface_when_unpacked_then_loopback_defaults_to_false() {
    // GIVEN an interface record from an agent older than 0.9.0
    let bytes = array(&network_elements());

    // WHEN it is unpacked
    let decoded: NetworkMetrics = unpack(&bytes).unwrap();

    // THEN the known fields decode and is_loopback is false
    assert_eq!(decoded.interface_name, "eth0");
    assert_eq!(decoded.drops_out, 8);
    assert!(decoded.is_up);
    assert!(!decoded.is_loopback);
}

#[test]
fn given_an_interface_with_the_loopback_flag_and_an_extra_field_when_unpacked_then_the_flag_is_read() {
    // GIVEN a thirteen-element record plus an unknown nested trailer
    let mut items = network_elements();
    items.push(boolean(true));
    items.push(array(&[text("future"), array(&[uint(1)])]));

    // WHEN it is unpacked
    let decoded: NetworkMetrics = unpack(&array(&items)).unwrap();

    // THEN is_loopback is true and the extra field is ignored
    assert!(decoded.is_loopback);
}

#[test]
fn given_a_non_bool_loopback_flag_when_unpacked_then_it_is_rejected() {
    // GIVEN element 13 holding an integer
    let mut items = network_elements();
    items.push(uint(1));

    // WHEN it is unpacked
    // THEN it is rejected
    assert_eq!(message(unpack::<NetworkMetrics>(&array(&items))), "Expected CBOR bool");
}

#[test]
fn given_an_outer_system_metrics_array_with_an_extra_element_when_unpacked_then_the_fields_are_kept() {
    // GIVEN a packed SystemMetrics whose outer array header is bumped from 13 to 14 elements
    let mut bytes = pack(&system());
    assert_eq!(bytes[0], 0x8D);
    bytes[0] = 0x8E;
    bytes.extend_from_slice(&text("future field"));

    // WHEN it is unpacked
    let decoded: SystemMetrics = unpack(&bytes).unwrap();

    // THEN the known fields are preserved
    assert_eq!(decoded, system());
}

#[test]
fn given_nested_records_with_extra_elements_when_unpacked_then_each_level_ignores_its_extras() {
    // GIVEN a disk record that gained a trailing array element, inside a SystemMetrics
    let mut disk_items = vec![
        text("d"),
        text("/"),
        text("xfs"),
        uint(1),
        uint(2),
        uint(3),
        double(4.0),
        uint(5),
        uint(6),
    ];
    disk_items.push(array(&[uint(1), array(&[uint(2)])]));
    let metrics = array(&[
        pack(&cpu()),
        pack(&memory()),
        array(&[array(&disk_items)]),
        array(&[]),
        array(&[]),
        array(&[]),
        text("os"),
        text("1"),
        text("h"),
        text("linux"),
        double(1.0),
    ]);

    // WHEN it is unpacked
    let decoded: SystemMetrics = unpack(&metrics).unwrap();

    // THEN the disk decodes with its known fields
    assert_eq!(decoded.disks.len(), 1);
    assert_eq!(decoded.disks[0].filesystem, "xfs");
    assert_eq!(decoded.cpu, cpu());
}

#[test]
fn given_vectors_as_indefinite_length_arrays_when_unpacked_then_the_elements_are_read() {
    // GIVEN per-core usage sent as an indefinite array with mixed float widths
    let mut items = vec![
        double(1.0),
        double(2.0),
        double(3.0),
        double(4.0),
        double(5.0),
        indefinite_array(&[double(10.0), single(20.5), vec![0xF9, 0x3C, 0x00]]),
        double(6.0),
        uint(1),
        uint(2),
        double(7.0),
        double(8.0),
        double(9.0),
    ];

    // WHEN it is unpacked
    let decoded: CpuMetrics = unpack(&array(&items)).unwrap();

    // THEN all three values are read and widened
    assert_eq!(decoded.per_core_usage, vec![10.0, 20.5, 1.0]);

    // AND a short indefinite array that ends before the known elements is rejected
    items.truncate(3);
    let short = [vec![0x9F], items.concat(), vec![0xFF]].concat();
    assert_eq!(message(unpack::<CpuMetrics>(&short)), "Invalid CpuMetrics CBOR payload");
}

// ── Rejection paths ──────────────────────────────────────────────────────────

#[test]
fn given_arrays_shorter_than_the_known_shape_when_unpacked_then_each_type_reports_its_own_error() {
    // GIVEN an empty array
    let empty = array(&[]);

    // WHEN it is unpacked as each type
    // THEN the per-type shape message is returned
    assert_eq!(message(unpack::<CpuMetrics>(&empty)), "Invalid CpuMetrics CBOR payload");
    assert_eq!(
        message(unpack::<MemoryMetrics>(&empty)),
        "Invalid MemoryMetrics CBOR payload"
    );
    assert_eq!(
        message(unpack::<DiskMetrics>(&empty)),
        "Invalid DiskMetrics CBOR payload"
    );
    assert_eq!(
        message(unpack::<TemperatureMetrics>(&empty)),
        "Invalid TemperatureMetrics CBOR payload"
    );
    assert_eq!(
        message(unpack::<ProcessInfo>(&empty)),
        "Invalid ProcessInfo CBOR payload"
    );
    assert_eq!(
        message(unpack::<NetworkMetrics>(&array(&network_elements()[..11]))),
        "Invalid NetworkMetrics CBOR payload"
    );
    assert_eq!(
        message(unpack::<SystemMetrics>(&empty)),
        "Invalid SystemMetrics CBOR payload"
    );
}

#[test]
fn given_a_non_array_when_unpacked_as_metrics_then_the_shape_error_is_returned() {
    // GIVEN a map and a string
    // WHEN they are unpacked as a CPU record
    // THEN both are shape errors
    assert_eq!(
        message(unpack::<CpuMetrics>(&[0xA0])),
        "Invalid CpuMetrics CBOR payload"
    );
    assert_eq!(
        message(unpack::<CpuMetrics>(&text("x"))),
        "Invalid CpuMetrics CBOR payload"
    );
}

#[test]
fn given_a_pid_or_thread_count_out_of_range_when_unpacked_then_it_is_rejected() {
    let base = |pid: Vec<u8>, threads: Vec<u8>| {
        array(&[
            pid,
            text("n"),
            text("s"),
            double(0.0),
            uint(1),
            uint(2),
            text("u"),
            threads,
        ])
    };

    // GIVEN a pid of 2^32 and a thread count of 2^31, and one below int min
    // WHEN they are unpacked
    // THEN the narrowing errors are returned
    assert_eq!(
        message(unpack::<ProcessInfo>(&base(uint(1 << 32), uint(1)))),
        "CBOR integer does not fit uint32_t"
    );
    assert_eq!(
        message(unpack::<ProcessInfo>(&base(uint(1), uint(1 << 31)))),
        "CBOR integer does not fit int"
    );
    assert_eq!(
        message(unpack::<ProcessInfo>(&base(uint(1), negint((1 << 31) + 1)))),
        "CBOR integer does not fit int"
    );
    // AND the limits themselves are accepted
    assert!(unpack::<ProcessInfo>(&base(uint(u64::from(u32::MAX)), negint((1 << 31) - 1))).is_ok());
}

#[test]
fn given_a_negative_integer_in_an_unsigned_field_when_unpacked_then_it_is_rejected() {
    // GIVEN -1 as a memory counter
    let mut items = vec![negint(0)];
    items.extend([
        uint(0),
        uint(0),
        uint(0),
        uint(0),
        uint(0),
        double(0.0),
        uint(0),
        uint(0),
        uint(0),
    ]);

    // WHEN it is unpacked
    // THEN it is not an unsigned integer
    assert_eq!(
        message(unpack::<MemoryMetrics>(&array(&items))),
        "Expected CBOR unsigned integer"
    );
}

#[test]
fn given_a_string_field_of_the_wrong_type_when_unpacked_then_it_is_rejected() {
    // GIVEN a disk device sent as a byte string
    let bytes = array(&[
        bytes(b"sda"),
        text("/"),
        text("ext4"),
        uint(1),
        uint(1),
        uint(1),
        double(1.0),
        uint(1),
        uint(1),
    ]);

    // WHEN it is unpacked
    // THEN it is rejected
    assert_eq!(message(unpack::<DiskMetrics>(&bytes)), "Expected definite CBOR string");
}

#[test]
fn given_vector_elements_of_the_wrong_kind_when_unpacked_then_it_is_rejected() {
    // GIVEN per-core usage as a map, as a list holding an integer, and disks as a text string
    let cpu_items = |per_core: Vec<u8>| {
        array(&[
            double(1.0),
            double(2.0),
            double(3.0),
            double(4.0),
            double(5.0),
            per_core,
            double(6.0),
            uint(1),
            uint(2),
            double(7.0),
            double(8.0),
            double(9.0),
        ])
    };

    // WHEN they are unpacked
    // THEN the messages follow the C++ helpers
    assert_eq!(
        message(unpack::<CpuMetrics>(&cpu_items(vec![0xA0]))),
        "Expected CBOR array of doubles"
    );
    assert_eq!(
        message(unpack::<CpuMetrics>(&cpu_items(array(&[uint(1)])))),
        "Expected CBOR floating point value"
    );
    let system_bytes = array(&[
        pack(&cpu()),
        pack(&memory()),
        text("disks"),
        array(&[]),
        array(&[]),
        array(&[]),
        text("o"),
        text("v"),
        text("h"),
        text("p"),
        double(0.0),
    ]);
    assert_eq!(message(unpack::<SystemMetrics>(&system_bytes)), "Expected CBOR array");
}

// ── Logins ───────────────────────────────────────────────────────────────────

#[test]
fn given_a_snapshot_from_an_agent_without_logins_when_unpacked_then_who_is_logged_in_is_unknown() {
    // GIVEN the eleven elements older agents send: the current snapshot without its last two elements
    let mut bytes = pack(&system());
    // The names are an array header and, for each, a one-byte header and the text.
    let tail = pack(&logins()).len() + 1 + (1 + "nginx".len()) + (1 + "sshd".len());
    bytes.truncate(bytes.len() - tail);
    assert_eq!(bytes[0], 0x8D, "a thirteen-element array");
    bytes[0] = 0x8B;

    // WHEN it is unpacked
    let decoded: SystemMetrics = unpack(&bytes).expect("an older snapshot decodes");

    // THEN everything else is there, and the logins are "not available", not "no one"
    assert_eq!(decoded.hostname, system().hostname);
    assert!(!decoded.logins.available);
    assert!(decoded.logins.sessions.is_empty());
    assert!(decoded.watched_processes.is_empty());
}

#[test]
fn given_several_sessions_of_one_account_when_users_are_listed_then_each_account_counts_once() {
    // GIVEN three sessions of two accounts
    let session = |name: &str| LoginSession {
        username: name.to_string(),
        ..LoginSession::default()
    };
    let logins = LoginMetrics {
        available: true,
        sessions: vec![session("bob"), session("alice"), session("bob")],
    };

    // WHEN the users are listed
    // THEN each is there once, sorted
    assert_eq!(logins.users(), ["alice", "bob"]);
}
