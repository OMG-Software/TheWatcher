//! Commands, acknowledgements, config updates and the collector config
//! (port of the corresponding scenarios of `common_tests/protocol_test.cpp`
//! and `protocol_compat_test.cpp`).

mod proto_common;

use proto_common::*;
use thewatcher::collector_config::{
    AnomalyConfig, CollectorConfig, DiskMonitorConfig, LogMonitorConfig, LogSource, LoginMonitorConfig,
    NetworkInterfaceConfig, NetworkThresholds, PercentThresholds, ProcessWatchConfig,
};
use thewatcher::commands::{
    AckMessage, CommandMessage, CommandType, ConfigUpdate, SetIntervalArgs, SetProcessLimitArgs,
};
use thewatcher::proto::{ProtoError, Wire, pack, unpack};

fn message<T: std::fmt::Debug>(result: Result<T, ProtoError>) -> String {
    result.expect_err("expected a decode error").0
}

fn round_trip<T: Wire>(value: &T) -> T {
    unpack(&pack(value)).expect("round trip")
}

// ── CommandMessage and AckMessage ────────────────────────────────────────────

#[test]
fn given_a_set_interval_command_when_round_tripped_then_the_embedded_args_unpack() {
    // GIVEN a SET_INTERVAL command carrying packed arguments
    let command = CommandMessage {
        command_type: CommandType::SetInterval as u8,
        command_id: "3f2c1a9e-0000-4000-8000-123456789abc".to_string(),
        args: pack(&SetIntervalArgs { interval_seconds: 60 }),
    };

    // WHEN it is round-tripped
    let decoded = round_trip(&command);

    // THEN the command is unchanged and its args decode to 60
    assert_eq!(decoded, command);
    assert_eq!(unpack::<SetIntervalArgs>(&decoded.args).unwrap().interval_seconds, 60);
}

#[test]
fn given_a_command_without_arguments_when_encoded_then_the_args_are_an_empty_byte_string() {
    // GIVEN a PAUSE command
    let command = CommandMessage {
        command_type: CommandType::Pause as u8,
        command_id: "id".to_string(),
        args: Vec::new(),
    };

    // WHEN it is encoded
    let encoded = pack(&command);

    // THEN it is [4, "id", h''] as libcbor writes it
    assert_eq!(encoded, array(&[uint(4), text("id"), bytes(&[])]));
    assert_eq!(round_trip(&command), command);
}

#[test]
fn given_every_command_type_value_when_mapped_then_it_matches_the_wire_specification() {
    // GIVEN the wire values
    // WHEN they are mapped
    // THEN each yields its command and unknown values yield none
    let expected = [
        (0x01, CommandType::SetInterval),
        (0x02, CommandType::SetProcessLimit),
        (0x03, CommandType::RestartCollectors),
        (0x04, CommandType::Pause),
        (0x05, CommandType::Resume),
        (0x06, CommandType::GetStatus),
        (0x07, CommandType::Disconnect),
    ];
    for (value, command) in expected {
        assert_eq!(CommandType::from_u8(value), Some(command));
        assert_eq!(command as u8, value);
    }
    assert_eq!(CommandType::from_u8(0x00), None);
    assert_eq!(CommandType::from_u8(0x08), None);
}

#[test]
fn given_a_command_with_an_unknown_trailing_field_when_unpacked_then_it_is_ignored() {
    // GIVEN a four-element command
    let bytes = array(&[uint(1), text("id"), bytes(&[9]), array(&[uint(1)])]);

    // WHEN it is unpacked
    let decoded: CommandMessage = unpack(&bytes).unwrap();

    // THEN the known fields decode
    assert_eq!(decoded.args, vec![9]);
}

#[test]
fn given_malformed_commands_when_unpacked_then_each_is_rejected() {
    // GIVEN a short array, a type above 255, text for the args and an indefinite byte string
    // WHEN they are unpacked
    // THEN each yields the C++ message
    assert_eq!(
        message(unpack::<CommandMessage>(&array(&[uint(1), text("id")]))),
        "Invalid CommandMessage CBOR payload"
    );
    assert_eq!(
        message(unpack::<CommandMessage>(&array(&[uint(300), text("id"), bytes(&[])]))),
        "CBOR integer does not fit uint8_t"
    );
    assert_eq!(
        message(unpack::<CommandMessage>(&array(&[uint(1), text("id"), text("zz")]))),
        "Expected definite CBOR byte string"
    );
    assert_eq!(
        message(unpack::<CommandMessage>(&array(&[
            uint(1),
            text("id"),
            vec![0x5F, 0x41, 1, 0xFF]
        ]))),
        "Expected definite CBOR byte string"
    );
}

#[test]
fn given_success_and_failure_acks_when_round_tripped_then_the_outcome_survives() {
    for (success, text_message) in [(true, "applied"), (false, "unknown command type")] {
        // GIVEN an ack
        let ack = AckMessage {
            command_id: "cmd-1".to_string(),
            success,
            message: text_message.to_string(),
        };

        // WHEN it is round-tripped
        let decoded = round_trip(&ack);

        // THEN it is unchanged and encodes as [id, bool, message]
        assert_eq!(decoded, ack);
        assert_eq!(
            pack(&ack),
            array(&[text("cmd-1"), boolean(success), text(text_message)])
        );
    }
}

#[test]
fn given_a_malformed_ack_when_unpacked_then_it_is_rejected() {
    // GIVEN an integer where the success bool belongs, and a two-element ack
    // WHEN they are unpacked
    // THEN each is rejected, while an extra trailing field is accepted
    assert_eq!(
        message(unpack::<AckMessage>(&array(&[text("c"), uint(1), text("m")]))),
        "Expected CBOR bool"
    );
    assert_eq!(
        message(unpack::<AckMessage>(&array(&[text("c"), boolean(true)]))),
        "Invalid AckMessage CBOR payload"
    );
    assert!(unpack::<AckMessage>(&array(&[text("c"), boolean(true), text("m"), uint(9)])).is_ok());
}

// ── SetIntervalArgs and SetProcessLimitArgs ──────────────────────────────────

#[test]
fn given_interval_and_limit_args_when_encoded_then_they_are_one_element_arrays_of_a_nine_byte_int() {
    // GIVEN the arguments
    // WHEN they are encoded
    // THEN they match libcbor's cbor_build_uint64 / negint64 output
    assert_eq!(pack(&SetIntervalArgs { interval_seconds: 60 }), array(&[uint_wide(60)]));
    assert_eq!(pack(&SetProcessLimitArgs { limit: 25 }), array(&[uint_wide(25)]));
    assert_eq!(pack(&SetIntervalArgs { interval_seconds: -5 }), array(&[wide(1, 4)]));
}

#[test]
fn given_args_with_non_default_values_when_round_tripped_then_they_survive() {
    // GIVEN values including negatives and the int limits
    for value in [0, 1, 60, 3600, -1, i32::MIN, i32::MAX] {
        // WHEN they are round-tripped
        // THEN they are unchanged
        assert_eq!(
            round_trip(&SetIntervalArgs {
                interval_seconds: value
            })
            .interval_seconds,
            value
        );
        assert_eq!(round_trip(&SetProcessLimitArgs { limit: value }).limit, value);
    }
}

#[test]
fn given_args_with_the_defaults_when_default_constructed_then_they_match_the_cpp_defaults() {
    // GIVEN default-constructed args
    // WHEN their values are read
    // THEN they are 30 and 25
    assert_eq!(SetIntervalArgs::default().interval_seconds, 30);
    assert_eq!(SetProcessLimitArgs::default().limit, 25);
}

#[test]
fn given_args_outside_the_int_range_when_unpacked_then_they_are_rejected_not_wrapped() {
    // GIVEN 2^32 + 5 (which would wrap to 5), 2^31 and a value below int min
    for value in [uint_wide((1 << 32) + 5), uint(1 << 31), negint((1 << 31) + 1)] {
        // WHEN they are unpacked as args
        let args = array(&[value]);
        let interval = unpack::<SetIntervalArgs>(&args);
        let limit = unpack::<SetProcessLimitArgs>(&args);

        // THEN both are out-of-range errors
        assert_eq!(message(interval), "Integer out of range in command payload");
        assert_eq!(message(limit), "Integer out of range in command payload");
    }
}

#[test]
fn given_args_of_the_wrong_kind_when_unpacked_then_they_are_rejected() {
    // GIVEN a float, a text string, an out-of-int64 value, and an empty array
    // WHEN they are unpacked
    // THEN the int64 reader's messages are returned
    assert_eq!(
        message(unpack::<SetIntervalArgs>(&array(&[double(30.0)]))),
        "Expected CBOR integer"
    );
    assert_eq!(
        message(unpack::<SetIntervalArgs>(&array(&[text("30")]))),
        "Expected CBOR integer"
    );
    assert_eq!(
        message(unpack::<SetIntervalArgs>(&array(&[uint_wide(u64::MAX)]))),
        "CBOR integer does not fit int64_t"
    );
    assert_eq!(
        message(unpack::<SetProcessLimitArgs>(&array(&[wide(1, u64::MAX)]))),
        "CBOR negative integer does not fit int64_t"
    );
    assert_eq!(
        message(unpack::<SetIntervalArgs>(&array(&[]))),
        "Invalid SetIntervalArgs CBOR payload"
    );
    assert_eq!(
        message(unpack::<SetProcessLimitArgs>(&array(&[]))),
        "Invalid SetProcessLimitArgs CBOR payload"
    );
}

#[test]
fn given_args_with_an_extra_element_when_unpacked_then_it_is_ignored() {
    // GIVEN a two-element args array
    // WHEN it is unpacked
    // THEN the first element is used
    let decoded: SetIntervalArgs = unpack(&array(&[uint(45), text("future")])).unwrap();
    assert_eq!(decoded.interval_seconds, 45);
}

// ── Collector config sub-structs ─────────────────────────────────────────────

fn anomaly() -> AnomalyConfig {
    AnomalyConfig {
        multiplier: 2.5,
        baseline_window_hours: 48,
    }
}

fn disk_cfg() -> DiskMonitorConfig {
    DiskMonitorConfig {
        mount_point: "/var".to_string(),
        device: "/dev/sdb1".to_string(),
        enabled: false,
        thresholds: PercentThresholds {
            warning_percent: 70.0,
            degraded_percent: 85.5,
            critical_percent: 99.0,
        },
        anomaly: anomaly(),
    }
}

fn net_cfg() -> NetworkInterfaceConfig {
    NetworkInterfaceConfig {
        interface_name: "eth1".to_string(),
        enabled: true,
        thresholds: NetworkThresholds {
            warning_mbps: 10.5,
            degraded_mbps: 20.5,
            critical_mbps: 30.5,
        },
        anomaly: anomaly(),
    }
}

fn watch_cfg() -> ProcessWatchConfig {
    ProcessWatchConfig {
        name: "sshd".to_string(),
        expected_count: 2,
        enabled: false,
    }
}

fn log_cfg() -> LogMonitorConfig {
    LogMonitorConfig {
        path: "/var/log/syslog".to_string(),
        pattern: "(?i)error|fail\u{e9}".to_string(),
        indicator_name: "errors".to_string(),
        severity: "amber".to_string(),
        enabled: false,
        source: "journal".to_string(),
        target: "nginx.service".to_string(),
    }
}

fn collector_config() -> CollectorConfig {
    CollectorConfig {
        cpu: PercentThresholds {
            warning_percent: 60.0,
            degraded_percent: 75.0,
            critical_percent: 90.0,
        },
        memory: PercentThresholds {
            warning_percent: 65.0,
            degraded_percent: 80.0,
            critical_percent: 92.5,
        },
        cpu_readings: 3,
        memory_readings: 4,
        disk_readings: 5,
        network_readings: 6,
        process_readings: 7,
        disks: vec![disk_cfg(), DiskMonitorConfig::default()],
        networks: vec![net_cfg()],
        processes: vec![watch_cfg()],
        cpu_anomaly: anomaly(),
        memory_anomaly: AnomalyConfig {
            multiplier: 3.0,
            baseline_window_hours: 12,
        },
        stale_after_seconds: 600,
        logs: vec![log_cfg()],
        logins: LoginMonitorConfig {
            enabled: false,
            warning_users: 1,
            degraded_users: 2,
            critical_users: 3,
            readings: 4,
        },
    }
}

#[test]
fn given_every_collector_config_struct_with_non_default_values_when_round_tripped_then_all_fields_survive() {
    // GIVEN populated values
    // WHEN each is packed and unpacked
    // THEN it equals the original
    assert_eq!(round_trip(&anomaly()), anomaly());
    assert_eq!(round_trip(&disk_cfg()), disk_cfg());
    assert_eq!(round_trip(&net_cfg()), net_cfg());
    assert_eq!(round_trip(&watch_cfg()), watch_cfg());
    assert_eq!(round_trip(&log_cfg()), log_cfg());
    assert_eq!(round_trip(&net_cfg().thresholds), net_cfg().thresholds);
    assert_eq!(round_trip(&disk_cfg().thresholds), disk_cfg().thresholds);
    assert_eq!(round_trip(&collector_config()), collector_config());
    assert_eq!(round_trip(&CollectorConfig::default()), CollectorConfig::default());
}

#[test]
fn given_a_collector_config_when_encoded_then_it_is_the_fifteen_element_libcbor_layout() {
    // GIVEN the default collector config
    let encoded = pack(&CollectorConfig::default());

    // WHEN compared with the libcbor layout
    let anomaly = array(&[double(0.0), uint_wide(24)]);
    let expected = array(&[
        thresholds(80.0, 90.0, 95.0),
        thresholds(80.0, 90.0, 95.0),
        uint_wide(1),
        uint_wide(1),
        uint_wide(1),
        uint_wide(1),
        uint_wide(3),
        array(&[]),
        array(&[]),
        array(&[]),
        anomaly.clone(),
        anomaly,
        uint_wide(0),
        array(&[]),
        array(&[boolean(true), uint_wide(0), uint_wide(0), uint_wide(1), uint_wide(1)]),
    ]);

    // THEN the bytes are identical
    assert_eq!(encoded, expected);
}

#[test]
fn given_a_log_monitor_when_encoded_then_the_field_order_is_path_pattern_indicator_severity_enabled_source_target() {
    // GIVEN a log monitor
    // WHEN it is encoded
    // THEN the array is in the order the server expects, source and target last
    // so that agents reading only the first five elements still decode it
    assert_eq!(
        pack(&log_cfg()),
        array(&[
            text("/var/log/syslog"),
            text("(?i)error|fail\u{e9}"),
            text("errors"),
            text("amber"),
            boolean(false),
            text("journal"),
            text("nginx.service")
        ])
    );
}

#[test]
fn given_a_five_element_log_monitor_from_an_older_server_when_unpacked_then_it_is_a_file_monitor() {
    // GIVEN a log monitor as servers before journal and Event Log support sent it
    let five = array(&[
        text("/var/log/syslog"),
        text("ERROR"),
        text("errors"),
        text("red"),
        boolean(true),
    ]);

    // WHEN it is unpacked
    let decoded: LogMonitorConfig = unpack(&five).unwrap();

    // THEN it reads a file and names no target
    assert_eq!(decoded.source, "file");
    assert_eq!(decoded.log_source(), Some(LogSource::File));
    assert_eq!(decoded.target, "");
    assert_eq!(decoded.path, "/var/log/syslog");
}

#[test]
fn given_a_log_monitor_with_a_source_this_build_does_not_know_when_unpacked_then_it_decodes_with_no_known_source() {
    // GIVEN a log monitor from a newer server, with a source added after this
    // build and one more element after it
    let future = array(&[
        text(""),
        text("ERROR"),
        text("errors"),
        text("red"),
        boolean(true),
        text("carrier-pigeon"),
        text("loft-3"),
        uint(42),
    ]);

    // WHEN it is unpacked
    let decoded: LogMonitorConfig = unpack(&future).unwrap();

    // THEN it still decodes, so the rest of the collector config is kept, and
    // the agent can tell that it does not know the source
    assert_eq!(decoded.source, "carrier-pigeon");
    assert_eq!(decoded.target, "loft-3");
    assert_eq!(decoded.log_source(), None);
}

/// The first ten elements of a collector config, in wire order.
fn config_head() -> Vec<Vec<u8>> {
    vec![
        thresholds(1.0, 2.0, 3.0),
        thresholds(4.0, 5.0, 6.0),
        uint(2),
        uint(3),
        uint(4),
        uint(5),
        uint(6),
        array(&[]),
        array(&[]),
        array(&[array(&[text("nginx"), uint(2), boolean(true)])]),
    ]
}

fn with_tail(tail: Vec<Vec<u8>>) -> Vec<u8> {
    array(&[config_head(), tail].concat())
}

#[test]
fn given_a_ten_element_collector_config_when_unpacked_then_the_tail_fields_take_their_defaults() {
    // GIVEN a config from before anomaly detection existed
    // WHEN it is unpacked
    let decoded: CollectorConfig = unpack(&with_tail(vec![])).unwrap();

    // THEN the known fields decode and anomaly, staleness and logs are default
    assert_eq!(
        decoded.cpu,
        PercentThresholds {
            warning_percent: 1.0,
            degraded_percent: 2.0,
            critical_percent: 3.0
        }
    );
    assert_eq!(decoded.process_readings, 6);
    assert_eq!(
        decoded.processes,
        vec![ProcessWatchConfig {
            name: "nginx".to_string(),
            expected_count: 2,
            enabled: true
        }]
    );
    assert_eq!(decoded.cpu_anomaly, AnomalyConfig::default());
    assert_eq!(decoded.stale_after_seconds, 0);
    assert!(decoded.logs.is_empty());
}

#[test]
fn given_twelve_and_thirteen_element_collector_configs_when_unpacked_then_each_appended_field_is_read() {
    // GIVEN configs that add the anomaly pair and then the staleness setting
    let anomalies = vec![array(&[double(2.0), uint(6)]), array(&[double(3.0), uint(7)])];

    // WHEN they are unpacked
    let twelve: CollectorConfig = unpack(&with_tail(anomalies.clone())).unwrap();
    let thirteen: CollectorConfig = unpack(&with_tail([anomalies, vec![uint(90)]].concat())).unwrap();

    // THEN the anomalies come from elements 10 and 11 and staleness from 12
    assert_eq!(
        twelve.cpu_anomaly,
        AnomalyConfig {
            multiplier: 2.0,
            baseline_window_hours: 6
        }
    );
    assert_eq!(
        twelve.memory_anomaly,
        AnomalyConfig {
            multiplier: 3.0,
            baseline_window_hours: 7
        }
    );
    assert_eq!(twelve.stale_after_seconds, 0);
    assert_eq!(thirteen.stale_after_seconds, 90);
    assert!(thirteen.logs.is_empty());
}

#[test]
fn given_a_collector_config_with_one_trailing_anomaly_element_when_unpacked_then_it_is_ignored() {
    // GIVEN eleven elements: the memory anomaly is missing, so neither anomaly is read
    // WHEN it is unpacked
    let decoded: CollectorConfig = unpack(&with_tail(vec![array(&[double(2.0), uint(6)])])).unwrap();

    // THEN both anomalies keep their defaults, as in the C++ decoder
    assert_eq!(decoded.cpu_anomaly, AnomalyConfig::default());
}

#[test]
fn given_a_collector_config_with_extra_trailing_elements_when_unpacked_then_they_are_ignored() {
    // GIVEN fifteen known elements plus two unknown ones, one nested
    let tail = vec![
        array(&[double(2.0), uint(6)]),
        array(&[double(3.0), uint(7)]),
        uint(90),
        array(&[array(&[
            text("/log"),
            text("p"),
            text("i"),
            text("red"),
            boolean(true),
            text("file"),
            text(""),
            uint(1),
        ])]),
        array(&[boolean(false), uint(1), uint(2), uint(3), uint(4), text("future")]),
        array(&[uint(1), array(&[uint(2)])]),
        text("future"),
    ];

    // WHEN it is unpacked
    let decoded: CollectorConfig = unpack(&with_tail(tail)).unwrap();

    // THEN the logs decode (their own extra element ignored) and nothing else changes
    assert_eq!(decoded.logs.len(), 1);
    assert_eq!(decoded.logs[0].path, "/log");
    assert_eq!(decoded.stale_after_seconds, 90);
    assert_eq!((decoded.logins.enabled, decoded.logins.critical_users), (false, 3));
}

#[test]
fn given_short_nested_config_records_when_unpacked_then_their_optional_tails_default() {
    // GIVEN a disk record without anomaly, an interface record without anomaly
    let disk = array(&[text("/"), text("sda"), boolean(true), thresholds(1.0, 2.0, 3.0)]);
    let net = array(&[text("eth0"), boolean(false), thresholds(1.0, 2.0, 3.0)]);

    // WHEN they are unpacked
    let disk: DiskMonitorConfig = unpack(&disk).unwrap();
    let net: NetworkInterfaceConfig = unpack(&net).unwrap();

    // THEN the anomaly defaults apply
    assert_eq!(disk.anomaly, AnomalyConfig::default());
    assert_eq!(net.anomaly, AnomalyConfig::default());
    assert!(!net.enabled);
}

#[test]
fn given_malformed_config_records_when_unpacked_then_each_reports_its_own_error() {
    // GIVEN arrays that are too short for each config type
    // WHEN they are unpacked
    // THEN the per-type shape message is returned
    let empty = array(&[]);
    assert_eq!(
        message(unpack::<PercentThresholds>(&empty)),
        "Invalid PercentThresholds CBOR payload"
    );
    assert_eq!(
        message(unpack::<NetworkThresholds>(&empty)),
        "Invalid NetworkThresholds CBOR payload"
    );
    assert_eq!(
        message(unpack::<AnomalyConfig>(&empty)),
        "Invalid AnomalyConfig CBOR payload"
    );
    assert_eq!(
        message(unpack::<DiskMonitorConfig>(&empty)),
        "Invalid DiskMonitorConfig CBOR payload"
    );
    assert_eq!(
        message(unpack::<NetworkInterfaceConfig>(&empty)),
        "Invalid NetworkInterfaceConfig CBOR payload"
    );
    assert_eq!(
        message(unpack::<ProcessWatchConfig>(&empty)),
        "Invalid ProcessWatchConfig CBOR payload"
    );
    assert_eq!(
        message(unpack::<CollectorConfig>(&empty)),
        "Invalid CollectorConfig CBOR payload"
    );
    assert_eq!(
        message(unpack::<LogMonitorConfig>(&array(&[
            text("a"),
            text("b"),
            text("c"),
            text("d")
        ]))),
        "Invalid LogMonitorConfig CBOR payload"
    );
    let nine = array(&config_head()[..9]);
    assert_eq!(
        message(unpack::<CollectorConfig>(&nine)),
        "Invalid CollectorConfig CBOR payload"
    );
}

#[test]
fn given_integers_where_config_doubles_belong_when_unpacked_then_they_are_rejected() {
    // GIVEN thresholds sent as integers, and a multiplier sent as an integer
    // WHEN they are unpacked
    // THEN neither is converted
    let ints = array(&[uint(80), uint(90), uint(95)]);
    assert_eq!(
        message(unpack::<PercentThresholds>(&ints)),
        "Expected CBOR floating point value"
    );
    assert_eq!(
        message(unpack::<AnomalyConfig>(&array(&[uint(2), uint(24)]))),
        "Expected CBOR floating point value"
    );
}

#[test]
fn given_a_float_where_a_config_int_belongs_when_unpacked_then_it_is_rejected() {
    // GIVEN a baseline window of 24.0, an out-of-range expected count and a bool for an int
    // WHEN they are unpacked
    // THEN the int reader's messages are returned
    assert_eq!(
        message(unpack::<AnomalyConfig>(&array(&[double(2.0), double(24.0)]))),
        "Expected CBOR integer"
    );
    assert_eq!(
        message(unpack::<ProcessWatchConfig>(&array(&[
            text("p"),
            uint(1 << 31),
            boolean(true)
        ]))),
        "CBOR integer does not fit int"
    );
    assert_eq!(
        message(unpack::<ProcessWatchConfig>(&array(&[
            text("p"),
            boolean(true),
            boolean(true)
        ]))),
        "Expected CBOR integer"
    );
}

#[test]
fn given_config_vectors_of_the_wrong_kind_when_unpacked_then_it_is_rejected() {
    // GIVEN a collector config whose disks element is an integer
    let mut head = config_head();
    head[7] = uint(1);

    // WHEN it is unpacked
    // THEN the vector helper's message is returned
    assert_eq!(message(unpack::<CollectorConfig>(&array(&head))), "Expected CBOR array");
}

// ── ConfigUpdate ─────────────────────────────────────────────────────────────

fn config_update() -> ConfigUpdate {
    ConfigUpdate {
        interval_seconds: 15,
        process_limit: 50,
        collector_config: collector_config(),
        heartbeat_interval_seconds: 9,
    }
}

#[test]
fn given_a_config_update_with_collector_settings_when_round_tripped_then_everything_survives() {
    // GIVEN a config update with disks, networks, processes and logs
    // WHEN it is round-tripped
    let decoded = round_trip(&config_update());

    // THEN every field is intact
    assert_eq!(decoded, config_update());
}

#[test]
fn given_the_default_config_update_when_encoded_then_it_is_the_four_element_libcbor_layout() {
    // GIVEN a default update
    // WHEN it is encoded
    let encoded = pack(&ConfigUpdate::default());

    // THEN it is [30, 25, collector config, 5] with 9-byte integers
    let expected = array(&[
        uint_wide(30),
        uint_wide(25),
        pack(&CollectorConfig::default()),
        uint_wide(5),
    ]);
    assert_eq!(encoded, expected);
}

#[test]
fn given_a_legacy_three_element_config_update_when_unpacked_then_the_heartbeat_interval_is_five() {
    // GIVEN an update from a server older than the heartbeat setting
    let bytes = array(&[uint(20), uint(10), pack(&CollectorConfig::default())]);

    // WHEN it is unpacked
    let decoded: ConfigUpdate = unpack(&bytes).unwrap();

    // THEN the heartbeat interval keeps its default of 5
    assert_eq!((decoded.interval_seconds, decoded.process_limit), (20, 10));
    assert_eq!(decoded.heartbeat_interval_seconds, 5);
}

#[test]
fn given_a_config_update_with_trailing_fields_when_unpacked_then_they_are_ignored() {
    // GIVEN a five-element update
    let bytes = array(&[
        uint(20),
        uint(10),
        pack(&CollectorConfig::default()),
        uint(7),
        array(&[uint(1)]),
    ]);

    // WHEN it is unpacked
    let decoded: ConfigUpdate = unpack(&bytes).unwrap();

    // THEN the heartbeat is read
    assert_eq!(decoded.heartbeat_interval_seconds, 7);
}

#[test]
fn given_a_config_update_with_out_of_range_values_when_unpacked_then_it_is_rejected() {
    // GIVEN an interval of 2^32 + 5 and a heartbeat below int min
    let cfg = pack(&CollectorConfig::default());
    let interval = array(&[uint_wide((1 << 32) + 5), uint(10), cfg.clone()]);
    let heartbeat = array(&[uint(1), uint(10), cfg, negint((1 << 31) + 1)]);

    // WHEN they are unpacked
    // THEN the narrowing error is returned
    assert_eq!(
        message(unpack::<ConfigUpdate>(&interval)),
        "Integer out of range in command payload"
    );
    assert_eq!(
        message(unpack::<ConfigUpdate>(&heartbeat)),
        "Integer out of range in command payload"
    );
}

#[test]
fn given_a_malformed_config_update_when_unpacked_then_it_is_rejected() {
    // GIVEN two elements, a float interval, and a collector config that is not an array
    let cfg = pack(&CollectorConfig::default());

    // WHEN they are unpacked
    // THEN each is rejected
    assert_eq!(
        message(unpack::<ConfigUpdate>(&array(&[uint(1), uint(2)]))),
        "Invalid ConfigUpdate CBOR payload"
    );
    assert_eq!(
        message(unpack::<ConfigUpdate>(&array(&[double(1.0), uint(2), cfg]))),
        "Expected CBOR integer"
    );
    assert_eq!(
        message(unpack::<ConfigUpdate>(&array(&[uint(1), uint(2), text("cfg")]))),
        "Invalid CollectorConfig CBOR payload"
    );
}
