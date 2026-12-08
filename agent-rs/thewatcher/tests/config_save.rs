//! Saving `TheWatcherAgent.conf`: round trips, the exact file format shared
//! with the C++ agent, line-break rejection (#148), atomic owner-only writes
//! (#149) and command-line overrides (#150).

use std::fs;
use std::path::{Path, PathBuf};

use tempfile::TempDir;
use thewatcher::config::{AgentConfig, ConfigError};
use thewatcher::log_settings::LogLevel;

const FINGERPRINT: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn read(path: &Path) -> String {
    fs::read_to_string(path).expect("read config")
}

fn new_config(dir: &TempDir) -> (PathBuf, AgentConfig) {
    let path = dir.path().join("TheWatcherAgent.conf");
    let cfg = AgentConfig::load_or_create(&path).expect("create");
    (path, cfg)
}

/// A config with fixed values, so the saved text can be compared exactly.
fn fixed_config() -> AgentConfig {
    AgentConfig {
        agent_id: "11111111-2222-4333-8444-555555555555".to_string(),
        server_address: "tcp://monitor.example:5555".to_string(),
        enrollment_address: "tcp://monitor.example:5556".to_string(),
        agent_public_key: "P".repeat(40),
        agent_secret_key: "S".repeat(40),
        ..AgentConfig::default()
    }
}

fn names_in(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect()
}

// ---- round trip and format ------------------------------------------------------

#[test]
fn given_a_modified_config_when_saved_and_loaded_then_it_equals_the_original() {
    // GIVEN a created config with every persisted field changed
    let dir = TempDir::new().expect("tempdir");
    let (path, mut cfg) = new_config(&dir);
    cfg.server_address = "tcp://192.168.1.100:5555".to_string();
    cfg.enrollment_address = "tcp://192.168.1.100:5556".to_string();
    cfg.server_public_key = "abcdefghijklmnopqrstuvwxyz0123456789ABCD".to_string();
    cfg.server_public_key_fingerprint = FINGERPRINT.to_string();
    cfg.enrollment_token = "0123456789abcdef".to_string();
    cfg.allow_insecure = true;
    cfg.collection_interval = 15;
    cfg.heartbeat_interval = 7;
    cfg.process_limit = 50;
    cfg.log.level = LogLevel::Notice;
    cfg.log.max_size_mib = 0;
    cfg.log.max_files = 12;

    // WHEN saved and loaded again
    cfg.save(&path).expect("save");
    let reloaded = AgentConfig::load_or_create(&path).expect("reload");

    // THEN every field is equal
    assert_eq!(reloaded, cfg);
}

#[test]
fn given_fixed_values_when_saved_then_the_file_is_exactly_what_the_cpp_agent_writes() {
    // GIVEN a config with no optional values
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("TheWatcherAgent.conf");

    // WHEN saved
    fixed_config().save(&path).expect("save");

    // THEN key order and omissions match agent/config.cpp: THEWATCHER_SERVER first, no
    // ALLOW_INSECURE and no ENROLLMENT_TOKEN, empty key and fingerprint lines present
    let expected = format!(
        "THEWATCHER_SERVER=monitor.example\n\
         SERVER_ADDRESS=tcp://monitor.example:5555\n\
         ENROLLMENT_ADDRESS=tcp://monitor.example:5556\n\
         SERVER_PUBLIC_KEY=\n\
         SERVER_PUBLIC_KEY_FINGERPRINT=\n\
         AGENT_ID=11111111-2222-4333-8444-555555555555\n\
         AGENT_PUBLIC_KEY={}\n\
         AGENT_SECRET_KEY={}\n\
         COLLECTION_INTERVAL=30\n\
         HEARTBEAT_INTERVAL=5\n\
         PROCESS_LIMIT=25\n\
         LOG_LEVEL=info\n\
         LOG_MAX_SIZE_MB=10\n\
         LOG_MAX_FILES=5\n",
        "P".repeat(40),
        "S".repeat(40)
    );
    assert_eq!(read(&path), expected);
}

#[test]
fn given_a_token_insecure_flag_and_pinned_key_when_saved_then_those_lines_appear_in_the_cpp_order() {
    // GIVEN every optional value set
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("TheWatcherAgent.conf");
    let mut cfg = fixed_config();
    cfg.allow_insecure = true;
    cfg.enrollment_token = "tok".to_string();
    cfg.server_public_key = "K".repeat(40);
    cfg.server_public_key_fingerprint = FINGERPRINT.to_string();

    // WHEN saved
    cfg.save(&path).expect("save");

    // THEN ALLOW_INSECURE and ENROLLMENT_TOKEN sit between the fingerprint and AGENT_ID
    let text = read(&path);
    let lines: Vec<&str> = text.lines().collect();
    let position = |prefix: &str| lines.iter().position(|l| l.starts_with(prefix)).expect(prefix);
    assert_eq!(lines[position("ALLOW_INSECURE")], "ALLOW_INSECURE=1");
    assert_eq!(lines[position("ENROLLMENT_TOKEN")], "ENROLLMENT_TOKEN=tok");
    assert_eq!(
        position("SERVER_PUBLIC_KEY_FINGERPRINT") + 1,
        position("ALLOW_INSECURE")
    );
    assert_eq!(position("ALLOW_INSECURE") + 1, position("ENROLLMENT_TOKEN"));
    assert_eq!(position("ENROLLMENT_TOKEN") + 1, position("AGENT_ID"));
    assert!(text.ends_with('\n'));
    assert!(!text.contains('\r'));
}

#[test]
fn given_a_file_in_the_format_the_cpp_agent_writes_when_loaded_then_it_reads_correctly_and_saves_back_identically() {
    // GIVEN a file as agent/config.cpp writes it (including THEWATCHER_SERVER and a token)
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("TheWatcherAgent.conf");
    let cpp_text = format!(
        "THEWATCHER_SERVER=monitor.example.internal\n\
         SERVER_ADDRESS=tcp://monitor.example.internal:5555\n\
         ENROLLMENT_ADDRESS=tcp://monitor.example.internal:5556\n\
         SERVER_PUBLIC_KEY={}\n\
         SERVER_PUBLIC_KEY_FINGERPRINT={FINGERPRINT}\n\
         ALLOW_INSECURE=1\n\
         ENROLLMENT_TOKEN=0123456789abcdef\n\
         AGENT_ID=9b2f2c4e-5f3a-4c1d-8e6a-1a2b3c4d5e6f\n\
         AGENT_PUBLIC_KEY={}\n\
         AGENT_SECRET_KEY={}\n\
         COLLECTION_INTERVAL=45\n\
         HEARTBEAT_INTERVAL=10\n\
         PROCESS_LIMIT=100\n\
         LOG_LEVEL=warning\n\
         LOG_MAX_SIZE_MB=20\n\
         LOG_MAX_FILES=3\n",
        "K".repeat(40),
        "P".repeat(40),
        "S".repeat(40),
    );
    fs::write(&path, &cpp_text).expect("seed");

    // WHEN loaded
    let cfg = AgentConfig::load_or_create(&path).expect("load");

    // THEN the values are read
    assert_eq!(cfg.server_address, "tcp://monitor.example.internal:5555");
    assert_eq!(cfg.enrollment_address, "tcp://monitor.example.internal:5556");
    assert_eq!(cfg.server_public_key, "K".repeat(40));
    assert_eq!(cfg.server_public_key_fingerprint, FINGERPRINT);
    assert!(cfg.allow_insecure);
    assert_eq!(cfg.enrollment_token, "0123456789abcdef");
    assert_eq!(cfg.agent_id, "9b2f2c4e-5f3a-4c1d-8e6a-1a2b3c4d5e6f");
    assert_eq!(cfg.collection_interval, 45);
    assert_eq!(cfg.heartbeat_interval, 10);
    assert_eq!(cfg.process_limit, 100);
    assert_eq!(cfg.log.level, LogLevel::Warning);
    assert_eq!((cfg.log.max_size_mib, cfg.log.max_files), (20, 3));

    // AND saving it writes the same bytes, so either agent can take the file over
    cfg.save(&path).expect("save");
    assert_eq!(read(&path), cpp_text);
}

#[test]
fn given_an_empty_server_address_when_saved_then_the_informational_host_is_the_loopback_default() {
    // GIVEN an empty SERVER_ADDRESS (C++: a value naming no host means 127.0.0.1)
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("c.conf");
    let mut cfg = fixed_config();
    cfg.server_address.clear();

    // WHEN saved
    cfg.save(&path).expect("save");

    // THEN the THEWATCHER_SERVER line says 127.0.0.1
    assert!(read(&path).starts_with("THEWATCHER_SERVER=127.0.0.1\nSERVER_ADDRESS=\n"));
}

#[test]
fn given_an_endpoint_with_no_readable_host_when_saved_then_the_thewatcher_server_line_is_omitted() {
    // GIVEN a data endpoint whose host cannot be parsed back
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("c.conf");
    let mut cfg = fixed_config();
    cfg.server_address = "tcp://[::1".to_string();

    // WHEN saved
    cfg.save(&path).expect("save");

    // THEN the file starts at SERVER_ADDRESS (it is authoritative on load)
    let text = read(&path);
    assert!(!text.contains("THEWATCHER_SERVER"), "{text}");
    assert!(text.starts_with("SERVER_ADDRESS=tcp://[::1\n"));
}

#[test]
fn given_an_ipv6_endpoint_when_saved_and_loaded_then_both_endpoints_are_unchanged() {
    // GIVEN a config loaded from a bracketed IPv6 THEWATCHER_SERVER (issue #98)
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("c.conf");
    fs::write(
        &path,
        "THEWATCHER_SERVER=[::1]:5555\nAGENT_ID=a\nAGENT_PUBLIC_KEY=p\nAGENT_SECRET_KEY=s\n",
    )
    .expect("seed");
    let cfg = AgentConfig::load_or_create(&path).expect("load");

    // WHEN saved and loaded again
    cfg.save(&path).expect("save");
    let reloaded = AgentConfig::load_or_create(&path).expect("reload");

    // THEN the endpoints survive
    assert_eq!(reloaded.server_address, "tcp://[::1]:5555");
    assert_eq!(reloaded.enrollment_address, "tcp://[::1]:5556");
}

// ---- insecure flag ---------------------------------------------------------------

#[test]
fn given_only_the_cli_insecure_flag_when_saved_then_allow_insecure_is_not_written() {
    // GIVEN a config with only the process-local flag set
    let dir = TempDir::new().expect("tempdir");
    let (path, mut cfg) = new_config(&dir);
    cfg.allow_insecure_cli = true;

    // WHEN saved and reloaded
    cfg.save(&path).expect("save");
    let reloaded = AgentConfig::load_or_create(&path).expect("reload");

    // THEN the file stays secure
    assert!(!read(&path).contains("ALLOW_INSECURE"));
    assert!(!reloaded.allow_insecure);
    assert!(!reloaded.allow_insecure_cli);
}

#[test]
fn given_a_persisted_allow_insecure_when_saved_and_reloaded_then_it_is_still_set() {
    // GIVEN allow_insecure set by the operator
    let dir = TempDir::new().expect("tempdir");
    let (path, mut cfg) = new_config(&dir);
    cfg.allow_insecure = true;

    // WHEN saved and reloaded
    cfg.save(&path).expect("save");
    let reloaded = AgentConfig::load_or_create(&path).expect("reload");

    // THEN it is set, and the CLI flag is not
    assert!(reloaded.allow_insecure);
    assert!(!reloaded.allow_insecure_cli);
}

// ---- line breaks (issue #148) -----------------------------------------------------

#[test]
fn given_an_injected_line_in_the_server_key_when_saved_then_it_fails_and_the_file_is_untouched() {
    // GIVEN a saved config
    let dir = TempDir::new().expect("tempdir");
    let (path, mut cfg) = new_config(&dir);
    let before = fs::read(&path).expect("read");

    // WHEN the server key carries an injected SERVER_ADDRESS and ALLOW_INSECURE line
    cfg.server_public_key = format!(
        "{}\nSERVER_ADDRESS=tcp://attacker:5555\nALLOW_INSECURE=1",
        "a".repeat(40)
    );
    let error = cfg.save(&path).expect_err("must refuse");

    // THEN save fails naming the key, and the file is byte for byte as before
    assert!(matches!(error, ConfigError::Io(_)));
    assert_eq!(
        error.to_string(),
        "Refusing to save config: SERVER_PUBLIC_KEY contains a line break"
    );
    assert_eq!(fs::read(&path).expect("read"), before);
}

#[test]
fn given_a_carriage_return_or_line_feed_in_any_string_field_when_saved_then_it_fails_and_the_file_is_untouched() {
    type Setter = fn(&mut AgentConfig, String);
    let fields: [(&str, Setter); 8] = [
        ("AGENT_ID", |c, v| c.agent_id = v),
        ("SERVER_ADDRESS", |c, v| c.server_address = v),
        ("ENROLLMENT_ADDRESS", |c, v| c.enrollment_address = v),
        ("SERVER_PUBLIC_KEY", |c, v| c.server_public_key = v),
        ("SERVER_PUBLIC_KEY_FINGERPRINT", |c, v| {
            c.server_public_key_fingerprint = v
        }),
        ("AGENT_PUBLIC_KEY", |c, v| c.agent_public_key = v),
        ("AGENT_SECRET_KEY", |c, v| c.agent_secret_key = v),
        ("ENROLLMENT_TOKEN", |c, v| c.enrollment_token = v),
    ];
    let dir = TempDir::new().expect("tempdir");
    let (path, cfg) = new_config(&dir);
    let before = fs::read(&path).expect("read");

    for (name, set) in fields {
        for bad in ["value\rx", "value\nx"] {
            // GIVEN one field holding a line break
            let mut broken = cfg.clone();
            set(&mut broken, bad.to_string());

            // WHEN saved
            let error = broken.save(&path).expect_err(name);

            // THEN it is refused by name and nothing changed on disk
            assert_eq!(
                error.to_string(),
                format!("Refusing to save config: {name} contains a line break")
            );
            assert_eq!(fs::read(&path).expect("read"), before, "{name}");
        }
    }
}

#[test]
fn given_a_kept_file_value_with_a_line_break_when_saved_then_it_fails() {
    // GIVEN a file value remembered for a command-line override
    let dir = TempDir::new().expect("tempdir");
    let (path, mut cfg) = new_config(&dir);
    cfg.file_server_address = Some("tcp://ok:5555\nALLOW_INSECURE=1".to_string());

    // WHEN saved THEN it is refused
    assert!(matches!(cfg.save(&path), Err(ConfigError::Io(_))));
}

#[test]
fn given_line_breaks_in_overridden_values_when_saved_then_they_are_not_persisted_so_save_succeeds() {
    // GIVEN a CLI override value that would break the file if it were written
    let dir = TempDir::new().expect("tempdir");
    let (path, mut cfg) = new_config(&dir);
    cfg.apply_cli_overrides("tcp://x:1\nALLOW_INSECURE=1", "", "");

    // WHEN saved
    cfg.save(&path)
        .expect("the override is not written, so it is not checked");

    // THEN the file holds the file value
    assert!(!read(&path).contains("ALLOW_INSECURE"));
}

// ---- atomic and owner-only (issue #149) ------------------------------------------

#[test]
fn given_a_saved_config_when_changed_and_saved_again_then_the_new_value_is_on_disk_and_no_temp_file_remains() {
    // GIVEN a saved config in its own directory
    let dir = TempDir::new().expect("tempdir");
    let (path, mut cfg) = new_config(&dir);

    // WHEN it is changed and saved again
    cfg.collection_interval = 77;
    cfg.save(&path).expect("save");

    // THEN the new value is on disk and the directory holds only the config
    assert_eq!(
        AgentConfig::load_or_create(&path).expect("load").collection_interval,
        77
    );
    assert_eq!(names_in(dir.path()), ["TheWatcherAgent.conf"]);
}

#[test]
fn given_a_target_that_is_a_directory_when_saved_then_it_fails_and_leaves_no_temp_file() {
    // GIVEN a config path that is now a directory
    let dir = TempDir::new().expect("tempdir");
    let (path, cfg) = new_config(&dir);
    fs::remove_file(&path).expect("remove");
    fs::create_dir(&path).expect("mkdir");

    // WHEN saved
    let result = cfg.save(&path);

    // THEN it throws and leaves nothing behind
    assert!(matches!(result, Err(ConfigError::Io(_))), "{result:?}");
    assert_eq!(names_in(dir.path()), ["TheWatcherAgent.conf"]);
    assert!(path.is_dir());
}

#[test]
fn given_a_parent_that_is_a_regular_file_when_saved_then_it_fails() {
    // GIVEN a config path whose parent is an existing regular file
    let dir = TempDir::new().expect("tempdir");
    let blocker = dir.path().join("blocker");
    fs::write(&blocker, "not a directory").expect("seed");
    let cfg = AgentConfig {
        agent_id: "agent-err".to_string(),
        ..AgentConfig::default()
    };

    // WHEN saved
    let result = cfg.save(&blocker.join("TheWatcherAgent.conf"));

    // THEN it fails instead of failing silently, and the blocker is untouched
    assert!(matches!(result, Err(ConfigError::Io(_))), "{result:?}");
    assert_eq!(fs::read_to_string(&blocker).expect("read"), "not a directory");
}

#[test]
fn given_missing_parent_directories_when_saved_then_they_are_created() {
    // GIVEN a path below directories that do not exist
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("x").join("y").join("TheWatcherAgent.conf");

    // WHEN saved
    fixed_config().save(&path).expect("save");

    // THEN the file exists
    assert!(path.is_file());
}

#[cfg(unix)]
#[test]
fn given_a_created_and_resaved_config_when_its_mode_is_inspected_then_only_the_owner_can_read_and_write_it() {
    use std::os::unix::fs::PermissionsExt;

    // GIVEN a config that was created, then saved again over the existing file
    let dir = TempDir::new().expect("tempdir");
    let (path, cfg) = new_config(&dir);
    cfg.save(&path).expect("save");

    // WHEN its mode is inspected THEN it is 0600
    assert_eq!(fs::metadata(&path).expect("stat").permissions().mode() & 0o777, 0o600);
}

#[cfg(windows)]
#[test]
fn given_a_created_and_resaved_config_when_its_dacl_is_inspected_then_it_is_protected_and_has_three_entries() {
    // The full DACL inspection is in secure_file_acl.rs; this checks the config goes through it.
    use std::process::Command;

    // GIVEN a config that was created, then saved again over the existing file
    let dir = TempDir::new().expect("tempdir");
    let (path, cfg) = new_config(&dir);
    cfg.save(&path).expect("save");

    // WHEN icacls lists it
    let output = Command::new("icacls").arg(&path).output().expect("icacls");
    let text = String::from_utf8_lossy(&output.stdout);

    // THEN no entry is inherited and Users, Everyone and Authenticated Users are absent
    assert!(!text.contains("(I)"), "{text}");
    for group in ["BUILTIN\\Users", "Everyone", "NT AUTHORITY\\Authenticated Users"] {
        assert!(!text.contains(group), "{group} in {text}");
    }
}

// ---- command-line overrides (issue #150) -------------------------------------------

fn prod_config(dir: &TempDir) -> (PathBuf, AgentConfig) {
    let (path, mut original) = new_config(dir);
    original.server_address = "tcp://prod.example:5555".to_string();
    original.enrollment_address = "tcp://prod.example:5556".to_string();
    original.server_public_key = "P".repeat(40);
    original.server_public_key_fingerprint = "prod-fingerprint".to_string();
    original.save(&path).expect("save");
    (path, original)
}

#[test]
fn given_all_three_overrides_when_the_config_is_saved_then_the_file_keeps_its_own_values() {
    // GIVEN a saved config with endpoints and a pinned key
    let dir = TempDir::new().expect("tempdir");
    let (path, original) = prod_config(&dir);

    // WHEN the agent runs with --server, --enrollment and --server-key and then saves
    let mut cfg = AgentConfig::load_or_create(&path).expect("load");
    cfg.apply_cli_overrides("tcp://test.example:5555", "tcp://test.example:5556", &"T".repeat(40));
    assert_eq!(cfg.server_address, "tcp://test.example:5555");
    assert_eq!(cfg.enrollment_address, "tcp://test.example:5556");
    assert_eq!(cfg.server_public_key, "T".repeat(40));
    assert!(
        cfg.server_public_key_fingerprint.is_empty(),
        "the file's pin is not this key's"
    );
    // enrollment learns the fingerprint for the overridden key
    cfg.server_public_key_fingerprint = "test-fingerprint".to_string();
    cfg.save(&path).expect("save");

    // THEN the file keeps the original values
    let reloaded = AgentConfig::load_or_create(&path).expect("reload");
    assert_eq!(reloaded.server_address, "tcp://prod.example:5555");
    assert_eq!(reloaded.enrollment_address, "tcp://prod.example:5556");
    assert_eq!(reloaded.server_public_key, "P".repeat(40));
    assert_eq!(reloaded.server_public_key_fingerprint, "prod-fingerprint");
    assert_eq!(reloaded.agent_id, original.agent_id);
}

#[test]
fn given_no_overrides_when_enrollment_updates_the_pin_then_the_learned_value_is_saved() {
    // GIVEN a saved config
    let dir = TempDir::new().expect("tempdir");
    let (path, _) = prod_config(&dir);

    // WHEN the agent runs without overrides and enrollment rotates the fingerprint
    let mut cfg = AgentConfig::load_or_create(&path).expect("load");
    cfg.apply_cli_overrides("", "", "");
    cfg.server_public_key_fingerprint = "rotated-fingerprint".to_string();
    cfg.save(&path).expect("save");

    // THEN the learned value is saved as before
    let reloaded = AgentConfig::load_or_create(&path).expect("reload");
    assert_eq!(reloaded.server_address, "tcp://prod.example:5555");
    assert_eq!(reloaded.server_public_key_fingerprint, "rotated-fingerprint");
}

#[test]
fn given_endpoint_only_overrides_when_enrollment_learns_a_key_then_the_other_servers_pin_is_not_saved() {
    // GIVEN a saved config with no key pinned yet
    let dir = TempDir::new().expect("tempdir");
    let (path, mut original) = new_config(&dir);
    original.server_address = "tcp://prod.example:5555".to_string();
    original.enrollment_address = "tcp://prod.example:5556".to_string();
    original.save(&path).expect("save");

    // WHEN the agent runs with --server and --enrollment only and enrollment learns that server's key
    let mut cfg = AgentConfig::load_or_create(&path).expect("load");
    cfg.apply_cli_overrides("tcp://test.example:5555", "tcp://test.example:5556", "");
    cfg.server_public_key = "T".repeat(40);
    cfg.server_public_key_fingerprint = "test-fingerprint".to_string();
    cfg.save(&path).expect("save");

    // THEN the file keeps its endpoints and no key pin
    let reloaded = AgentConfig::load_or_create(&path).expect("reload");
    assert_eq!(reloaded.server_address, "tcp://prod.example:5555");
    assert_eq!(reloaded.enrollment_address, "tcp://prod.example:5556");
    assert!(reloaded.server_public_key.is_empty());
    assert!(reloaded.server_public_key_fingerprint.is_empty());
}

#[test]
fn given_only_a_server_override_when_applied_then_only_the_server_address_changes_but_the_pin_is_remembered() {
    // GIVEN a loaded config with a pin
    let dir = TempDir::new().expect("tempdir");
    let (path, _) = prod_config(&dir);
    let mut cfg = AgentConfig::load_or_create(&path).expect("load");

    // WHEN only --server is applied
    cfg.apply_cli_overrides("tcp://test.example:5555", "", "");

    // THEN the enrollment address and key stay, and the file values are remembered
    assert_eq!(cfg.server_address, "tcp://test.example:5555");
    assert_eq!(cfg.enrollment_address, "tcp://prod.example:5556");
    assert_eq!(cfg.server_public_key, "P".repeat(40));
    assert_eq!(cfg.file_server_address.as_deref(), Some("tcp://prod.example:5555"));
    assert_eq!(cfg.file_enrollment_address, None);
    assert_eq!(cfg.file_server_public_key.as_deref(), Some("P".repeat(40).as_str()));
    assert_eq!(
        cfg.file_server_public_key_fingerprint.as_deref(),
        Some("prod-fingerprint")
    );
}

#[test]
fn given_overrides_applied_twice_when_saved_then_the_first_file_values_are_kept() {
    // GIVEN a loaded config
    let dir = TempDir::new().expect("tempdir");
    let (path, _) = prod_config(&dir);
    let mut cfg = AgentConfig::load_or_create(&path).expect("load");

    // WHEN two overrides are applied in a row
    cfg.apply_cli_overrides("tcp://one:5555", "", "");
    cfg.apply_cli_overrides("tcp://two:5555", "", "");
    cfg.save(&path).expect("save");

    // THEN the file still has the original value, not the first override
    assert_eq!(
        AgentConfig::load_or_create(&path).expect("reload").server_address,
        "tcp://prod.example:5555"
    );
}

#[test]
fn given_empty_overrides_when_applied_then_nothing_is_remembered() {
    // GIVEN a default config
    let mut cfg = AgentConfig::default();

    // WHEN empty overrides are applied
    cfg.apply_cli_overrides("", "", "");

    // THEN the config is unchanged
    assert_eq!(cfg, AgentConfig::default());
}
