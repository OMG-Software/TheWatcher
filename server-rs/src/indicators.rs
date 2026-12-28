//! The one place that defines the indicator names the server raises alerts
//! on (port of `server/indicators.hpp`). The status engine, the offline scan
//! and the API all build and read names through these helpers, so a silence or
//! runbook can only drift from a real alert if this file changes.

pub const CPU: &str = "cpu";
pub const MEMORY: &str = "memory";
/// "disk:<mount point>"
pub const DISK: &str = "disk";
/// "network:<interface>"
pub const NETWORK: &str = "network";
/// "process:<name>"
pub const PROCESS: &str = "process";
/// Users logged in to the host.
pub const LOGINS: &str = "logins";
pub const HEARTBEAT: &str = "Heartbeat";

/// One selectable indicator kind. `qualifier` names what follows the colon in
/// a per-item indicator ("mount point", "interface"); it is empty for kinds
/// that are a single indicator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kind {
    pub name: &'static str,
    pub label: &'static str,
    pub qualifier: &'static str,
}

pub const KINDS: [Kind; 7] = [
    Kind {
        name: CPU,
        label: "CPU",
        qualifier: "",
    },
    Kind {
        name: MEMORY,
        label: "Memory",
        qualifier: "",
    },
    Kind {
        name: DISK,
        label: "Disk (every mount point)",
        qualifier: "mount point",
    },
    Kind {
        name: NETWORK,
        label: "Network (every interface)",
        qualifier: "interface",
    },
    Kind {
        name: PROCESS,
        label: "Watched processes",
        qualifier: "process",
    },
    Kind {
        name: LOGINS,
        label: "Logged-in users",
        qualifier: "",
    },
    Kind {
        name: HEARTBEAT,
        label: "Agent offline (heartbeat)",
        qualifier: "",
    },
];

/// Builds "<kind>:<qualifier>", for example `make(DISK, "/") == "disk:/"`.
pub fn make(kind: &str, qualifier: &str) -> String {
    format!("{kind}:{qualifier}")
}

/// The part before the first colon: "disk:/" -> "disk", "cpu" -> "cpu".
pub fn kind_of(indicator: &str) -> &str {
    indicator.split(':').next().unwrap_or_default()
}

pub fn is_known_kind(kind: &str) -> bool {
    KINDS.iter().any(|k| k.name == kind)
}

/// The spelling the engine uses for a kind written in any case or in the
/// plural form the old dashboard offered ("processes"); `None` if not a kind.
fn canonical_kind(kind: &str) -> Option<&'static str> {
    let folded = kind.to_ascii_lowercase();
    if folded == "processes" {
        return Some(PROCESS);
    }
    KINDS
        .iter()
        .find(|k| k.name.to_ascii_lowercase() == folded)
        .map(|k| k.name)
}

/// Normalises a name typed or stored by a user: a known kind (any case, or the
/// old "processes") gets the engine's spelling, the qualifier is kept as is.
/// Anything else (for example a log-match indicator) is returned unchanged.
pub fn canonical(name: &str) -> String {
    let (kind, rest) = match name.find(':') {
        Some(colon) => (&name[..colon], &name[colon..]),
        None => (name, ""),
    };
    match canonical_kind(kind) {
        Some(kind) => format!("{kind}{rest}"),
        None => name.to_string(),
    }
}

/// True when `name` is, or is a per-item name of, an indicator the server
/// raises itself ("cpu", "disk:/", "Heartbeat", in any case). A log monitor
/// may not use such a name: its alerts would be taken for the built-in ones,
/// so a log match called "Heartbeat" would stop offline alerts, and one called
/// "cpu" would be de-duplicated against and silenced with the CPU alert.
pub fn is_built_in(name: &str) -> bool {
    canonical_kind(kind_of(name)).is_some()
}

/// Names a silence rule may be stored under to suppress an alert on
/// `indicator`: the exact name, its kind (so "disk" silences "disk:/"), and
/// the spellings older dashboards stored ("heartbeat", "processes"). "*" is
/// handled by the store.
pub fn silence_candidates(indicator: &str) -> Vec<String> {
    let mut out = vec![indicator.to_string()];
    let kind = kind_of(indicator);
    if kind != indicator {
        out.push(kind.to_string());
    }
    if kind == PROCESS {
        out.push("processes".to_string());
    } else if kind == HEARTBEAT {
        out.push("heartbeat".to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_a_kind_and_a_qualifier_when_an_indicator_is_built_then_they_are_joined_by_a_colon() {
        // GIVEN per-mount, per-interface and per-process indicator parts
        // WHEN built
        // THEN they use the kind, a colon and the qualifier
        assert_eq!(make(DISK, "/"), "disk:/");
        assert_eq!(make(NETWORK, "eth0"), "network:eth0");
        assert_eq!(make(PROCESS, "nginx"), "process:nginx");
    }

    #[test]
    fn given_indicator_names_when_checked_for_a_built_in_kind_then_only_the_servers_own_kinds_match() {
        // GIVEN names of built-in indicators, in any case and per item, and log-style names
        // WHEN checked
        // THEN only the built-in kinds match
        for name in [
            "cpu",
            "CPU",
            "memory",
            "disk:/",
            "network:eth0",
            "process:nginx",
            "logins",
            "Heartbeat",
            "heartbeat",
            "processes",
        ] {
            assert!(is_built_in(name), "{name}");
        }
        for name in ["log:error", "app-errors", "cpu-errors", "syslog", ""] {
            assert!(!is_built_in(name), "{name}");
        }
    }

    #[test]
    fn given_an_indicator_name_when_its_kind_is_read_then_the_part_before_the_first_colon_is_returned() {
        // GIVEN indicator names, one with a colon inside the qualifier
        // WHEN the kind is read back
        // THEN the part before the first colon is returned
        assert_eq!(kind_of("disk:C:\\"), "disk");
        assert_eq!(kind_of("cpu"), "cpu");
        assert_eq!(kind_of("Heartbeat"), "Heartbeat");
        assert_eq!(kind_of(":x"), "");
    }

    #[test]
    fn given_the_listed_kinds_when_asked_if_known_then_exactly_those_are_known() {
        // GIVEN the seven selectable kinds
        // WHEN asked
        // THEN each is known, in table order, and other spellings are not
        let names: Vec<&str> = KINDS.iter().map(|kind| kind.name).collect();
        assert_eq!(
            names,
            ["cpu", "memory", "disk", "network", "process", "logins", "Heartbeat"]
        );
        assert!(names.iter().all(|name| is_known_kind(name)));
        assert!(!is_known_kind("heartbeat"));
        assert!(!is_known_kind("processes"));
        assert!(!is_known_kind("disk:/"));
        assert!(!is_known_kind(""));
    }

    #[test]
    fn given_the_listed_kinds_when_their_labels_and_qualifiers_are_read_then_they_are_the_documented_ones() {
        // GIVEN the kinds table
        // WHEN read
        // THEN each has its label and qualifier
        let table: Vec<(&str, &str)> = KINDS.iter().map(|kind| (kind.label, kind.qualifier)).collect();
        assert_eq!(
            table,
            [
                ("CPU", ""),
                ("Memory", ""),
                ("Disk (every mount point)", "mount point"),
                ("Network (every interface)", "interface"),
                ("Watched processes", "process"),
                ("Logged-in users", ""),
                ("Agent offline (heartbeat)", ""),
            ]
        );
    }

    #[test]
    fn given_a_per_mount_disk_indicator_when_silence_candidates_are_listed_then_the_exact_name_and_the_kind_are_candidates()
     {
        // GIVEN a per-mount disk indicator
        // WHEN the silence candidates are listed
        let candidates = silence_candidates("disk:/");

        // THEN both the exact indicator and the disk kind are candidates
        assert_eq!(candidates, ["disk:/", "disk"]);
    }

    #[test]
    fn given_the_heartbeat_indicator_when_silence_candidates_are_listed_then_the_lower_case_spelling_is_still_a_candidate()
     {
        // GIVEN the offline Heartbeat indicator
        // WHEN the silence candidates are listed
        let candidates = silence_candidates("Heartbeat");

        // THEN the lower-case spelling the old UI stored is still a candidate
        assert_eq!(candidates, ["Heartbeat", "heartbeat"]);
    }

    #[test]
    fn given_a_process_indicator_when_silence_candidates_are_listed_then_the_plural_spelling_is_still_a_candidate() {
        // GIVEN a process indicator
        // WHEN the silence candidates are listed
        let candidates = silence_candidates("process:nginx");

        // THEN the old plural 'processes' spelling is still a candidate
        assert_eq!(candidates, ["process:nginx", "process", "processes"]);
    }

    #[test]
    fn given_an_indicator_without_a_qualifier_when_silence_candidates_are_listed_then_only_the_name_is_a_candidate() {
        // GIVEN cpu, which has no qualifier
        // WHEN the silence candidates are listed
        // THEN the kind is not repeated
        assert_eq!(silence_candidates("cpu"), ["cpu"]);
    }

    #[test]
    fn given_names_the_old_dashboard_offered_when_canonicalised_then_known_kinds_get_the_engines_spelling() {
        // GIVEN names the old dashboard offered
        // WHEN canonicalised
        // THEN known kinds map to the spelling the engine uses
        assert_eq!(canonical("heartbeat"), "Heartbeat");
        assert_eq!(canonical("processes"), "process");
        assert_eq!(canonical("Disk:/"), "disk:/");
        assert_eq!(canonical("cpu"), "cpu");
        assert_eq!(canonical("*"), "*");
    }

    #[test]
    fn given_a_user_defined_log_indicator_when_canonicalised_then_it_is_left_alone() {
        // GIVEN a user-defined log indicator
        // WHEN canonicalised
        // THEN it is left alone
        assert_eq!(canonical("Auth Failures"), "Auth Failures");
    }

    #[test]
    fn given_a_qualifier_with_mixed_case_when_canonicalised_then_only_the_kind_is_folded() {
        // GIVEN a kind in upper case with a case-sensitive qualifier
        // WHEN canonicalised
        // THEN the kind is folded and the qualifier is kept as is
        assert_eq!(canonical("NETWORK:Eth0"), "network:Eth0");
        assert_eq!(canonical("PROCESSES:Nginx"), "process:Nginx");
        assert_eq!(canonical(""), "");
    }
}
