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

pub const KINDS: [Kind; 6] = [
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
