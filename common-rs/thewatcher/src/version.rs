//! The agent version, as printed by `--version` and logged at startup.
//!
//! Cargo's package version comes from the workspace manifest, which
//! scripts/check_version_consistency.py keeps equal to meson.build.

/// The version of this build, for example `0.11.0`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_the_build_when_the_version_is_read_then_it_is_major_minor_patch() {
        // GIVEN the compiled crate
        // WHEN its version is split on dots
        let parts: Vec<&str> = VERSION.split('.').collect();
        // THEN it has three numeric parts
        assert_eq!(parts.len(), 3, "{VERSION}");
        assert!(parts.iter().all(|part| part.parse::<u32>().is_ok()), "{VERSION}");
    }
}
