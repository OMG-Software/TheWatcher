//! The access model of a multi-tenant server (ADR-0018 to ADR-0020): tenants,
//! the three built-in groups of each tenant and the level they give, and the
//! form of a login.
//!
//! A user's groups decide what they may do in their tenant: the highest group
//! wins, and a user is never in no group (removing the last one puts them in
//! viewer). A session acts in one tenant, and a route reaches only that
//! tenant's records: its user's own, or, for a user of the global tenant, the
//! tenant a request names in `TENANT_HEADER`, at the user's own level. The
//! server's settings are managed by the global tenant's operators and admins
//! while they act in the global tenant.

/// The tenant the first start of a new database creates (ADR-0018). Its users
/// may act in any other tenant, at their own level, and its operators and
/// admins manage the server's settings. It is never suspended or deleted.
pub const GLOBAL_TENANT_ID: i64 = 1;

/// The global tenant's name in a new database.
pub const GLOBAL_TENANT_NAME: &str = "Global";

/// The request header that names the tenant a request acts in (ADR-0018). A
/// request without it acts in the user's own tenant; only a user of the
/// global tenant may name another one.
pub const TENANT_HEADER: &str = "X-TheWatcher-Tenant";

/// The request header that names the session a request was made under: the
/// dashboard sends it with every request it makes while signed in, and the
/// server refuses the request with `412` when the session cookie now holds
/// another session (another tab signed out, or signed in, since: even as the
/// same user). The value is the session's public id, as `GET /api/session`
/// gives it (`session_token::public_session_id`). A request without it is not
/// checked.
pub const SESSION_HEADER: &str = "X-TheWatcher-Session";

/// The tenant id the tenant header holds: decimal digits only, above zero.
/// None for anything else, a sign or spaces included.
pub fn parse_tenant_header(value: &str) -> Option<i64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse::<i64>().ok().filter(|tenant_id| *tenant_id > 0)
}

/// The built-in admin's login: the one login that is not an email address
/// (ADR-0020). It is a member of the global tenant's admin group for good.
pub const BUILT_IN_ADMIN_LOGIN: &str = "thewatcher";

/// What a user may do in a tenant. The variants are ordered: a higher level
/// has every right of the lower ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Level {
    /// Reads the tenant (as `global_viewer` read the whole server).
    #[default]
    Viewer,
    /// Also acts on agents, alerts, silences, windows, views and settings.
    Operator,
    /// Also manages users and groups, deletes agents, manages runbooks and
    /// reads webhook URLs.
    Admin,
}

impl Level {
    /// Every level, lowest first: the three groups each tenant has.
    pub const ALL: [Level; 3] = [Level::Viewer, Level::Operator, Level::Admin];

    /// The name of the built-in group that gives this level, which is also
    /// how the API names the level.
    pub fn name(self) -> &'static str {
        match self {
            Level::Viewer => "viewer",
            Level::Operator => "operator",
            Level::Admin => "admin",
        }
    }

    /// The level of a group or level name, or `None` for any other text.
    pub fn from_name(name: &str) -> Option<Level> {
        Level::ALL.into_iter().find(|level| level.name() == name)
    }

    /// The number the database stores for the level (`groups.level`), so a
    /// user's level is the `MAX` of their groups' ranks.
    pub fn rank(self) -> i64 {
        match self {
            Level::Viewer => 1,
            Level::Operator => 2,
            Level::Admin => 3,
        }
    }

    /// The level of a stored rank, or `None` for a number no level has.
    pub fn from_rank(rank: i64) -> Option<Level> {
        Level::ALL.into_iter().find(|level| level.rank() == rank)
    }
}

/// The key a login is unique and compared by: the login in lower case, so
/// `Bob@example.com` and `bob@example.com` are one account (ADR-0020).
/// Nothing else is rewritten: dots and `+` tags count. The sign-in limits are
/// kept per key too, so other capitals earn no fresh allowance.
pub fn login_key(login: &str) -> String {
    login.to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_tenant_header_values_when_parsed_then_only_plain_positive_ids_are_tenants() {
        // GIVEN header values, well formed and not
        // WHEN each is parsed
        // THEN only decimal digits above zero name a tenant
        assert_eq!(parse_tenant_header("7"), Some(7));
        assert_eq!(parse_tenant_header("0042"), Some(42));
        for bad in ["", "0", "-1", "+1", " 1", "1 ", "1.5", "abc", "99999999999999999999"] {
            assert_eq!(parse_tenant_header(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn given_the_levels_when_compared_then_admin_is_above_operator_above_viewer() {
        // GIVEN the three levels
        // WHEN compared
        // THEN they are ordered viewer < operator < admin, and the highest wins
        assert!(Level::Viewer < Level::Operator);
        assert!(Level::Operator < Level::Admin);
        assert_eq!(
            [Level::Viewer, Level::Admin, Level::Operator].into_iter().max(),
            Some(Level::Admin)
        );
    }

    #[test]
    fn given_a_level_when_named_then_its_name_parses_back_and_other_names_do_not() {
        // GIVEN each level
        // WHEN its name is parsed back
        // THEN it is the same level; role names and other text are not levels
        for level in Level::ALL {
            assert_eq!(Level::from_name(level.name()), Some(level));
        }
        assert_eq!(Level::from_name("global_admin"), None);
        for level in Level::ALL {
            assert_eq!(Level::from_rank(level.rank()), Some(level));
        }
        assert_eq!(Level::from_rank(0), None);
        assert_eq!(Level::from_name("Admin"), None);
        assert_eq!(Level::from_name(""), None);
    }

    #[test]
    fn given_logins_differing_only_in_capitals_when_keyed_then_the_keys_are_equal() {
        // GIVEN two logins that differ only in capitals, and one with a + tag
        // WHEN keyed
        // THEN the first two share a key, and the tag still counts
        assert_eq!(login_key("Bob@Example.COM"), "bob@example.com");
        assert_eq!(login_key("Bob@Example.COM"), login_key("bob@example.com"));
        assert_ne!(login_key("bob+ops@example.com"), login_key("bob@example.com"));
        assert_eq!(login_key("ÉVA@example.com"), "éva@example.com");
    }
}
