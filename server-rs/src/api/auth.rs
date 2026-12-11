//! Sessions, levels and the tenant scope (ADR-0018, ADR-0019): who is signed
//! in, whether their level allows a route, and whether a record is theirs.
//!
//! A session's level is the highest of its user's groups, read with the
//! session on every request, so a change of groups applies to the next
//! request. Its tenant is its user's: every record a route reads or changes
//! must belong to it, and one that belongs to another tenant is refused with
//! 403.

use crate::access::Level;
use crate::store::{BUILT_IN_ADMIN, LAST_ADMIN, ONLY_GROUP, OUT_OF_SCOPE, SessionRecord, UserRecord, ViewRecord};

use super::Api;
use super::error::ApiError;
use super::helpers::now_ms;
use super::origin::rejects_unsafe_browser_origin;
use super::request::Request;

/// The answer for a store result that means "refused": 403 for
/// [`OUT_OF_SCOPE`], 409 for [`LAST_ADMIN`], [`ONLY_GROUP`] and
/// [`BUILT_IN_ADMIN`]; `Ok` for anything else.
pub fn check_refusal(result: i32) -> Result<(), ApiError> {
    match result {
        OUT_OF_SCOPE => Err(ApiError::forbidden("user is outside your tenant")),
        LAST_ADMIN => Err(ApiError::conflict("cannot remove the tenant's last admin")),
        ONLY_GROUP => Err(ApiError::conflict(
            "viewer is the user's only group; add the user to another group first",
        )),
        BUILT_IN_ADMIN => Err(ApiError::conflict("the built-in admin always stays in the admin group")),
        _ => Ok(()),
    }
}

/// Whether the session may see the view: one of its tenant's, and its own or
/// public.
pub fn view_visible_to_session(session: &SessionRecord, view: &ViewRecord) -> bool {
    view.tenant_id == session.tenant_id && (view.is_public || view.owner_user_id == session.user_id)
}

/// Whether the session may edit or delete the view: its owner may, at any
/// level, and so may an operator or admin of the tenant when the view is
/// public (ADR-0019). A viewer can no longer create a view, but one made while
/// they were an operator stays theirs. Making a private view public is checked
/// apart, in `update_view`: it needs an operator or admin.
pub fn can_modify_view(session: &SessionRecord, view: &ViewRecord) -> bool {
    view_visible_to_session(session, view)
        && (view.owner_user_id == session.user_id || (view.is_public && session.level >= Level::Operator))
}

impl Api {
    /// The session of the request's `tw_session` cookie, if it is a live one.
    pub fn current_session(&self, request: &Request) -> Result<Option<SessionRecord>, ApiError> {
        let token = request.cookie("tw_session");
        if token.is_empty() {
            return Ok(None);
        }
        self.purge_expired_sessions_if_due(now_ms());
        // Read the clock again: the purge may have waited (for another writer
        // or the store's lock), and a session that expired meanwhile must be
        // refused.
        Ok(self.store.get_session(&token, now_ms())?)
    }

    /// The signed-in session, if its level is at least `level`. Errors: 403
    /// for a cross-origin unsafe request, 401 when not signed in, 403
    /// "permission denied" when the level is too low.
    pub fn require_level(&self, request: &Request, level: Level) -> Result<SessionRecord, ApiError> {
        if rejects_unsafe_browser_origin(request) {
            return Err(ApiError::forbidden("cross-origin request rejected"));
        }
        let session = self
            .current_session(request)?
            .ok_or_else(|| ApiError::unauthorized("authentication required"))?;
        if session.level < level {
            return Err(ApiError::forbidden("permission denied"));
        }
        Ok(session)
    }

    /// True when `agent_id` is an agent of the session's tenant.
    pub fn can_access_agent(&self, session: &SessionRecord, agent_id: &str) -> Result<bool, ApiError> {
        Ok(self
            .store
            .get_agent(agent_id)?
            .is_some_and(|agent| agent.tenant_id == session.tenant_id))
    }

    /// [`Api::require_level`] plus access to one agent: 404 "agent not found"
    /// for an unknown id, 403 "agent is outside your tenant" for another
    /// tenant's agent.
    pub fn require_agent_access(
        &self,
        request: &Request,
        level: Level,
        agent_id: &str,
    ) -> Result<SessionRecord, ApiError> {
        let session = self.require_level(request, level)?;
        match self.store.get_agent(agent_id)? {
            None => Err(ApiError::not_found("agent not found")),
            Some(agent) if agent.tenant_id != session.tenant_id => {
                Err(ApiError::forbidden("agent is outside your tenant"))
            }
            Some(_) => Ok(session),
        }
    }

    /// For an agent id a request names (`"*"`, every agent of the tenant,
    /// passes): 403 `message` when it is another tenant's agent. An unknown
    /// id passes here; `check_body_agent` answers it with 404.
    pub fn require_tenant_agent_or_wildcard(
        &self,
        session: &SessionRecord,
        agent_id: &str,
        message: &str,
    ) -> Result<(), ApiError> {
        if agent_id == "*" {
            return Ok(());
        }
        match self.store.get_agent(agent_id)? {
            Some(agent) if agent.tenant_id != session.tenant_id => Err(ApiError::forbidden(message)),
            _ => Ok(()),
        }
    }

    /// The user, when it exists and belongs to the session's tenant: 404 for
    /// an unknown id, 403 for another tenant's user.
    pub fn user_in_tenant(&self, session: &SessionRecord, user_id: i64) -> Result<UserRecord, ApiError> {
        match self.store.get_user(user_id)? {
            None => Err(ApiError::not_found("user not found")),
            Some(user) if user.tenant_id != session.tenant_id => {
                Err(ApiError::forbidden("user is outside your tenant"))
            }
            Some(user) => Ok(user),
        }
    }
}
