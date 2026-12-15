//! Sessions, levels and the tenant scope (ADR-0018, ADR-0019): who is signed
//! in, whether their level allows a route, and whether a record is theirs.
//!
//! A session's level is the highest of its user's groups, read with the
//! session on every request, so a change of groups applies to the next
//! request. Its tenant is its user's, or the one a global user names in the
//! tenant header: every record a route reads or changes must belong to it, and
//! one that belongs to another tenant is refused with 403.

use crate::access::GLOBAL_TENANT_ID;
use crate::access::{Level, SESSION_HEADER, TENANT_HEADER, parse_tenant_header};
use crate::session_token::{PUBLIC_SESSION_ID_LEN, public_session_id};
use crate::store::{
    BUILT_IN_ADMIN, BUILT_IN_TENANT, LAST_ADMIN, NAME_TAKEN, ONLY_GROUP, OUT_OF_SCOPE, SessionRecord, TENANT_IN_USE,
    UserRecord, ViewRecord,
};

use super::Api;
use super::audit;
use super::error::ApiError;
use super::helpers::now_ms;
use super::origin::rejects_unsafe_browser_origin;
use super::request::Request;

/// The answer for a store result that means "refused": 403 for
/// [`OUT_OF_SCOPE`], 409 for [`LAST_ADMIN`], [`ONLY_GROUP`],
/// [`BUILT_IN_ADMIN`], [`NAME_TAKEN`], [`BUILT_IN_TENANT`] and
/// [`TENANT_IN_USE`]; `Ok` for anything else.
pub fn check_refusal(result: i32) -> Result<(), ApiError> {
    match result {
        OUT_OF_SCOPE => Err(ApiError::forbidden("user is outside your tenant")),
        LAST_ADMIN => Err(ApiError::conflict("cannot remove the tenant's last admin")),
        ONLY_GROUP => Err(ApiError::conflict(
            "viewer is the user's only group; add the user to another group first",
        )),
        BUILT_IN_ADMIN => Err(ApiError::conflict("the built-in admin always stays in the admin group")),
        NAME_TAKEN => Err(ApiError::conflict("a tenant with this name already exists")),
        BUILT_IN_TENANT => Err(ApiError::conflict("the global tenant is never suspended or deleted")),
        TENANT_IN_USE => Err(ApiError::conflict(
            "only a suspended tenant with no agents can be deleted: suspend it and delete its agents first",
        )),
        _ => Ok(()),
    }
}

/// Whether the session may see the view: one of its tenant's, and its own or
/// public.
pub fn view_visible_to_session(session: &SessionRecord, view: &ViewRecord) -> bool {
    view.tenant_id == session.tenant_id && (view.is_public || view.owner_user_id == session.user_id)
}

/// The tenant the request's tenant header names: None without the header,
/// 400 for a value that is not a tenant id.
pub fn named_tenant(request: &Request) -> Result<Option<i64>, ApiError> {
    let value = request.header(TENANT_HEADER);
    if value.is_empty() {
        return Ok(None);
    }
    parse_tenant_header(value)
        .map(Some)
        .ok_or_else(|| ApiError::bad_request(format!("{TENANT_HEADER} must be a tenant id")))
}

/// Refuses a request whose session user header names another user than the
/// session's: the cookie changed under a multi-step action (another tab
/// signed in), and the step must not go out as whoever is signed in now. No
/// header: nothing to check. 400 for a value that is not a user id, 412 for
/// another user.
fn check_session_header(request: &Request, session: &SessionRecord) -> Result<(), ApiError> {
    let value = request.header(SESSION_HEADER);
    if value.is_empty() {
        return Ok(());
    }
    let well_formed =
        value.len() == PUBLIC_SESSION_ID_LEN && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !well_formed {
        return Err(ApiError::bad_request(format!("{SESSION_HEADER} must be a session id")));
    }
    if value != public_session_id(&session.token)? {
        return Err(ApiError::new(412, "the session changed since this request was made"));
    }
    Ok(())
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
    /// The session of the request's `tw_session` cookie, if it is a live one,
    /// acting in the tenant the request names (see [`Api::act_in_named_tenant`]).
    pub fn current_session(&self, request: &Request) -> Result<Option<SessionRecord>, ApiError> {
        match self.signed_in_user(request)? {
            Some(session) => self.act_in_named_tenant(request, session).map(Some),
            None => Ok(None),
        }
    }

    /// The live session of the request's `tw_session` cookie, in the user's
    /// own tenant whatever the request names. Errors: 400 for a session
    /// header that is not a session id, 412 when it names another session
    /// than the cookie's (see [`SESSION_HEADER`]).
    pub fn signed_in_user(&self, request: &Request) -> Result<Option<SessionRecord>, ApiError> {
        let token = request.cookie("tw_session");
        if token.is_empty() {
            return Ok(None);
        }
        self.purge_expired_sessions_if_due(now_ms());
        // Read the clock again: the purge may have waited (for another writer
        // or the store's lock), and a session that expired meanwhile must be
        // refused.
        let session = self.store.get_session(&token, now_ms())?;
        if let Some(session) = &session {
            check_session_header(request, session)?;
        }
        Ok(session)
    }

    /// The signed-in user in their own tenant, whatever tenant the request
    /// names, for what is theirs alone: their session and their own password
    /// (ADR-0018). Errors: 403 for a cross-origin unsafe request, 401 when not
    /// signed in.
    pub fn require_signed_in(&self, request: &Request) -> Result<SessionRecord, ApiError> {
        if rejects_unsafe_browser_origin(request) {
            return Err(ApiError::forbidden("cross-origin request rejected"));
        }
        self.signed_in_user(request)?
            .ok_or_else(|| ApiError::unauthorized("authentication required"))
    }

    /// Moves the session to the tenant named in the tenant header (ADR-0018).
    /// No header, or the user's own tenant: unchanged. Errors: 400 for a value
    /// that is not a tenant id; 403 when a user outside the global tenant names
    /// another tenant, before anything says whether it exists; 404 when a
    /// global user names a tenant that does not exist. A suspended tenant may
    /// be named: its agents are deleted from there before the tenant is.
    fn act_in_named_tenant(&self, request: &Request, mut session: SessionRecord) -> Result<SessionRecord, ApiError> {
        let Some(tenant_id) = named_tenant(request)? else {
            return Ok(session);
        };
        if tenant_id == session.user_tenant_id {
            return Ok(session);
        }
        if !session.global {
            return Err(ApiError::forbidden("permission denied"));
        }
        // One read by primary key: get_tenant counts the tenant's agents and
        // users, and this runs on every request made in another tenant.
        if self.store.tenant_suspended(tenant_id)?.is_none() {
            return Err(ApiError::not_found("tenant not found"));
        }
        session.tenant_id = tenant_id;
        Ok(session)
    }

    /// Writes an AUDIT line for an action of `session`, naming the tenant it
    /// acted in when that is not the user's own (ADR-0018).
    pub fn audit_as(&self, session: &SessionRecord, event: &str, outcome: &str, source: &str, target: &str) {
        let tenant = (session.tenant_id != session.user_tenant_id).then_some(session.tenant_id);
        audit::audit_in_tenant(event, outcome, &session.login, source, target, tenant);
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

    /// [`Api::require_level`] for what belongs to the whole server (tenants,
    /// settings, reports, Control Panel's lists): the user must be of the
    /// global tenant and acting in it. One viewing another tenant gets what
    /// that tenant's users get, 403 (ADR-0018).
    pub fn require_global_level(&self, request: &Request, level: Level) -> Result<SessionRecord, ApiError> {
        let session = self.require_level(request, level)?;
        if session.tenant_id != GLOBAL_TENANT_ID {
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
