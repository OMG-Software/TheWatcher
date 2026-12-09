//! Sessions, roles and access scope (`current_session`, `require_role`,
//! `can_access_agent`, `require_agent_access` and the role and scope helpers
//! of `server/api.cpp`).

use std::collections::HashSet;

use crate::store::{
    GroupRecord, LAST_GLOBAL_ADMIN, OUT_OF_SCOPE, SessionRecord, UserRecord, UserScope, ViewRecord,
    is_global_role_name, normalized_role_name,
};

use super::Api;
use super::error::ApiError;
use super::helpers::now_ms;
use super::origin::rejects_unsafe_browser_origin;
use super::request::Request;

/// The legacy role names (admin, operator, viewer) are the global roles.
pub fn normalize_role(role: &str) -> String {
    normalized_role_name(role)
}

pub fn is_valid_role(role: &str) -> bool {
    matches!(
        normalize_role(role).as_str(),
        "global_admin" | "global_operator" | "global_viewer" | "group_admin" | "group_operator" | "group_viewer"
    )
}

pub fn is_global_role(role: &str) -> bool {
    is_global_role_name(role)
}

pub fn can_operate(role: &str) -> bool {
    matches!(
        normalize_role(role).as_str(),
        "global_admin" | "global_operator" | "group_admin" | "group_operator"
    )
}

pub fn can_administer_users(role: &str) -> bool {
    matches!(normalize_role(role).as_str(), "global_admin" | "group_admin")
}

pub fn can_manage_groups(role: &str) -> bool {
    normalize_role(role) == "global_admin"
}

/// The answer for a store result that means "refused": 403 for
/// [`OUT_OF_SCOPE`] and 409 for [`LAST_GLOBAL_ADMIN`]; `Ok` for anything else.
pub fn check_refusal(result: i32) -> Result<(), ApiError> {
    match result {
        OUT_OF_SCOPE => Err(ApiError::forbidden("user is outside the user's groups")),
        LAST_GLOBAL_ADMIN => Err(ApiError::conflict("cannot remove or demote the last global admin")),
        _ => Ok(()),
    }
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

    /// The signed-in session, if its role is allowed to do what `role` names:
    /// `viewer` (any valid role), `operator` or `admin`, with or without the
    /// `global_`/`group_` prefix. Errors: 403 for a cross-origin unsafe
    /// request, 401 when not signed in, 403 "permission denied" when the role
    /// is too low. The returned session's role is normalized.
    pub fn require_role(&self, request: &Request, role: &str) -> Result<SessionRecord, ApiError> {
        if rejects_unsafe_browser_origin(request) {
            return Err(ApiError::forbidden("cross-origin request rejected"));
        }
        let mut session = self
            .current_session(request)?
            .ok_or_else(|| ApiError::unauthorized("authentication required"))?;
        session.role = normalize_role(&session.role);

        let needed = normalize_role(role);
        let allowed = match needed.as_str() {
            "viewer" | "global_viewer" | "group_viewer" => is_valid_role(&session.role),
            "operator" | "global_operator" | "group_operator" => can_operate(&session.role),
            "admin" | "global_admin" | "group_admin" => can_administer_users(&session.role),
            _ => false,
        };
        if !allowed {
            return Err(ApiError::forbidden("permission denied"));
        }
        Ok(session)
    }

    /// True when the session may see `agent_id`: a global role always, a group
    /// role when one of its groups holds the agent.
    pub fn can_access_agent(&self, session: &SessionRecord, agent_id: &str) -> Result<bool, ApiError> {
        if is_global_role(&session.role) {
            return Ok(true);
        }
        let user_groups: HashSet<i64> = self.store.get_user_groups(session.user_id)?.into_iter().collect();
        if user_groups.is_empty() {
            return Ok(false);
        }
        Ok(self
            .store
            .get_agent_groups(agent_id)?
            .iter()
            .any(|group_id| user_groups.contains(group_id)))
    }

    /// [`Api::require_role`] plus access to one agent: 403 "agent is outside
    /// the user's groups" first (a group user has no access to an agent that
    /// does not exist either, so they cannot tell a missing agent from a
    /// forbidden one), then 404 "agent not found".
    pub fn require_agent_access(
        &self,
        request: &Request,
        role: &str,
        agent_id: &str,
    ) -> Result<SessionRecord, ApiError> {
        let session = self.require_role(request, role)?;
        if !self.can_access_agent(&session, agent_id)? {
            return Err(ApiError::forbidden("agent is outside the user's groups"));
        }
        if self.store.get_agent(agent_id)?.is_none() {
            return Err(ApiError::not_found("agent not found"));
        }
        Ok(session)
    }

    pub fn user_group_set(&self, user_id: i64) -> Result<HashSet<i64>, ApiError> {
        Ok(self.store.get_user_groups(user_id)?.into_iter().collect())
    }

    // ── User management scope (issue #64) ─────────────────────────────────
    // A global admin manages every user. A group admin manages only the users
    // of their own groups, and never a user who holds a global role.

    pub fn find_user_by_id(&self, user_id: i64) -> Result<Option<UserRecord>, ApiError> {
        Ok(self
            .store
            .list_users()?
            .into_iter()
            .find(|user| user.user_id == user_id))
    }

    /// What the store must enforce for this session: nothing for a global
    /// admin, the session's own groups for a group admin. The store re-reads
    /// the target inside the write transaction, so the API does no scope check
    /// of its own.
    pub fn scope_for(&self, session: &SessionRecord) -> Result<UserScope, ApiError> {
        if normalize_role(&session.role) == "global_admin" {
            return Ok(UserScope::default());
        }
        Ok(UserScope {
            restricted: true,
            group_ids: self.store.get_user_groups(session.user_id)?,
        })
    }

    pub fn group_visible_to_session(&self, session: &SessionRecord, group_id: i64) -> Result<bool, ApiError> {
        if is_global_role(&session.role) {
            return Ok(true);
        }
        if group_id <= 0 {
            return Ok(false);
        }
        Ok(self.user_group_set(session.user_id)?.contains(&group_id))
    }

    /// Visibility of a view, evaluated here and nowhere else (not in SQL):
    ///  - global roles see every view;
    ///  - a grouped view (group_id > 0) is visible to the members of that group;
    ///  - an ungrouped view (group_id 0, which includes views that predate
    ///    group scoping) is visible to its owner, and to every signed-in user
    ///    when it is public.
    ///
    /// is_public has no effect on a grouped view: group membership decides.
    pub fn view_visible_to_session(&self, session: &SessionRecord, view: &ViewRecord) -> Result<bool, ApiError> {
        if is_global_role(&session.role) {
            return Ok(true);
        }
        if view.group_id > 0 {
            return Ok(self.user_group_set(session.user_id)?.contains(&view.group_id));
        }
        Ok(view.is_public || view.owner_user_id == session.user_id)
    }

    /// Who may edit or delete a view. The caller already holds an operator
    /// role, so a non-global session here is a group admin or group operator:
    /// they manage views of their own groups whoever wrote them, and views they
    /// own. Public ungrouped views stay with their owner and global operators.
    pub fn can_modify_view(&self, session: &SessionRecord, view: &ViewRecord) -> Result<bool, ApiError> {
        if is_global_role(&session.role) {
            return Ok(true);
        }
        if !self.view_visible_to_session(session, view)? {
            return Ok(false);
        }
        Ok(view.owner_user_id == session.user_id || view.group_id > 0)
    }

    /// The groups, as ids.
    pub fn group_ids(&self) -> Result<HashSet<i64>, ApiError> {
        Ok(self
            .store
            .list_groups()?
            .into_iter()
            .map(|group: GroupRecord| group.group_id)
            .collect())
    }

    /// First group id in `ids` that does not exist, or `None` when all do.
    pub fn first_missing_group(&self, ids: &[i64]) -> Result<Option<i64>, ApiError> {
        if ids.is_empty() {
            return Ok(None);
        }
        let known = self.group_ids()?;
        Ok(ids.iter().copied().find(|id| !known.contains(id)))
    }
}
