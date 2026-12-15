//! `/api/tenants` and Control Panel's server-wide lists (ADR-0018).
//!
//! Everyone signed in reads the tenants they may view: a user of the global
//! tenant all of them, anyone else their own. Only admins of the global
//! tenant, acting in it, create, rename, suspend, resume and delete tenants and
//! read every agent and user on the server. A change to a record is made by
//! opening it in its tenant (the tenant header), so there are no cross-tenant
//! action routes here.
//!
//! A suspended tenant's users cannot sign in and are signed out, and its
//! agents are cut off: ZAP holds their keys, refusing new handshakes, and the
//! data plane drops every frame of the tenant's agents, CURVE or not. A resume
//! releases the keys, and the agents' open connections deliver again; the
//! users' sessions stay ended.

use std::collections::{HashMap, HashSet};

use serde_json::{Value, json};

use crate::access::{GLOBAL_TENANT_ID, Level};
use crate::initial_password;
use crate::json;
use crate::store::{AgentRecord, BUILT_IN_TENANT, NewTenant, TenantRecord, UserRecord};
use crate::validation;

use super::Api;
use super::auth::check_refusal;
use super::error::{ApiError, HandlerResult};
use super::helpers::{hash_password, now_ms, parse_json_body};
use super::render::tenant_to_json;
use super::request::Request;
use super::response::Response;
use super::router::Routes;

pub(super) fn register(routes: &mut Routes) {
    routes.get("/api/tenants", list_tenants);
    routes.post("/api/tenants", create_tenant);
    routes.put("/api/tenants/:id", rename_tenant);
    routes.post("/api/tenants/:id/suspend", suspend_tenant);
    routes.post("/api/tenants/:id/resume", resume_tenant);
    routes.delete("/api/tenants/:id", delete_tenant);
    routes.get("/api/control/agents", list_every_agent);
    routes.get("/api/control/users", list_every_user);
}

fn ok(res: &mut Response) -> HandlerResult {
    res.set_json(&json!({ "ok": true }));
    Ok(())
}

/// The answer for a tenant store result: 404 for no such tenant, the refusal's
/// status for a refusal, `Ok` when it was done.
fn check_tenant_result(result: i32) -> Result<(), ApiError> {
    if result == 0 {
        return Err(ApiError::not_found("tenant not found"));
    }
    check_refusal(result)
}

/// GET /api/tenants: every tenant for a user of the global tenant, whichever
/// tenant it is viewing, so it can switch; only its own for anyone else.
fn list_tenants(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_level(req, Level::Viewer)?;
    let tenants: Vec<TenantRecord> = if session.global {
        api.store().list_tenants()?
    } else {
        api.store().get_tenant(session.user_tenant_id)?.into_iter().collect()
    };
    res.set_json(&Value::Array(tenants.iter().map(tenant_to_json).collect()));
    Ok(())
}

/// POST /api/tenants: a global admin creates a tenant, its three groups and
/// its first admin (`admin_login`, an email address). The admin's password is
/// generated, answered once and never stored in clear or logged; it must be
/// changed at the first sign-in (ADR-0018).
fn create_tenant(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_global_level(req, Level::Admin)?;
    let body = parse_json_body(req)?;
    let name: String = json::get_at(&body, "name")?;
    let admin_login: String = json::get_at(&body, "admin_login")?;
    validation::require_valid(validation::check_tenant_name("name", &name))?;
    validation::require_valid(validation::check_login("admin_login", &admin_login))?;
    // Checked here so a taken login costs no password hashing; the store's
    // insert decides in the end.
    if api.store().get_user_by_login(&admin_login)?.is_some() {
        return Err(ApiError::conflict("a user with this login already exists"));
    }
    let password = initial_password::generate().map_err(ApiError::internal)?;
    let password_hash = hash_password(&password)?;

    // A new admin is a change of access, so the creation holds the change
    // lock, and the caller's own level is read again under it.
    let created = {
        let (_change_guard, _) = api.change_lock_authorized(|| api.require_global_level(req, Level::Admin))?;
        api.store()
            .create_tenant_with_admin(&name, &admin_login, &password_hash, now_ms())?
    };
    let (tenant_id, admin_user_id) = match created {
        NewTenant::Created {
            tenant_id,
            admin_user_id,
        } => (tenant_id, admin_user_id),
        NewTenant::NameTaken => return Err(ApiError::conflict("a tenant with this name already exists")),
        NewTenant::LoginTaken => return Err(ApiError::conflict("a user with this login already exists")),
    };
    log::info!(
        // Quoted: a name or login may hold characters that pass for more fields.
        "Created tenant tenant_id={tenant_id} name={name:?} admin={admin_login:?}"
    );
    api.audit_as(&session, "tenant_create", "success", &api.client_ip(req), &name);
    res.status = 201;
    res.set_json(&json!({
        "tenant_id": tenant_id,
        "admin_user_id": admin_user_id,
        "admin_password": password,
    }));
    Ok(())
}

/// PUT /api/tenants/:id: a global admin renames a tenant, the global one
/// included.
fn rename_tenant(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    api.require_global_level(req, Level::Admin)?;
    let tenant_id = req.path_id()?;
    let body = parse_json_body(req)?;
    let name: String = json::get_at(&body, "name")?;
    validation::require_valid(validation::check_tenant_name("name", &name))?;
    // A global admin's change, so the level is checked again under the change
    // lock, as for every other change: a demotion that commits while this
    // waits refuses it.
    let (_change_guard, session) = api.change_lock_authorized(|| api.require_global_level(req, Level::Admin))?;
    check_tenant_result(api.store().rename_tenant(tenant_id, &name)?)?;
    log::info!("Renamed tenant tenant_id={tenant_id} name={name:?}");
    api.audit_as(
        &session,
        "tenant_rename",
        "success",
        &api.client_ip(req),
        &format!("tenant_id={tenant_id}"),
    );
    ok(res)
}

/// POST /api/tenants/:id/suspend: a global admin suspends a tenant other than
/// the global one. Its users are signed out and cannot sign in, and its
/// agents are cut off until it is resumed.
fn suspend_tenant(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    set_suspended(api, req, res, true)
}

/// POST /api/tenants/:id/resume: a global admin lets a suspended tenant's
/// users sign in and its approved agents connect again.
fn resume_tenant(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    set_suspended(api, req, res, false)
}

fn set_suspended(api: &Api, req: &Request, res: &mut Response, suspended: bool) -> HandlerResult {
    api.require_global_level(req, Level::Admin)?;
    let tenant_id = req.path_id()?;
    // Held from the flag to the last key: an approval binds its key under
    // this lock too, and refuses an agent of a suspended tenant, so no key of
    // the tenant is bound once the suspension is done, and none is missed by
    // a resume.
    let (_change_guard, session) = api.change_lock_authorized(|| api.require_global_level(req, Level::Admin))?;
    // Refused before anything is written: the global tenant cannot be
    // suspended, and a tenant that does not exist is not found. Under the
    // change lock, so the flag read here is the one the change replaces.
    if tenant_id == GLOBAL_TENANT_ID {
        check_refusal(BUILT_IN_TENANT)?;
    }
    let was_suspended = api
        .store()
        .tenant_suspended(tenant_id)?
        .ok_or_else(|| ApiError::not_found("tenant not found"))?;
    // Read before the flag changes: once the store has committed it, nothing
    // that can fail is left, so the keys always end up as the flag says.
    let tenant_agents: Vec<AgentRecord> = api
        .store()
        .list_approved_agents()?
        .into_iter()
        .filter(|agent| agent.tenant_id == tenant_id)
        .collect();
    let keyed: Vec<&AgentRecord> = tenant_agents
        .iter()
        .filter(|agent| !agent.curve_public_key_z85.is_empty())
        .collect();
    // Exclusive while the flag is stored and the keys follow it: a frame or
    // command the data plane is handling as the tenant's goes through first,
    // and every later one reads the new flag (Api::suspension_gate).
    let suspension_guard = api.suspension_change();
    api.change_window(
        if suspended { "suspend_tenant" } else { "resume_tenant" },
        &tenant_id.to_string(),
    );
    if !suspended && was_suspended {
        // The offline sweep leaves a suspended tenant's agents alone, and
        // their last frame is as old as the suspension. Restart the timeout
        // of those that still count as connected, so they have a full one to
        // deliver again before they count as offline and alert. Before the
        // flag, as it can fail: the tenant then stays suspended, and a
        // retried resume touches them again.
        let now = now_ms();
        for agent in tenant_agents.iter().filter(|agent| agent.connected) {
            api.store().touch_agent(&agent.agent_id, now, true, "")?;
        }
    }
    check_tenant_result(api.store().set_tenant_suspended(tenant_id, suspended)?)?;
    for agent in &keyed {
        // Only the agent the key is bound to owns it. Held, not removed: the
        // agent's open sessions keep their generation, so they deliver again
        // once the tenant is resumed, without a new handshake. The data plane
        // drops a suspended tenant's frames in any case, CURVE or not.
        if suspended {
            api.zap()
                .hold_key_bound_to(&agent.curve_public_key_z85, &agent.agent_id);
        } else {
            api.zap().add_key(&agent.curve_public_key_z85, &agent.agent_id);
        }
    }
    if suspended {
        // A command queued for one of its agents before now is never sent:
        // one still in the queue goes now, and one the loop has taken out of
        // it already is dropped at dispatch, even after a resume (the
        // suspension count it was queued under is older than this one).
        api.count_suspension(tenant_id);
        let ids: HashSet<&str> = tenant_agents.iter().map(|agent| agent.agent_id.as_str()).collect();
        let dropped = api.drop_queued_commands(&ids);
        if dropped > 0 {
            log::info!("Dropped {dropped} queued command(s) of suspended tenant_id={tenant_id}");
        }
    }
    drop(suspension_guard);
    let (event, done) = if suspended {
        ("tenant_suspend", "Suspended")
    } else {
        ("tenant_resume", "Resumed")
    };
    log::info!("{done} tenant tenant_id={tenant_id} agent_keys={}", keyed.len());
    api.audit_as(
        &session,
        event,
        "success",
        &api.client_ip(req),
        &format!("tenant_id={tenant_id}"),
    );
    ok(res)
}

/// DELETE /api/tenants/:id: a global admin deletes a suspended tenant with no
/// agents, and with it its groups, users, views, silences, maintenance windows
/// and runbooks. Its agents are deleted first, from inside the tenant, which
/// also revokes their keys and erases their history.
fn delete_tenant(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    api.require_global_level(req, Level::Admin)?;
    let tenant_id = req.path_id()?;
    // Its users go with it: a change of access, under the change lock.
    let (_change_guard, session) = api.change_lock_authorized(|| api.require_global_level(req, Level::Admin))?;
    check_tenant_result(api.store().delete_tenant(tenant_id)?)?;
    log::info!("Deleted tenant tenant_id={tenant_id}");
    api.audit_as(
        &session,
        "tenant_delete",
        "success",
        &api.client_ip(req),
        &format!("tenant_id={tenant_id}"),
    );
    ok(res)
}

/// Every tenant's name by id, for the server-wide lists.
fn tenant_names(api: &Api) -> Result<HashMap<i64, String>, ApiError> {
    Ok(api
        .store()
        .list_tenants()?
        .into_iter()
        .map(|tenant| (tenant.tenant_id, tenant.name))
        .collect())
}

fn control_agent_json(agent: &AgentRecord, names: &HashMap<i64, String>) -> Value {
    json!({
        "agent_id": agent.agent_id,
        "hostname": agent.hostname,
        "platform": agent.platform,
        "ip_address": agent.ip_address,
        "approved": agent.approved,
        "rejected": agent.rejected,
        "connected": agent.connected,
        "maintenance": agent.maintenance,
        "last_seen": agent.last_seen,
        "tenant_id": agent.tenant_id,
        "tenant_name": names.get(&agent.tenant_id).cloned().unwrap_or_default(),
    })
}

fn control_user_json(user: &UserRecord, names: &HashMap<i64, String>) -> Value {
    json!({
        "user_id": user.user_id,
        "login": user.login,
        "level": user.level.name(),
        "built_in": user.built_in,
        "disabled": user.disabled,
        "password_change_required": user.password_change_required,
        "tenant_id": user.tenant_id,
        "tenant_name": names.get(&user.tenant_id).cloned().unwrap_or_default(),
    })
}

/// GET /api/control/agents: every agent on the server with its tenant, for
/// Control Panel. A global admin acts on one by opening it in its tenant.
fn list_every_agent(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    api.require_global_level(req, Level::Admin)?;
    let names = tenant_names(api)?;
    let agents = api.store().list_agents()?;
    res.set_json(&Value::Array(
        agents.iter().map(|agent| control_agent_json(agent, &names)).collect(),
    ));
    Ok(())
}

/// GET /api/control/users: every user on the server with its tenant, by
/// tenant then login, for Control Panel.
fn list_every_user(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    api.require_global_level(req, Level::Admin)?;
    let names = tenant_names(api)?;
    let users = api.store().list_all_users()?;
    res.set_json(&Value::Array(
        users.iter().map(|user| control_user_json(user, &names)).collect(),
    ));
    Ok(())
}
