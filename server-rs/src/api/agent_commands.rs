//! The routes that send an agent a command or put it in maintenance:
//! `POST /api/agents/:id/{command,set_interval,set_process_limit,maintenance,
//! pause,resume,restart_collectors,disconnect,get_status}` (port of those
//! routes in `server/api.cpp`).
//!
//! Every route that queues a command checks the request body first (a
//! malformed request is a 400 whether or not the agent is online) and then
//! calls `admit_command` (#54) before it changes or queues anything. The
//! interval and process-limit routes, which store the setting as well, admit
//! the command again under the change lock.

use std::sync::MutexGuard;

use serde_json::json;
use thewatcher::commands::{CommandMessage, CommandType, SetIntervalArgs, SetProcessLimitArgs};
use thewatcher::proto;

use crate::access::Level;
use crate::json;
use crate::validation::{self, limits};

use super::Api;
use super::error::{ApiError, HandlerResult};
use super::helpers::{
    check_timestamp, json_int_in_range, json_integer, now_ms, parse_json_body, parse_optional_json_body,
};
use super::request::Request;
use super::response::Response;
use super::router::Routes;

pub(super) fn register(routes: &mut Routes) {
    routes.post("/api/agents/:id/command", send_command);
    routes.post("/api/agents/:id/set_interval", set_interval);
    routes.post("/api/agents/:id/set_process_limit", set_process_limit);
    routes.post("/api/agents/:id/maintenance", start_maintenance);
    // Simple action commands (pause, resume, restart_collectors, disconnect, get_status)
    routes.post("/api/agents/:id/pause", |api, req, res| {
        simple_command(api, req, res, CommandType::Pause)
    });
    routes.post("/api/agents/:id/resume", resume);
    routes.post("/api/agents/:id/restart_collectors", |api, req, res| {
        simple_command(api, req, res, CommandType::RestartCollectors)
    });
    routes.post("/api/agents/:id/disconnect", |api, req, res| {
        simple_command(api, req, res, CommandType::Disconnect)
    });
    routes.post("/api/agents/:id/get_status", |api, req, res| {
        simple_command(api, req, res, CommandType::GetStatus)
    });
}

/// Longest `args` payload of a raw command.
const MAX_ARGS_BYTES: usize = 4096;

fn ok(res: &mut Response) -> HandlerResult {
    res.set_json(&json!({ "ok": true }));
    Ok(())
}

/// POST /api/agents/:id/command
/// Body: { "command_type": <int>, "args": [<byte>, ...] or omit }
fn send_command(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let id = req.path_param("id");
    api.require_agent_access(req, Level::Operator, id)?;
    let body = parse_json_body(req)?;

    // Read as an integer first: a narrowing cast would wrap 262 to 6 or accept 6.5.
    let command_type = json::at(&body, "command_type")?;
    let wire_type = if json::is_number_unsigned(command_type) {
        command_type.as_u64().filter(|value| *value <= 255)
    } else {
        None
    };
    let Some(wire_type) = wire_type else {
        return Err(ApiError::bad_request("command_type must be an integer from 0 to 255"));
    };
    // M-7: Validate against known CommandType values.
    let known = u8::try_from(wire_type).ok().and_then(CommandType::from_u8);
    let Some(known) = known else {
        return Err(ApiError::bad_request("unknown command_type"));
    };
    // These four have routes of their own, which store what the agent is told
    // (maintenance, the interval, the process limit). Sent raw, the agent and
    // what the dashboard shows of it would part ways.
    if let Some(route) = dedicated_route(known) {
        return Err(ApiError::bad_request(format!(
            "use POST /api/agents/:id/{route} for this command_type"
        )));
    }
    // args is optional raw bytes packed by caller; default empty
    let mut args = Vec::new();
    if json::contains(&body, "args") {
        // Checked before converting to bytes: 1.5 would become 1, 257 would wrap.
        let Some(items) = json::at(&body, "args")?.as_array() else {
            return Err(ApiError::bad_request("args must be an array of bytes"));
        };
        if items.len() > MAX_ARGS_BYTES {
            return Err(ApiError::bad_request("args payload too large (max 4096 bytes)"));
        }
        for element in items {
            let byte = json_int_in_range(element, "args entry", 0, 255)?;
            args.push(u8::try_from(byte).map_err(|_| ApiError::bad_request("args entry must be between 0 and 255"))?);
        }
    }

    // Body first: a malformed or out-of-range request is a 400 whether or
    // not the agent is online. Nothing is changed or queued before this.
    api.admit_command(id)?;

    // Access and admission are checked again under the change lock, so no
    // command is queued for a caller whose access was revoked while it waited.
    let _change_guard = lock_for_command(api, req, id)?;
    let command_id = api.random_command_id()?;
    log::debug!(
        "Queued command id={command_id} agent={id} type={} args_size={}",
        known as u8,
        args.len()
    );
    api.enqueue_command(
        id,
        CommandMessage {
            command_type: known as u8,
            command_id: command_id.clone(),
            args,
        },
    );
    res.set_json(&json!({ "ok": true, "command_id": command_id }));
    Ok(())
}

/// The route that sends `command` with its bookkeeping, for the command types
/// the raw route refuses.
fn dedicated_route(command: CommandType) -> Option<&'static str> {
    match command {
        CommandType::SetInterval => Some("set_interval"),
        CommandType::SetProcessLimit => Some("set_process_limit"),
        CommandType::Pause => Some("pause"),
        CommandType::Resume => Some("resume"),
        _ => None,
    }
}

/// Takes the change lock for a setting that is stored and then sent to the
/// agent, checking the operator's access and admitting the command again
/// under it: either may have changed while the request waited for the lock,
/// and an agent that went offline meanwhile gets the same 409 as one that
/// was offline from the start, with nothing stored or queued.
fn lock_for_command<'a>(api: &'a Api, req: &Request, id: &str) -> Result<MutexGuard<'a, ()>, ApiError> {
    let (guard, ()) = api.change_lock_authorized(|| {
        api.require_agent_access(req, Level::Operator, id)?;
        api.admit_command(id)
    })?;
    Ok(guard)
}

/// The change lock, with the caller's operator access to agent `id` checked
/// again under it: for a change that applies whether or not the agent is
/// connected (maintenance).
fn lock_for_agent<'a>(api: &'a Api, req: &Request, id: &str) -> Result<MutexGuard<'a, ()>, ApiError> {
    let (guard, _) = api.change_lock_authorized(|| api.require_agent_access(req, Level::Operator, id))?;
    Ok(guard)
}

/// POST /api/agents/:id/set_interval
fn set_interval(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let id = req.path_param("id");
    api.require_agent_access(req, Level::Operator, id)?;
    let body = parse_json_body(req)?;
    let secs = json_int_in_range(
        json::at(&body, "interval_seconds")?,
        "interval_seconds",
        i64::from(limits::MIN_INTERVAL_SECONDS),
        i64::from(limits::MAX_INTERVAL_SECONDS),
    )?;
    // Body first: a malformed or out-of-range request is a 400 whether or
    // not the agent is online. Nothing is changed or queued before this.
    api.admit_command(id)?;

    log::info!("Setting collection interval id={id} interval_seconds={secs}");

    // A Configure save in progress writes the interval it read: the change
    // lock orders this write (and its command) before or after it, never
    // inside. Access and admission are checked again under it.
    let _change_guard = lock_for_command(api, req, id)?;
    api.store().set_agent_collection_interval(id, secs)?;

    let command_id = api.random_command_id()?;
    api.enqueue_command(
        id,
        CommandMessage {
            command_type: CommandType::SetInterval as u8,
            command_id: command_id.clone(),
            args: proto::pack(&SetIntervalArgs { interval_seconds: secs }),
        },
    );
    log::debug!("Queued SET_INTERVAL command id={command_id} agent={id} interval_seconds={secs}");
    ok(res)
}

/// POST /api/agents/:id/set_process_limit
fn set_process_limit(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let id = req.path_param("id");
    api.require_agent_access(req, Level::Operator, id)?;
    let body = parse_json_body(req)?;
    let limit = json_int_in_range(
        json::at(&body, "limit")?,
        "limit",
        i64::from(limits::MIN_PROCESS_LIMIT),
        i64::from(limits::MAX_PROCESS_LIMIT),
    )?;
    // Body first: a malformed or out-of-range request is a 400 whether or
    // not the agent is online. Nothing is changed or queued before this.
    api.admit_command(id)?;

    log::info!("Setting process limit id={id} limit={limit}");

    // As for the interval: never inside a Configure save's read and write.
    let _change_guard = lock_for_command(api, req, id)?;
    api.store().set_agent_process_limit(id, limit)?;

    let command_id = api.random_command_id()?;
    api.enqueue_command(
        id,
        CommandMessage {
            command_type: CommandType::SetProcessLimit as u8,
            command_id: command_id.clone(),
            args: proto::pack(&SetProcessLimitArgs { limit }),
        },
    );
    log::debug!("Queued SET_PROCESS_LIMIT command id={command_id} agent={id} limit={limit}");
    ok(res)
}

/// POST /api/agents/:id/maintenance
fn start_maintenance(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let id = req.path_param("id");
    api.require_agent_access(req, Level::Operator, id)?;
    let body = parse_optional_json_body(req)?;
    let reason: String = json::value(&body, "reason", String::new())?;
    let until = if json::contains(&body, "until_ms") {
        json_integer(json::at(&body, "until_ms")?, "until_ms")?
    } else {
        0
    };
    validation::require_valid(validation::check_text("reason", &reason, limits::REASON_BYTES, false))?;
    // 0 means "until resumed"; anything else must be a plausible timestamp.
    if until != 0 {
        validation::require_valid(check_timestamp("until_ms", until))?;
    }
    // Access is checked again under the change lock: nothing is changed for a
    // caller whose access was revoked while it waited.
    let _change_guard = lock_for_agent(api, req, id)?;
    // One transaction: a failure leaves the agent out of maintenance with its
    // alerts open, rather than in maintenance with them still showing.
    api.store().enter_agent_maintenance(id, &reason, until, now_ms())?;
    // In maintenance again, the agent is owed no RESUME from an earlier end.
    api.settle_resume(id);
    // Maintenance is a server-side state and applies at once. The
    // PAUSE command is only sent to an agent that can receive it (#54).
    if api.agent_reachable(id)? {
        api.enqueue_simple_command(id, CommandType::Pause)?;
    }
    ok(res)
}

/// POST /api/agents/:id/resume: takes the agent out of maintenance. Like
/// starting maintenance, it applies whether or not the agent is connected: a
/// connected agent is sent RESUME at once, an offline one when it is next
/// heard from, because an agent that lost its connection while paused stays
/// paused (see [`Api::owe_resume`]). An agent of a suspended tenant is
/// refused with 409.
fn resume(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let id = req.path_param("id");
    api.require_agent_access(req, Level::Operator, id)?;
    api.refuse_suspended_agent(id)?;
    // Access and the suspension are checked again under the change lock.
    let (_change_guard, ()) = api.change_lock_authorized(|| {
        api.require_agent_access(req, Level::Operator, id)?;
        api.refuse_suspended_agent(id)
    })?;
    api.store().set_agent_maintenance(id, false, "", 0)?;
    api.owe_resume(id)?;
    ok(res)
}

/// The pause, restart_collectors, disconnect and get_status routes.
fn simple_command(api: &Api, req: &Request, res: &mut Response, command_type: CommandType) -> HandlerResult {
    let id = req.path_param("id");
    api.require_agent_access(req, Level::Operator, id)?;
    // #54: a command for an agent that is not connected would be
    // dropped by the server, so refuse it instead of reporting
    // success. Nothing is changed or queued.
    api.admit_command(id)?;
    // Access and admission are checked again under the change lock.
    let _change_guard = lock_for_command(api, req, id)?;
    if command_type == CommandType::Pause {
        api.store().enter_agent_maintenance(id, "command", 0, now_ms())?;
        api.settle_resume(id);
    }
    let command_id = api.enqueue_simple_command(id, command_type)?;
    log::debug!(
        "Queued simple command id={command_id} agent={id} type={}",
        command_type as u8
    );
    ok(res)
}
