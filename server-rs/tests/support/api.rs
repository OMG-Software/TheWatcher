//! An in-process `ApiServer` and a small blocking HTTP client (port of
//! `test_support/api_fixture.hpp` and the `httplib::Client` helpers the API
//! tests used).
//!
//! The server listens on an OS-assigned port of 127.0.0.1 over an in-memory
//! SQLite store. [`ApiFixture::add_user`] creates a user with a ready-made
//! session in the group of a level, so tests can call the REST API at any
//! level, in any tenant, without paying for an Argon2 login each time.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub use super::INITIAL_ADMIN_PASSWORD;
use serde_json::{Value, json};
pub use thewatcher_server::access::{GLOBAL_TENANT_ID, Level, TENANT_HEADER};
use thewatcher_server::api::{ApiServer, DEFAULT_LOGIN_IP_WINDOW_MS, DEFAULT_LOGIN_LOCKOUT_MS};
use thewatcher_server::sodium;
use thewatcher_server::store::{AgentRecord, SessionRecord, Store, make_store};
use thewatcher_server::zap::ZapHandler;

/// The password tests give the built-in `thewatcher` account: the default one
/// opens no session (ADR-0014).
pub const ADMIN_PASSWORD: &str = "admin-pass-test";

/// What a test needs to know about a response.
#[derive(Debug, Clone)]
pub struct HttpReply {
    pub status: u16,
    /// Header names as the server wrote them.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpReply {
    /// The first value of header `name` (case-insensitive), or "".
    pub fn header(&self, name: &str) -> &str {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map_or("", |(_, value)| value.as_str())
    }

    pub fn has_header(&self, name: &str) -> bool {
        self.headers.iter().any(|(key, _)| key.eq_ignore_ascii_case(name))
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// The body as JSON, or `Value::Null` when it is not JSON.
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    /// The `name=value` part of the first `Set-Cookie` header, or "".
    pub fn session_cookie(&self) -> String {
        let set_cookie = self.header("Set-Cookie");
        set_cookie.split(';').next().unwrap_or("").to_string()
    }
}

/// A blocking HTTP/1.1 client: one connection per request, `Connection: close`.
#[derive(Debug, Clone)]
pub struct HttpClient {
    port: u16,
    /// Sent with every request (for example `Cookie`), unless the request
    /// names the same header itself: then only the request's one is sent.
    pub default_headers: Vec<(String, String)>,
}

impl HttpClient {
    pub fn new(port: u16) -> Self {
        Self {
            port,
            default_headers: Vec::new(),
        }
    }

    /// Sends one request; `body` is `(content type, bytes)`. `None` when the
    /// server did not answer (connection refused or reset, no response).
    pub fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<(&str, &[u8])>,
    ) -> Option<HttpReply> {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).ok()?;
        stream.set_read_timeout(Some(Duration::from_secs(10))).ok()?;
        stream.set_write_timeout(Some(Duration::from_secs(10))).ok()?;
        // A signed-in client acting as another user must not send two Cookie
        // headers: the server would read the first one. The same goes for a
        // request that names its own Host (a proxied request).
        let overridden = |name: &str| headers.iter().any(|(own, _)| own.eq_ignore_ascii_case(name));
        let mut head = format!("{method} {path} HTTP/1.1\r\nConnection: close\r\n");
        if !overridden("Host") {
            head.push_str(&format!("Host: 127.0.0.1:{}\r\n", self.port));
        }
        let all_headers = self
            .default_headers
            .iter()
            .filter(|(name, _)| !overridden(name))
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .chain(headers.iter().copied());
        for (name, value) in all_headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        let payload: &[u8] = body.map_or(&[], |(_, bytes)| bytes);
        if let Some((content_type, _)) = body {
            head.push_str(&format!("Content-Type: {content_type}\r\n"));
        }
        if body.is_some() || matches!(method, "POST" | "PUT" | "PATCH") {
            head.push_str(&format!("Content-Length: {}\r\n", payload.len()));
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).ok()?;
        stream.write_all(payload).ok()?;

        let mut raw = Vec::new();
        // A reset after the full response still leaves a readable reply.
        let _ = stream.read_to_end(&mut raw);
        parse_reply(&raw)
    }

    pub fn get(&self, path: &str, headers: &[(&str, &str)]) -> Option<HttpReply> {
        self.send("GET", path, headers, None)
    }

    /// Sends `body` as `application/json`, the way `httplib::Client::Post` was called.
    pub fn post_json(&self, path: &str, headers: &[(&str, &str)], body: &str) -> Option<HttpReply> {
        self.send("POST", path, headers, Some(("application/json", body.as_bytes())))
    }

    pub fn put_json(&self, path: &str, headers: &[(&str, &str)], body: &str) -> Option<HttpReply> {
        self.send("PUT", path, headers, Some(("application/json", body.as_bytes())))
    }

    pub fn delete(&self, path: &str, headers: &[(&str, &str)]) -> Option<HttpReply> {
        self.send("DELETE", path, headers, Some(("application/json", b"")))
    }
}

fn parse_reply(raw: &[u8]) -> Option<HttpReply> {
    let split = raw.windows(4).position(|window| window == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.split("\r\n");
    let status = lines.next()?.split(' ').nth(1)?.parse().ok()?;
    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_string(), value.trim().to_string()))
        .collect();
    Some(HttpReply {
        status,
        headers,
        body: raw[split + 4..].to_vec(),
    })
}

/// POSTs credentials to /api/login and, on success, makes the session cookie a
/// default header of `client`.
pub fn login_as(client: &mut HttpClient, login: &str, password: &str) -> bool {
    let body = json!({ "login": login, "password": password }).to_string();
    let Some(reply) = client.post_json("/api/login", &[], &body) else {
        return false;
    };
    let cookie = reply.session_cookie();
    if reply.status != 200 || cookie.is_empty() {
        return false;
    }
    client.default_headers = vec![("Cookie".to_string(), cookie)];
    true
}

/// Signs in as `login` with `password`, setting `new_password` as part of
/// the sign-in, and on success makes the session cookie a default header of
/// `client`.
pub fn login_changing_password(client: &mut HttpClient, login: &str, password: &str, new_password: &str) -> bool {
    let body = json!({ "login": login, "password": password, "new_password": new_password }).to_string();
    let Some(reply) = client.post_json("/api/login", &[], &body) else {
        return false;
    };
    let cookie = reply.session_cookie();
    if reply.status != 200 || cookie.is_empty() {
        return false;
    }
    client.default_headers = vec![("Cookie".to_string(), cookie)];
    true
}

/// Signs in as the built-in admin with [`ADMIN_PASSWORD`]. On a server where
/// it still has its first password ([`INITIAL_ADMIN_PASSWORD`]), which opens no
/// session, the sign-in sets [`ADMIN_PASSWORD`] first, as the dashboard does.
/// That costs one failed sign-in per server, the first time; a test that counts
/// failures sets the password through [`ApiFixture::use_admin_password`] instead.
pub fn login_as_default_admin(client: &mut HttpClient) -> bool {
    login_as(client, "thewatcher", ADMIN_PASSWORD)
        || login_changing_password(client, "thewatcher", INITIAL_ADMIN_PASSWORD, ADMIN_PASSWORD)
}

/// A status and a parsed body (`Value::Null` when the body is not JSON).
#[derive(Debug, Clone)]
pub struct ApiReply {
    pub status: u16,
    pub body: Value,
}

pub fn now_ms() -> i64 {
    thewatcher_server::api::now_ms()
}

/// An `ApiServer` on an in-memory store with a client for it. Fields drop in
/// declaration order, so the server stops before the ZAP handler, the store
/// and the ZeroMQ context.
pub struct ApiFixture {
    pub api: ApiServer,
    pub zap: Arc<ZapHandler>,
    pub store: Arc<dyn Store>,
    /// Whether the API treats every agent as connected. Tests flip it to see the offline behaviour.
    pub agents_reachable: Arc<AtomicBool>,
    pub client: HttpClient,
    /// Whether [`ApiFixture::use_admin_password`] has run.
    admin_password_set: AtomicBool,
    _ctx: zmq::Context,
}

impl Default for ApiFixture {
    fn default() -> Self {
        Self::new()
    }
}

impl ApiFixture {
    /// A started server over a fresh in-memory store.
    pub fn new() -> Self {
        Self::with_options(
            make_memory_store(),
            DEFAULT_LOGIN_LOCKOUT_MS,
            DEFAULT_LOGIN_IP_WINDOW_MS,
            |_| {},
        )
    }

    /// As [`ApiFixture::new`], running `configure` on the server before it
    /// starts (for the test hooks). Anything its closures capture must be `'static`.
    pub fn configured(configure: impl FnOnce(&ApiServer)) -> Self {
        Self::with_options(
            make_memory_store(),
            DEFAULT_LOGIN_LOCKOUT_MS,
            DEFAULT_LOGIN_IP_WINDOW_MS,
            configure,
        )
    }

    /// Over a store the test built (for example a file-backed one).
    pub fn with_store(store: Arc<dyn Store>, configure: impl FnOnce(&ApiServer)) -> Self {
        Self::with_options(store, DEFAULT_LOGIN_LOCKOUT_MS, DEFAULT_LOGIN_IP_WINDOW_MS, configure)
    }

    /// Every option: the store, the two login throttle windows and the pre-start hook.
    pub fn with_options(
        store: Arc<dyn Store>,
        login_lockout_ms: i64,
        login_ip_window_ms: i64,
        configure: impl FnOnce(&ApiServer),
    ) -> Self {
        let ctx = zmq::Context::new();
        let zap = Arc::new(ZapHandler::new(&ctx).expect("bind the ZAP endpoint"));
        let api = ApiServer::new(
            Arc::clone(&store),
            Arc::clone(&zap),
            "127.0.0.1",
            0,
            login_lockout_ms,
            login_ip_window_ms,
        )
        .expect("construct the API server");
        // Commands to an agent that is not connected are refused with 409 (#54); tests decide who is reachable.
        let agents_reachable = Arc::new(AtomicBool::new(true));
        let reachable = Arc::clone(&agents_reachable);
        api.set_connectivity_check(move |_| reachable.load(Ordering::SeqCst));
        configure(&api);
        api.start().expect("start the API server");
        let client = HttpClient::new(api.port());
        Self {
            api,
            zap,
            store,
            agents_reachable,
            client,
            admin_password_set: AtomicBool::new(false),
            _ctx: ctx,
        }
    }

    /// Gives the built-in admin [`ADMIN_PASSWORD`] through the store, once, so
    /// it can sign in without the change the default password needs and
    /// without a failed sign-in counting against the throttle.
    pub fn use_admin_password(&self) {
        if self.admin_password_set.swap(true, Ordering::SeqCst) {
            return;
        }
        let admin = self
            .store
            .get_user_by_login("thewatcher")
            .expect("read the built-in admin")
            .expect("the built-in admin exists");
        let hash = sodium::hash_password(ADMIN_PASSWORD).expect("hash the test admin password");
        self.store
            .update_user_password(admin.user_id, &hash)
            .expect("set the test admin password");
    }

    /// Signs in as the built-in admin (see [`ApiFixture::use_admin_password`])
    /// and returns the `tw_session=<token>` cookie, or "" on failure.
    pub fn login_default_admin(&self) -> String {
        self.use_admin_password();
        self.login("thewatcher", ADMIN_PASSWORD)
    }

    /// Creates a tenant, with its three groups, and returns its id.
    pub fn add_tenant(&self, name: &str) -> i64 {
        self.store
            .create_tenant(name, now_ms())
            .expect("create tenant")
            .expect("a tenant name not yet taken")
    }

    /// The id of the tenant's group of `level`.
    pub fn group_id(&self, tenant_id: i64, level: Level) -> i64 {
        self.store
            .list_groups(tenant_id)
            .expect("list groups")
            .iter()
            .find(|group| group.level == level)
            .expect("every tenant has a group of each level")
            .group_id
    }

    /// Creates a user of the global tenant in the group of `level`, with a
    /// session (token `token-<key>`). Its login is `key` (the store takes any
    /// login; the API asks for an email address), which also addresses it in
    /// [`ApiFixture::request`]. Returns the user id.
    pub fn add_user(&self, key: &str, level: Level) -> i64 {
        self.add_user_in(GLOBAL_TENANT_ID, key, level)
    }

    /// As [`ApiFixture::add_user`], in tenant `tenant_id`.
    pub fn add_user_in(&self, tenant_id: i64, key: &str, level: Level) -> i64 {
        // Not a credential: a placeholder that no password verifies against.
        self.add_user_with_hash_in(tenant_id, key, level, "not-a-real-hash")
    }

    /// As [`ApiFixture::add_user`] with a real password hash, for a test that
    /// verifies the user's current password.
    pub fn add_user_with_hash(&self, key: &str, level: Level, password_hash: &str) -> i64 {
        self.add_user_with_hash_in(GLOBAL_TENANT_ID, key, level, password_hash)
    }

    /// As [`ApiFixture::add_user_with_hash`], in tenant `tenant_id`.
    pub fn add_user_with_hash_in(&self, tenant_id: i64, key: &str, level: Level, password_hash: &str) -> i64 {
        let user_id = self
            .store
            .create_user(tenant_id, key, password_hash, level)
            .expect("create user")
            .expect("a login not yet taken");
        let created_at = now_ms();
        self.store
            .create_session(&SessionRecord {
                token: format!("token-{key}"),
                user_id,
                created_at,
                expires_at: created_at + 3_600_000,
                ..SessionRecord::default()
            })
            .expect("create session");
        user_id
    }

    /// Stores an agent of the global tenant.
    pub fn add_agent(&self, agent_id: &str, approved: bool) {
        self.add_agent_in(GLOBAL_TENANT_ID, agent_id, approved);
    }

    /// Stores an agent of tenant `tenant_id`.
    pub fn add_agent_in(&self, tenant_id: i64, agent_id: &str, approved: bool) {
        let rec = AgentRecord {
            agent_id: agent_id.to_string(),
            tenant_id,
            hostname: format!("{agent_id}-host"),
            platform: "linux".to_string(),
            approved,
            ..AgentRecord::default()
        };
        self.store.upsert_agent(&rec).expect("store agent");
    }

    /// Sends a request as the user added under `as_user`; an empty key sends no
    /// session. A status of 0 means the server did not answer.
    pub fn request(&self, method: &str, path: &str, as_user: &str, body: Option<&Value>) -> ApiReply {
        self.request_with_tenant("", method, path, as_user, body)
    }

    /// As [`ApiFixture::request`], acting in tenant `tenant_id` through the
    /// tenant header (ADR-0018).
    pub fn request_in(
        &self,
        tenant_id: i64,
        method: &str,
        path: &str,
        as_user: &str,
        body: Option<&Value>,
    ) -> ApiReply {
        self.request_with_tenant(&tenant_id.to_string(), method, path, as_user, body)
    }

    /// As [`ApiFixture::request`], with `tenant` as the tenant header's raw
    /// value ("" sends no header).
    pub fn request_with_tenant(
        &self,
        tenant: &str,
        method: &str,
        path: &str,
        as_user: &str,
        body: Option<&Value>,
    ) -> ApiReply {
        let cookie = format!("tw_session=token-{as_user}");
        let mut headers: Vec<(&str, &str)> = Vec::new();
        if !as_user.is_empty() {
            headers.push(("Cookie", cookie.as_str()));
        }
        if !tenant.is_empty() {
            headers.push((TENANT_HEADER, tenant));
        }
        let payload = body.map(Value::to_string).unwrap_or_default();
        let reply = match method {
            "GET" => self.client.get(path, &headers),
            "POST" => self.client.post_json(path, &headers, &payload),
            "PUT" => self.client.put_json(path, &headers, &payload),
            "DELETE" => self
                .client
                .send("DELETE", path, &headers, Some(("application/json", payload.as_bytes()))),
            _ => None,
        };
        match reply {
            Some(reply) => ApiReply {
                status: reply.status,
                body: reply.json(),
            },
            None => ApiReply {
                status: 0,
                body: Value::Null,
            },
        }
    }

    /// Logs in and returns the `tw_session=<token>` cookie, or "" on failure.
    pub fn login(&self, login: &str, password: &str) -> String {
        let body = json!({ "login": login, "password": password }).to_string();
        match self.client.post_json("/api/login", &[], &body) {
            Some(reply) if reply.status == 200 => reply.session_cookie(),
            _ => String::new(),
        }
    }

    /// Whether `password` is the user's password but must be replaced before
    /// it opens a session, as after an admin's reset: the sign-in answers 403
    /// with `password_change_required`.
    pub fn login_requires_change(&self, login: &str, password: &str) -> bool {
        let body = json!({ "login": login, "password": password }).to_string();
        self.client
            .post_json("/api/login", &[], &body)
            .is_some_and(|reply| reply.status == 403 && reply.json()["password_change_required"] == json!(true))
    }

    /// Status of GET /api/session with the given cookie (0: no answer).
    pub fn session_status(&self, cookie: &str) -> u16 {
        self.client
            .get("/api/session", &[("Cookie", cookie)])
            .map_or(0, |reply| reply.status)
    }

    /// Creates a user through the API as the session `cookie`, in the group
    /// named `group`, and returns its id.
    pub fn create_user(&self, cookie: &str, login: &str, password: &str, group: &str) -> i64 {
        let body = json!({ "login": login, "password": password, "group": group }).to_string();
        let reply = self
            .client
            .post_json("/api/users", &[("Cookie", cookie)], &body)
            .expect("the server answers");
        assert_eq!(reply.status, 200, "{}", reply.text());
        reply.json()["user_id"].as_i64().expect("user_id")
    }

    /// PUT with a JSON body and the session `cookie`; the status (0: no answer).
    pub fn put(&self, cookie: &str, path: &str, body: &str) -> u16 {
        self.client
            .put_json(path, &[("Cookie", cookie)], body)
            .map_or(0, |reply| reply.status)
    }

    /// DELETE with the session `cookie`; the status (0: no answer).
    pub fn delete(&self, cookie: &str, path: &str) -> u16 {
        self.client
            .delete(path, &[("Cookie", cookie)])
            .map_or(0, |reply| reply.status)
    }
}

fn make_memory_store() -> Arc<dyn Store> {
    make_store("sqlite", ":memory:", &crate::support::initial_admin_password).expect("open an in-memory store")
}

impl Drop for ApiFixture {
    fn drop(&mut self) {
        self.api.stop();
    }
}
