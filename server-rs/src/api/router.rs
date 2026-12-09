//! Route registration and matching (the `Get`/`Post`/`Put`/`Delete` calls of
//! `ApiServer::setup_routes` and cpp-httplib's path matching).
//!
//! A route group is a file with a `register(routes: &mut Routes)` function;
//! `api/mod.rs` calls it once. Patterns are `/`-separated segments; a segment
//! `:name` matches any one segment (possibly empty) and is read back with
//! `Request::path_param("name")`. The whole path must match, so `/api/users/:id`
//! does not match `/api/users/5/disable`. A `:name` segment never matches text
//! with a NUL byte. The first matching route in
//! registration order wins. A path no route of the method matches is a 404 with
//! no body, also when another method has a route for it (cpp-httplib sends no
//! 405). `HEAD` runs the `GET` handlers; the body is dropped when it is sent.

use super::Api;
use super::error::HandlerResult;
use super::request::Request;
use super::response::Response;

/// A route handler. Plain functions with this signature register as they are.
pub type Handler = Box<dyn Fn(&Api, &Request, &mut Response) -> HandlerResult + Send + Sync>;

enum Segment {
    Literal(String),
    Param(String),
}

struct Route {
    method: &'static str,
    segments: Vec<Segment>,
    handler: Handler,
}

/// What the router decided for a request.
pub(crate) enum Routed<'a> {
    /// A route matched: its handler and the `:name` captures.
    Handler(&'a Handler, Vec<(String, String)>),
    /// `OPTIONS` on any path: the CORS preflight answer.
    Preflight,
    NotFound,
}

/// The registered routes.
#[derive(Default)]
pub struct Routes {
    entries: Vec<Route>,
}

impl Routes {
    pub fn new() -> Self {
        Self::default()
    }

    fn add(
        &mut self,
        method: &'static str,
        pattern: &str,
        handler: impl Fn(&Api, &Request, &mut Response) -> HandlerResult + Send + Sync + 'static,
    ) {
        let segments = pattern
            .split('/')
            .map(|segment| match segment.strip_prefix(':') {
                Some(name) => Segment::Param(name.to_string()),
                None => Segment::Literal(segment.to_string()),
            })
            .collect();
        self.entries.push(Route {
            method,
            segments,
            handler: Box::new(handler),
        });
    }

    pub fn get(
        &mut self,
        pattern: &str,
        handler: impl Fn(&Api, &Request, &mut Response) -> HandlerResult + Send + Sync + 'static,
    ) {
        self.add("GET", pattern, handler);
    }

    pub fn post(
        &mut self,
        pattern: &str,
        handler: impl Fn(&Api, &Request, &mut Response) -> HandlerResult + Send + Sync + 'static,
    ) {
        self.add("POST", pattern, handler);
    }

    pub fn put(
        &mut self,
        pattern: &str,
        handler: impl Fn(&Api, &Request, &mut Response) -> HandlerResult + Send + Sync + 'static,
    ) {
        self.add("PUT", pattern, handler);
    }

    pub fn delete(
        &mut self,
        pattern: &str,
        handler: impl Fn(&Api, &Request, &mut Response) -> HandlerResult + Send + Sync + 'static,
    ) {
        self.add("DELETE", pattern, handler);
    }

    /// Finds the handler for a request (method and decoded path).
    pub(crate) fn find(&self, method: &str, path: &str) -> Routed<'_> {
        if method == "OPTIONS" {
            return Routed::Preflight;
        }
        let wanted = if method == "HEAD" { "GET" } else { method };
        for route in self.entries.iter().filter(|route| route.method == wanted) {
            if let Some(params) = match_path(&route.segments, path) {
                return Routed::Handler(&route.handler, params);
            }
        }
        Routed::NotFound
    }
}

fn match_path(segments: &[Segment], path: &str) -> Option<Vec<(String, String)>> {
    let parts: Vec<&str> = path.split('/').collect();
    if parts.len() != segments.len() {
        return None;
    }
    let mut params = Vec::new();
    for (segment, part) in segments.iter().zip(parts) {
        match segment {
            Segment::Literal(literal) if literal == part => {}
            Segment::Literal(_) => return None,
            // A NUL byte (%00 decoded) names nothing that can be stored, and
            // PostgreSQL cannot bind it, so such a path matches no route
            // rather than reach the store with it.
            Segment::Param(_) if part.contains('\0') => return None,
            Segment::Param(name) => params.push((name.clone(), part.to_string())),
        }
    }
    Some(params)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(_: &Api, _: &Request, _: &mut Response) -> HandlerResult {
        Ok(())
    }

    #[test]
    fn given_a_parameter_route_when_matched_then_only_whole_paths_of_the_same_depth_match() {
        // GIVEN a route with a path parameter
        let mut routes = Routes::new();
        routes.put("/api/users/:id", ok);
        // WHEN paths are looked up
        // THEN the capture is returned for the exact depth and nothing else matches
        assert!(
            matches!(routes.find("PUT", "/api/users/5"), Routed::Handler(_, params) if params == vec![("id".to_string(), "5".to_string())])
        );
        assert!(matches!(routes.find("PUT", "/api/users/5/disable"), Routed::NotFound));
        assert!(matches!(routes.find("PUT", "/api/users/5/"), Routed::NotFound));
        assert!(matches!(routes.find("GET", "/api/users/5"), Routed::NotFound));
    }

    #[test]
    fn given_a_parameter_route_when_the_decoded_segment_holds_a_nul_byte_then_no_route_matches() {
        // GIVEN a route whose parameter names a stored record
        let mut routes = Routes::new();
        routes.get("/api/agents/:id/history", ok);
        // WHEN a path whose segment decoded to text with a NUL byte (%00) is looked up
        // THEN no route matches: no record can have that name, and the store
        // never sees it (PostgreSQL cannot bind it)
        assert!(matches!(
            routes.find("GET", "/api/agents/a1\0x/history"),
            Routed::NotFound
        ));
        assert!(matches!(routes.find("GET", "/api/agents/\0/history"), Routed::NotFound));
        assert!(matches!(
            routes.find("GET", "/api/agents/a1/history"),
            Routed::Handler(..)
        ));
    }

    #[test]
    fn given_a_get_route_when_head_and_options_arrive_then_head_runs_it_and_options_is_a_preflight() {
        // GIVEN a GET route
        let mut routes = Routes::new();
        routes.get("/api/session", ok);
        // WHEN HEAD and OPTIONS are looked up
        // THEN HEAD finds the GET handler, and OPTIONS answers for any path
        assert!(matches!(routes.find("HEAD", "/api/session"), Routed::Handler(..)));
        assert!(matches!(routes.find("OPTIONS", "/anything"), Routed::Preflight));
    }
}
