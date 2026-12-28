//! FastAPI's default documentation routes (GET/HEAD /openapi.json, /docs, /docs/oauth2-redirect,
//! /redoc), captured byte for byte from the running Python service into src/docs/ (refresh after a
//! model change): the schema describes the Python models, which this port answers to unchanged.
//! FastAPI registers them first, as plain Starlette routes: no auth, no audit row, and HEAD is served
//! next to GET (the rows at the top of routes.rs).

use axum::{
    body::Body,
    http::{header, HeaderValue},
    response::Response,
};

const HTML: &str = "text/html; charset=utf-8";

/// `t` is the matched route template.
pub fn handle(m: &str, t: &str) -> Option<Response> {
    if m != "GET" && m != "HEAD" {
        return None;
    }
    let (body, ctype): (&'static str, &'static str) = match t {
        "/openapi.json" => (include_str!("docs/openapi.json"), "application/json"),
        "/docs" => (include_str!("docs/docs.html"), HTML),
        "/docs/oauth2-redirect" => (include_str!("docs/oauth2-redirect.html"), HTML),
        "/redoc" => (include_str!("docs/redoc.html"), HTML),
        _ => return None,
    };
    let mut r = Response::new(Body::from(body));
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    Some(r)
}
