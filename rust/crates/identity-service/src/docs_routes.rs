//! FastAPI's default documentation routes (GET/HEAD /openapi.json, /docs, /docs/oauth2-redirect,
//! /redoc), captured byte for byte from the running Python service into src/docs/ (refresh after a
//! model change): the schema describes the Python models, which this port answers to unchanged.
//! FastAPI registers them in `FastAPI.__init__`, before any router, as plain Starlette routes (no
//! auth, and HEAD is served next to GET), so `register` must run first in `build_router`.

use crate::{HResult, Req, Router, S};
use axum::{
    body::Body,
    http::{header, HeaderValue},
    response::Response,
};

fn doc(body: &'static str, ctype: &'static str) -> HResult {
    let mut r = Response::new(Body::from(body));
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    Ok(r)
}

const HTML: &str = "text/html; charset=utf-8";

async fn openapi(_s: S, _r: Req) -> HResult {
    doc(include_str!("docs/openapi.json"), "application/json")
}
async fn swagger(_s: S, _r: Req) -> HResult {
    doc(include_str!("docs/docs.html"), HTML)
}
async fn oauth2_redirect(_s: S, _r: Req) -> HResult {
    doc(include_str!("docs/oauth2-redirect.html"), HTML)
}
async fn redoc(_s: S, _r: Req) -> HResult {
    doc(include_str!("docs/redoc.html"), HTML)
}

pub fn register(r: &mut Router) {
    const GH: &[&str] = &["GET", "HEAD"];
    r.add(GH, "/openapi.json", openapi);
    r.add(GH, "/docs", swagger);
    r.add(GH, "/docs/oauth2-redirect", oauth2_redirect);
    r.add(GH, "/redoc", redoc);
}
