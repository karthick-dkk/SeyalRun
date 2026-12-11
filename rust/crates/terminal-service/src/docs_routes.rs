//! FastAPI's default documentation routes (GET/HEAD /openapi.json, /docs, /docs/oauth2-redirect,
//! /redoc), captured byte for byte from the running Python service into src/docs/ (refresh after a
//! model change): the schema describes the Python models, which this port answers to unchanged.
//! FastAPI registers them first, as plain Starlette routes: no auth, and HEAD is served next to GET
//! (the ROUTES rows in main.rs).

use crate::R;
use axum::{
    body::Body,
    http::{header, HeaderValue},
    response::Response,
};

const HTML: &str = "text/html; charset=utf-8";

pub fn serve(r: R) -> Response {
    let (body, ctype): (&'static str, &'static str) = match r {
        R::OpenApi => (include_str!("docs/openapi.json"), "application/json"),
        R::Docs => (include_str!("docs/docs.html"), HTML),
        R::DocsRedirect => (include_str!("docs/oauth2-redirect.html"), HTML),
        _ => (include_str!("docs/redoc.html"), HTML),
    };
    let mut resp = Response::new(Body::from(body));
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    resp
}
