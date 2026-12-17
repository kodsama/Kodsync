// SPDX-License-Identifier: AGPL-3.0-only
//! The API's own documentation: the OpenAPI spec at `/openapi.yaml` and a
//! Swagger UI at `/docs` to read it and try calls. Swagger UI is loaded from
//! jsDelivr, pinned to one version with Subresource Integrity, and the page
//! runs under its own Content-Security-Policy. Off unless
//! `KODSYNC_API_DOCS=true`.

use axum::Router;
use axum::http::header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use crate::state::AppState;

/// The spec, kept next to the code; a test checks every route is in it.
pub const OPENAPI_YAML: &str = include_str!("../openapi.yaml");

/// The one directory the page may load from. The trailing slash matters: CSP
/// matches a path source with a trailing slash as a prefix, so only files in
/// this exact release are allowed, not other packages or versions on the host.
pub const SWAGGER: &str = "https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.17.14/";

/// The page's policy: scripts and styles only from the pinned Swagger release
/// and this server, calls only to this server, and no framing.
pub const DOCS_CSP: &str = "default-src 'none'; \
     script-src 'self' https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.17.14/; \
     style-src https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.17.14/ 'unsafe-inline'; \
     img-src 'self' data: https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.17.14/; \
     connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/openapi.yaml", get(spec))
        .route("/docs", get(page))
        .route("/docs/init.js", get(init))
}

async fn spec() -> Response {
    (
        [(CONTENT_TYPE, "application/yaml; charset=utf-8")],
        OPENAPI_YAML,
    )
        .into_response()
}

async fn page() -> Response {
    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Kodsync API</title>
<link rel="stylesheet" href="{SWAGGER}swagger-ui.css" integrity="sha384-wxLW6kwyHktdDGr6Pv1zgm/VGJh99lfUbzSn6HNHBENZlCN7W602k9VkGdxuFvPn" crossorigin="anonymous">
</head>
<body>
<div id="swagger-ui"></div>
<script src="{SWAGGER}swagger-ui-bundle.js" integrity="sha384-wmyclcVGX/WhUkdkATwhaK1X1JtiNrr2EoYJ+diV3vj4v6OC5yCeSu+yW13SYJep" crossorigin="anonymous"></script>
<script src="/docs/init.js"></script>
</body>
</html>"#
    );
    (
        [
            (CONTENT_TYPE, "text/html; charset=utf-8"),
            (CONTENT_SECURITY_POLICY, DOCS_CSP),
            (CACHE_CONTROL, "no-store"),
        ],
        html,
    )
        .into_response()
}

/// Separate from the page, so the policy needs no inline script.
async fn init() -> Response {
    (
        [(CONTENT_TYPE, "text/javascript; charset=utf-8")],
        "window.ui = SwaggerUIBundle({ url: '/openapi.yaml', dom_id: '#swagger-ui', \
         deepLinking: true, persistAuthorization: false, tryItOutEnabled: true });\n",
    )
        .into_response()
}
