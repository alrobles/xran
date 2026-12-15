//! Axum HTTP router for XRAN dual CRAN + uv-for-xr endpoints.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;

use crate::dcf::{normalize_xr_pkg_name, validate_contrib_filename, validate_windows_zip_filename};
use crate::pipeline::{ApproveRequest, AuditRequest, SubmissionState};
use crate::store::{MAX_PUBLISH_BYTES, RegistryStore};
use crate::ui::render_catalog_html;

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<RegistryStore>,
    pub publish_token: Option<String>,
    pub trusted_ed25519_pubkey: Option<[u8; 32]>,
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(get_catalog))
        .route("/healthz", get(get_healthz))
        .route("/api/v1/index.json", get(get_index_json))
        .route("/api/v1/packages/{name}", get(get_package_meta))
        .route(
            "/api/v1/packages/{name}/{version}/tarball",
            get(get_package_tarball),
        )
        .route(
            "/api/v1/packages/{name}/{version}/stub.d.xr",
            get(get_package_stub),
        )
        .route(
            "/api/v1/publish",
            post(post_publish).layer(DefaultBodyLimit::max(MAX_PUBLISH_BYTES)),
        )
        .route(
            "/api/v1/publish/windows/{r_minor}",
            post(post_publish_windows).layer(DefaultBodyLimit::max(MAX_PUBLISH_BYTES)),
        )
        .route(
            "/api/v1/submissions",
            post(post_submission).layer(DefaultBodyLimit::max(MAX_PUBLISH_BYTES)),
        )
        .route("/api/v1/submissions/{id}", get(get_submission))
        .route(
            "/api/v1/submissions/{id}/audit",
            post(post_submission_audit),
        )
        .route(
            "/api/v1/submissions/{id}/approve",
            post(post_submission_approve),
        )
        .route("/src/contrib/PACKAGES", get(get_cran_packages))
        .route("/src/contrib/PACKAGES.gz", get(get_cran_packages_gz))
        .route("/src/contrib/{filename}", get(get_cran_tarball))
        .route(
            "/bin/windows/contrib/{r_minor}/PACKAGES",
            get(get_win_packages),
        )
        .route(
            "/bin/windows/contrib/{r_minor}/PACKAGES.gz",
            get(get_win_packages_gz),
        )
        .route(
            "/bin/windows/contrib/{r_minor}/{filename}",
            get(get_win_zip),
        )
        .with_state(state)
}

async fn get_catalog(State(state): State<AppState>) -> Html<String> {
    let idx = state.store.index.read().await;
    Html(render_catalog_html(&idx))
}

async fn get_healthz(State(state): State<AppState>) -> impl IntoResponse {
    let idx = state.store.index.read().await;
    Json(json!({
        "status": "ok",
        "packages": idx.packages.len()
    }))
}

async fn get_index_json(State(state): State<AppState>) -> impl IntoResponse {
    let idx = state.store.index.read().await;
    Json(idx.clone())
}

async fn get_package_meta(
    State(state): State<AppState>,
    AxumPath(name): AxumPath<String>,
) -> Response {
    let canonical = normalize_xr_pkg_name(&name);
    let idx = state.store.index.read().await;
    let found = idx
        .packages
        .get(&canonical)
        .or_else(|| idx.packages.get(&name));
    match found {
        Some(versions) => Json(json!({
            "name": versions.last().map(|v| &v.name),
            "versions": versions
        }))
        .into_response(),
        None => (StatusCode::NOT_FOUND, "package not found").into_response(),
    }
}

async fn get_package_tarball(
    State(state): State<AppState>,
    AxumPath((name, version)): AxumPath<(String, String)>,
) -> Response {
    let canonical = normalize_xr_pkg_name(&name);
    let idx = state.store.index.read().await;
    let found = idx
        .packages
        .get(&canonical)
        .or_else(|| idx.packages.get(&name))
        .and_then(|vs| vs.iter().find(|v| v.version == version))
        .cloned();
    drop(idx);

    let Some(entry) = found else {
        return (StatusCode::NOT_FOUND, "version not found").into_response();
    };
    let path = state.store.data_dir.join(&entry.tarball_path);
    let Ok(bytes) = tokio::fs::read(&path).await else {
        return (StatusCode::NOT_FOUND, "tarball missing").into_response();
    };
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/gzip"),
    );
    if let Ok(hv) = HeaderValue::from_str(&entry.tarball_sha256) {
        headers.insert("X-XRAN-Sha256", hv);
    }
    (StatusCode::OK, headers, bytes).into_response()
}

async fn get_package_stub(
    State(state): State<AppState>,
    AxumPath((name, version)): AxumPath<(String, String)>,
) -> Response {
    let canonical = normalize_xr_pkg_name(&name);
    let idx = state.store.index.read().await;
    let found = idx
        .packages
        .get(&canonical)
        .or_else(|| idx.packages.get(&name))
        .and_then(|vs| vs.iter().find(|v| v.version == version))
        .cloned();
    drop(idx);

    let Some(stub_rel) = found.and_then(|e| e.stub_path) else {
        return (StatusCode::NOT_FOUND, "stub not available").into_response();
    };
    let Ok(text) = tokio::fs::read_to_string(state.store.data_dir.join(stub_rel)).await else {
        return (StatusCode::NOT_FOUND, "stub file missing").into_response();
    };
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        text,
    )
        .into_response()
}

fn check_publish_auth(state: &AppState, headers: &HeaderMap) -> Option<Response> {
    let Some(ref expected_token) = state.publish_token else {
        return Some(
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "publish disabled: token not configured" })),
            )
                .into_response(),
        );
    };
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or("");
    if !constant_time_eq(provided.as_bytes(), expected_token.as_bytes()) {
        return Some(
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "invalid or missing bearer token" })),
            )
                .into_response(),
        );
    }
    None
}

async fn post_publish(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    if let Some(resp) = check_publish_auth(&state, &headers) {
        return resp;
    }

    match state.store.ingest_tarball_bytes(&body, None).await {
        Ok(entry) => (StatusCode::OK, Json(entry)).into_response(),
        Err(err) => {
            let msg = format!("{err:#}");
            let status = if msg.starts_with("CONFLICT:") {
                StatusCode::CONFLICT
            } else {
                StatusCode::UNPROCESSABLE_ENTITY
            };
            (status, Json(json!({ "error": msg }))).into_response()
        }
    }
}

async fn post_publish_windows(
    State(state): State<AppState>,
    AxumPath(r_minor): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_publish_auth(&state, &headers) {
        return resp;
    }
    match state.store.ingest_windows_zip_bytes(&r_minor, &body).await {
        Ok(entry) => (StatusCode::OK, Json(entry)).into_response(),
        Err(err) => {
            let msg = format!("{err:#}");
            let status = if msg.starts_with("CONFLICT:") {
                StatusCode::CONFLICT
            } else {
                StatusCode::UNPROCESSABLE_ENTITY
            };
            (status, Json(json!({ "error": msg }))).into_response()
        }
    }
}

async fn post_submission(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_publish_auth(&state, &headers) {
        return resp;
    }
    match state.store.submit_tarball(&body) {
        Ok(rec) => {
            let status = if rec.state == SubmissionState::REJECTED {
                StatusCode::UNPROCESSABLE_ENTITY
            } else {
                StatusCode::CREATED
            };
            (status, Json(rec)).into_response()
        }
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("{err:#}") })),
        )
            .into_response(),
    }
}

async fn get_submission(State(state): State<AppState>, AxumPath(id): AxumPath<String>) -> Response {
    match state.store.load_submission(&id) {
        Ok(rec) => (StatusCode::OK, Json(rec)).into_response(),
        Err(err) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("{err:#}") })),
        )
            .into_response(),
    }
}

async fn post_submission_audit(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<AuditRequest>,
) -> Response {
    if let Some(resp) = check_publish_auth(&state, &headers) {
        return resp;
    }
    match state.store.record_multiagent_audit(&id, req.audits) {
        Ok(rec) => (StatusCode::OK, Json(rec)).into_response(),
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": format!("{err:#}") })),
        )
            .into_response(),
    }
}

async fn post_submission_approve(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<ApproveRequest>,
) -> Response {
    if let Some(resp) = check_publish_auth(&state, &headers) {
        return resp;
    }
    let Some(ref trusted_pk) = state.trusted_ed25519_pubkey else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "human Ed25519 public key not configured" })),
        )
            .into_response();
    };
    match state
        .store
        .approve_with_ed25519(&id, trusted_pk, &req)
        .await
    {
        Ok(rec) => (StatusCode::OK, Json(rec)).into_response(),
        Err(err) => {
            let msg = format!("{err:#}");
            let status = if msg.contains("FORBIDDEN:") {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::UNPROCESSABLE_ENTITY
            };
            (status, Json(json!({ "error": msg }))).into_response()
        }
    }
}

async fn get_cran_packages(State(state): State<AppState>) -> Response {
    let path = state
        .store
        .data_dir
        .join("src")
        .join("contrib")
        .join("PACKAGES");
    match tokio::fs::read(path).await {
        Ok(bytes) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            bytes,
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "PACKAGES not found").into_response(),
    }
}

async fn get_cran_packages_gz(State(state): State<AppState>) -> Response {
    let path = state
        .store
        .data_dir
        .join("src")
        .join("contrib")
        .join("PACKAGES.gz");
    match tokio::fs::read(path).await {
        Ok(bytes) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/gzip")],
            bytes,
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "PACKAGES.gz not found").into_response(),
    }
}

async fn get_cran_tarball(
    State(state): State<AppState>,
    AxumPath(filename): AxumPath<String>,
) -> Response {
    if filename == "PACKAGES.rds" {
        return (StatusCode::NOT_FOUND, "PACKAGES.rds not used").into_response();
    }
    let Ok(safe_name) = validate_contrib_filename(&filename) else {
        return (StatusCode::BAD_REQUEST, "invalid tarball filename").into_response();
    };
    let path = state
        .store
        .data_dir
        .join("src")
        .join("contrib")
        .join(safe_name);
    match tokio::fs::read(path).await {
        Ok(bytes) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/gzip")],
            bytes,
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "tarball not found").into_response(),
    }
}

async fn get_win_packages(
    State(state): State<AppState>,
    AxumPath(r_minor): AxumPath<String>,
) -> Response {
    let path = state
        .store
        .data_dir
        .join("bin")
        .join("windows")
        .join("contrib")
        .join(&r_minor)
        .join("PACKAGES");
    match tokio::fs::read(path).await {
        Ok(bytes) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            bytes,
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "Windows PACKAGES not found").into_response(),
    }
}

async fn get_win_packages_gz(
    State(state): State<AppState>,
    AxumPath(r_minor): AxumPath<String>,
) -> Response {
    let path = state
        .store
        .data_dir
        .join("bin")
        .join("windows")
        .join("contrib")
        .join(&r_minor)
        .join("PACKAGES.gz");
    match tokio::fs::read(path).await {
        Ok(bytes) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/gzip")],
            bytes,
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "Windows PACKAGES.gz not found").into_response(),
    }
}

async fn get_win_zip(
    State(state): State<AppState>,
    AxumPath((r_minor, filename)): AxumPath<(String, String)>,
) -> Response {
    if filename == "PACKAGES.rds" {
        return (StatusCode::NOT_FOUND, "PACKAGES.rds not used").into_response();
    }
    let Ok(safe_name) = validate_windows_zip_filename(&r_minor, &filename) else {
        return (StatusCode::BAD_REQUEST, "invalid Windows binary filename").into_response();
    };
    let path = state
        .store
        .data_dir
        .join("bin")
        .join("windows")
        .join("contrib")
        .join(&r_minor)
        .join(safe_name);
    match tokio::fs::read(path).await {
        Ok(bytes) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/zip")],
            bytes,
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "Windows binary zip not found").into_response(),
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
