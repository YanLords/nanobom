//! The triage API: `POST /api/findings/{finding}/ignore` and
//! `POST /api/findings/{finding}/restore`, for tokens with the
//! [`nanobom_domain::tokens::Scope::Triage`] scope.
//!
//! These routes sit outside the session layer, like the upload API: only a token
//! authenticates, never a session cookie. The token's scope is checked before the body is
//! read, and its reach (its organization, or one project) is enforced by
//! [`nanobom_domain::findings::ignore_by_token`] and
//! [`nanobom_domain::findings::restore_by_token`]: a finding out of reach is `404`, like a
//! missing one. Errors are English JSON (`{"error": "…"}`), like the upload API.
//!
//! The intended caller is an agent that proposes triage decisions for a human to validate:
//! the token can ignore and restore findings, but not upload SBOMs.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use nanobom_domain::{findings, tokens};
use nanobom_entity::upload_tokens;
use serde::Deserialize;

use crate::{api::ApiError, state::AppState};

/// The triage routes, outside the session layer.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/findings/{finding}/ignore", post(ignore_finding))
        .route("/api/findings/{finding}/restore", post(restore_finding))
}

/// The active token of the `Authorization` header, with the triage scope; anything else is
/// `401` or `403`.
async fn triage_token(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<upload_tokens::Model, ApiError> {
    let secret = bearer_token(headers).ok_or_else(ApiError::unauthorized)?;
    let token = tokens::authenticate(&state.database, secret)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    match tokens::Scope::of(&token) {
        tokens::Scope::Triage => Ok(token),
        tokens::Scope::Upload | tokens::Scope::Read => Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "this token cannot triage findings: triage needs a token with the triage scope",
        )),
    }
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then_some(token.trim())
}

#[derive(Debug, Deserialize)]
pub struct IgnoreParameters {
    /// The reason the finding does not apply, at most 2000 characters.
    reason: String,
    /// A machine-readable justification, one of the CycloneDX impact analysis values.
    justification: Option<String>,
    /// When the finding returns to open, as an RFC 3339 timestamp; the first run after this
    /// date reopens it.
    expires_at: Option<chrono::DateTime<chrono::FixedOffset>>,
}

async fn ignore_finding(
    State(state): State<AppState>,
    Path(finding_id): Path<i64>,
    headers: HeaderMap,
    Json(parameters): Json<IgnoreParameters>,
) -> Result<Response, ApiError> {
    let token = triage_token(&state, &headers).await?;
    let justification = parameters
        .justification
        .as_deref()
        .map(findings::Justification::parse)
        .transpose()?;
    findings::ignore_by_token(
        &state.database,
        &token,
        finding_id,
        &parameters.reason,
        justification,
        parameters.expires_at,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn restore_finding(
    State(state): State<AppState>,
    Path(finding_id): Path<i64>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let token = triage_token(&state, &headers).await?;
    findings::restore_by_token(&state.database, &token, finding_id).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
