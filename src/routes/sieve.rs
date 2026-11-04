use std::{sync::Arc, time::Duration};

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use axum_extra::extract::cookie::CookieJar;
use serde::{Deserialize, Serialize};

use crate::{
    auth::verify_csrf,
    error::{AppError, AppResult},
    models::AccountKind,
    routes,
    sieve::{ManageSieveClient, SieveCredentials, SieveError, SieveScript},
    state::AppState,
};

#[derive(Debug, Serialize)]
pub struct StatusResponse {
    connected: bool,
    port: u16,
    tls_mode: String,
    implementation: Option<String>,
    extensions: Vec<String>,
    sasl: Vec<String>,
    read_only: bool,
}

#[derive(Debug, Serialize)]
pub struct ScriptsResponse {
    scripts: Vec<SieveScript>,
}

#[derive(Debug, Serialize)]
pub struct ScriptResponse {
    name: String,
    content: String,
}

#[derive(Debug, Deserialize)]
pub struct ScriptBody {
    content: String,
}

#[derive(Debug, Deserialize)]
pub struct RenameBody {
    new_name: String,
}

#[derive(Debug, Serialize)]
pub struct ValidationResponse {
    valid: bool,
    warning: Option<String>,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ActionResponse {
    ok: bool,
    warning: Option<String>,
}

fn credentials(state: &AppState, session: &crate::auth::Session) -> AppResult<SieveCredentials> {
    if !state.config.sieve.enabled {
        return Err(AppError::forbidden("ManageSieve is disabled"));
    }
    if session.kind != AccountKind::User {
        return Err(AppError::forbidden(
            "ManageSieve is available to mailbox users only",
        ));
    }
    let password = session.mail_password().ok_or_else(|| {
        AppError::unauthorized("ManageSieve credentials are not available; sign in again")
    })?;
    Ok(SieveCredentials {
        host: state.config.sieve.host.clone(),
        port: state.config.sieve.port,
        tls_mode: state.config.sieve.tls_mode.clone(),
        allow_insecure_auth: state.config.sieve.allow_insecure_auth,
        username: session.username.clone(),
        password: password.to_string(),
        timeout: Duration::from_secs(state.config.sieve.timeout_secs),
    })
}

fn map_error(error: SieveError) -> AppError {
    match error {
        SieveError::Protocol(message) | SieveError::ServerRejected(message) => {
            AppError::bad_request(message)
        }
        SieveError::ScriptTooLarge => AppError::bad_request("Sieve script exceeds the 1 MiB limit"),
        SieveError::InsecureAuthenticationBlocked => AppError::forbidden(
            "ManageSieve plaintext authentication is disabled; use TLS/STARTTLS or explicitly opt in",
        ),
        SieveError::AuthenticationFailed(message) => {
            AppError::unauthorized(format!("ManageSieve authentication failed: {message}"))
        }
        SieveError::ConnectionFailed(message) | SieveError::TlsFailed(message) => {
            AppError::bad_gateway(message)
        }
        SieveError::Timeout => AppError::bad_gateway("ManageSieve request timed out"),
    }
}

async fn connect(state: &AppState, session: &crate::auth::Session) -> AppResult<ManageSieveClient> {
    ManageSieveClient::connect(&credentials(state, session)?)
        .await
        .map_err(map_error)
}

async fn mutation_session(
    state: &AppState,
    jar: &CookieJar,
    headers: &HeaderMap,
) -> AppResult<crate::auth::Session> {
    let session = routes::session(state, jar).await?;
    verify_csrf(
        &session,
        headers
            .get("x-csrf-token")
            .and_then(|value| value.to_str().ok()),
    )?;
    if state.config.sieve.read_only {
        return Err(AppError::forbidden("ManageSieve is read-only"));
    }
    Ok(session)
}

pub async fn status(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
) -> AppResult<Json<StatusResponse>> {
    let session = routes::session(&state, &jar).await?;
    let mut client = connect(&state, &session).await?;
    let capabilities = client.capabilities().clone();
    client.logout().await;
    Ok(Json(StatusResponse {
        connected: true,
        port: state.config.sieve.port,
        tls_mode: state.config.sieve.tls_mode.clone(),
        implementation: capabilities.implementation,
        extensions: capabilities.extensions,
        sasl: capabilities.sasl,
        read_only: state.config.sieve.read_only,
    }))
}

pub async fn list_scripts(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
) -> AppResult<Json<ScriptsResponse>> {
    let session = routes::session(&state, &jar).await?;
    let mut client = connect(&state, &session).await?;
    let scripts = client.list_scripts().await.map_err(map_error)?;
    client.logout().await;
    Ok(Json(ScriptsResponse { scripts }))
}

pub async fn get_script(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    jar: CookieJar,
) -> AppResult<Json<ScriptResponse>> {
    let session = routes::session(&state, &jar).await?;
    let mut client = connect(&state, &session).await?;
    let content = client.get_script(&name).await.map_err(map_error)?;
    client.logout().await;
    Ok(Json(ScriptResponse { name, content }))
}

pub async fn check_script(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    Json(body): Json<ScriptBody>,
) -> AppResult<Json<ValidationResponse>> {
    let session = routes::session(&state, &jar).await?;
    let mut client = connect(&state, &session).await?;
    let result = client.check_script(&body.content).await;
    client.logout().await;
    let response = match result {
        Ok(warning) => ValidationResponse {
            valid: true,
            warning,
            error: None,
        },
        Err(SieveError::ServerRejected(message)) => ValidationResponse {
            valid: false,
            warning: None,
            error: Some(message),
        },
        Err(error) => return Err(map_error(error)),
    };
    Ok(Json(response))
}

pub async fn put_script(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(body): Json<ScriptBody>,
) -> AppResult<Json<ActionResponse>> {
    let session = mutation_session(&state, &jar, &headers).await?;
    let mut client = connect(&state, &session).await?;
    let warning = client
        .put_script(&name, &body.content)
        .await
        .map_err(map_error)?;
    client.logout().await;
    Ok(Json(ActionResponse { ok: true, warning }))
}

pub async fn activate_script(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<ActionResponse>> {
    let session = mutation_session(&state, &jar, &headers).await?;
    let mut client = connect(&state, &session).await?;
    client
        .activate_script(Some(&name))
        .await
        .map_err(map_error)?;
    client.logout().await;
    Ok(Json(ActionResponse {
        ok: true,
        warning: None,
    }))
}

pub async fn deactivate_script(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<ActionResponse>> {
    let session = mutation_session(&state, &jar, &headers).await?;
    let mut client = connect(&state, &session).await?;
    client.activate_script(None).await.map_err(map_error)?;
    client.logout().await;
    Ok(Json(ActionResponse {
        ok: true,
        warning: None,
    }))
}

pub async fn delete_script(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<ActionResponse>> {
    let session = mutation_session(&state, &jar, &headers).await?;
    let mut client = connect(&state, &session).await?;
    client.delete_script(&name).await.map_err(map_error)?;
    client.logout().await;
    Ok(Json(ActionResponse {
        ok: true,
        warning: None,
    }))
}

pub async fn rename_script(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(body): Json<RenameBody>,
) -> AppResult<Json<ActionResponse>> {
    let session = mutation_session(&state, &jar, &headers).await?;
    let mut client = connect(&state, &session).await?;
    client
        .rename_script(&name, &body.new_name)
        .await
        .map_err(map_error)?;
    client.logout().await;
    Ok(Json(ActionResponse {
        ok: true,
        warning: None,
    }))
}
