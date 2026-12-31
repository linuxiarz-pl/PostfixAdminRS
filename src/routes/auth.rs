use std::sync::Arc;

use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use serde::{Deserialize, Serialize};

use crate::{
    error::{AppError, AppResult},
    models::{AccountKind, Role},
    net::ClientIp,
    passwords, routes,
    state::AppState,
};

#[derive(Deserialize)]
pub struct LoginInput {
    pub username: String,
    pub password: String,
    /// `admin`, `user` or omitted/`auto` (administrator first, then mailbox).
    #[serde(default, deserialize_with = "deserialize_kind")]
    pub kind: Option<AccountKind>,
}

fn deserialize_kind<'de, D>(deserializer: D) -> Result<Option<AccountKind>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value: Option<String> = Option::deserialize(deserializer)?;
    Ok(match value.as_deref() {
        Some("admin") => Some(AccountKind::Admin),
        Some("user") => Some(AccountKind::User),
        _ => None,
    })
}
struct ResolvedLogin {
    kind: AccountKind,
    password: String,
}

#[derive(Deserialize)]
pub struct MfaInput {
    pub challenge: String,
    pub code: String,
}

#[derive(Serialize)]
struct LoginResponse {
    authenticated: bool,
    mfa_required: bool,
    challenge: Option<String>,
    csrf: Option<String>,
    username: String,
    role: Option<Role>,
    kind: AccountKind,
}

#[derive(Serialize)]
pub(crate) struct MeResponse {
    username: String,
    role: Role,
    kind: AccountKind,
    csrf: String,
    domains: Vec<String>,
    language: String,
    totp_enabled: bool,
}

pub async fn login(
    State(state): State<Arc<AppState>>,
    ClientIp(client_ip): ClientIp,
    jar: CookieJar,
    Json(input): Json<LoginInput>,
) -> AppResult<Response> {
    let username = input.username.trim().to_ascii_lowercase();
    if username.is_empty() || username.len() > 255 || input.password.is_empty() {
        return Err(AppError::unauthorized("Invalid credentials"));
    }
    if !state.auth.client_allowed(client_ip) || !state.auth.login_allowed(client_ip, &username) {
        // Quoted user names keep line breaks out of the log.
        tracing::warn!(ip = %client_ip, username = ?username, "login blocked: too many attempts");
        return Err(AppError::too_many("Too many login attempts"));
    }

    let candidates = match input.kind {
        Some(kind) => vec![kind],
        None => vec![AccountKind::Admin, AccountKind::User],
    };
    let mut authenticated = None;
    let mut any_record = false;
    for kind in candidates {
        let Some(record) = state.db.login_record(kind, &username).await? else {
            continue;
        };
        any_record = true;
        // Verify inactive accounts too, so timing does not reveal them.
        if passwords::verify(&state.config, &input.password, &record.password, &username).await
            && record.active
        {
            authenticated = Some((kind, record));
            break;
        }
    }
    if !any_record {
        passwords::verify_dummy(&state.config, &input.password, &username).await;
    }
    let Some((kind, record)) = authenticated else {
        state.auth.record_client_failure(client_ip);
        tracing::warn!(ip = %client_ip, username = ?username, "login failed");
        return Err(AppError::unauthorized("Invalid credentials"));
    };
    let input = ResolvedLogin {
        kind,
        password: input.password,
    };

    let domains = if input.kind == AccountKind::Admin {
        state.db.allowed_domains(&username).await?
    } else {
        username
            .split_once('@')
            .map(|(_, d)| vec![d.to_string()])
            .unwrap_or_default()
    };
    let role = match input.kind {
        AccountKind::User => Role::User,
        AccountKind::Admin if record.superadmin || domains.iter().any(|d| d == "ALL") => {
            Role::GlobalAdmin
        }
        AccountKind::Admin => Role::Admin,
    };
    let domains: Arc<[String]> = domains.into();

    let mail_password = if input.kind == AccountKind::User && state.config.sieve.enabled {
        Some(Arc::<str>::from(input.password.clone()))
    } else {
        None
    };
    let needs_mfa = state.config.features.totp
        && record.totp_secret.as_deref().is_some_and(|s| !s.is_empty())
        && !state
            .db
            .totp_exception(&client_ip.to_string(), &username)
            .await
            .unwrap_or(false);
    if needs_mfa {
        let challenge = state.auth.create_pending(
            username.clone(),
            input.kind,
            role,
            domains,
            client_ip,
            mail_password.clone(),
        );
        return Ok((
            StatusCode::ACCEPTED,
            Json(LoginResponse {
                authenticated: false,
                mfa_required: true,
                challenge: Some(challenge),
                csrf: None,
                username,
                role: None,
                kind: input.kind,
            }),
        )
            .into_response());
    }

    // With 2FA the counter is cleared only after the code is accepted.
    state.auth.clear_attempts(client_ip, &username);
    let (token, session) =
        state
            .auth
            .create_session(username.clone(), input.kind, role, domains, mail_password);
    let jar = add_session_cookie(&state, jar, token);
    Ok((
        jar,
        Json(LoginResponse {
            authenticated: true,
            mfa_required: false,
            challenge: None,
            csrf: Some(session.csrf),
            username,
            role: Some(role),
            kind: input.kind,
        }),
    )
        .into_response())
}

pub async fn mfa(
    State(state): State<Arc<AppState>>,
    ClientIp(client_ip): ClientIp,
    jar: CookieJar,
    Json(input): Json<MfaInput>,
) -> AppResult<Response> {
    let pending = state
        .auth
        .take_pending(&input.challenge, client_ip)
        .ok_or_else(|| AppError::unauthorized("MFA challenge expired"))?;
    let record = state
        .db
        .login_record(pending.kind, &pending.username)
        .await?
        .ok_or_else(|| AppError::unauthorized("Account no longer exists"))?;
    let secret = record
        .totp_secret
        .ok_or_else(|| AppError::unauthorized("TOTP is not configured"))?;
    if let Err(error) =
        state
            .auth
            .check_totp(pending.kind, &pending.username, &secret, input.code.trim())
    {
        state.auth.record_client_failure(client_ip);
        tracing::warn!(ip = %client_ip, username = ?pending.username, "login failed: two-factor code rejected");
        return Err(error);
    }
    state.auth.clear_attempts(client_ip, &pending.username);
    let (token, session) = state.auth.create_session(
        pending.username.clone(),
        pending.kind,
        pending.role,
        pending.allowed_domains,
        pending.mail_password,
    );
    let jar = add_session_cookie(&state, jar, token);
    Ok((
        jar,
        Json(LoginResponse {
            authenticated: true,
            mfa_required: false,
            challenge: None,
            csrf: Some(session.csrf),
            username: pending.username,
            role: Some(pending.role),
            kind: pending.kind,
        }),
    )
        .into_response())
}

pub async fn logout(State(state): State<Arc<AppState>>, jar: CookieJar) -> Response {
    if let Some(cookie) = jar.get("pa_session") {
        state.auth.revoke(cookie.value());
    }
    let mut removal = Cookie::new("pa_session", "");
    removal.set_path(state.config.normalized_base_path());
    (jar.remove(removal), StatusCode::NO_CONTENT).into_response()
}

pub async fn me(State(state): State<Arc<AppState>>, jar: CookieJar) -> AppResult<Json<MeResponse>> {
    let session = routes::session(&state, &jar).await?;
    let totp_enabled = state
        .db
        .login_record(session.kind, &session.username)
        .await?
        .and_then(|record| record.totp_secret)
        .is_some_and(|secret| !secret.is_empty());
    Ok(Json(MeResponse {
        totp_enabled,
        username: session.username,
        role: session.role,
        kind: session.kind,
        csrf: session.csrf,
        domains: session.allowed_domains.to_vec(),
        language: state.config.default_language.clone(),
    }))
}

fn add_session_cookie(state: &AppState, jar: CookieJar, token: String) -> CookieJar {
    let mut cookie = Cookie::new("pa_session", token);
    cookie.set_http_only(true);
    cookie.set_same_site(SameSite::Strict);
    cookie.set_secure(state.config.security.cookie_secure);
    cookie.set_path(state.config.normalized_base_path());
    jar.add(cookie)
}

#[derive(Deserialize)]
pub struct RecoveryRequestInput {
    pub username: String,
    #[serde(default = "user_kind")]
    pub kind: AccountKind,
}
fn user_kind() -> AccountKind {
    AccountKind::User
}
#[derive(Deserialize)]
pub struct RecoveryResetInput {
    pub username: String,
    pub token: String,
    pub new_password: String,
    #[serde(default = "user_kind")]
    pub kind: AccountKind,
}

pub async fn recovery_request(
    State(state): State<Arc<AppState>>,
    ClientIp(client_ip): ClientIp,
    Json(input): Json<RecoveryRequestInput>,
) -> AppResult<Json<serde_json::Value>> {
    routes::require_writable(&state)?;
    use std::time::{Duration, Instant};
    let started = Instant::now();
    let username = input.username.trim().to_ascii_lowercase();
    let enabled = match input.kind {
        AccountKind::User => {
            state.config.features.forgotten_user_password_reset
                && state.config.hooks.mailbox_postpassword.is_empty()
        }
        AccountKind::Admin => state.config.features.forgotten_admin_password_reset,
    };
    if !enabled {
        return Err(AppError::forbidden("Password recovery is disabled"));
    }
    if !state
        .auth
        .login_allowed(client_ip, &format!("recovery:{username}"))
    {
        tracing::warn!(ip = %client_ip, username = ?username, "password recovery blocked: too many requests");
        return Err(AppError::too_many("Too many recovery requests"));
    }
    let table_key = match input.kind {
        AccountKind::User => crate::db::Table::Mailbox,
        AccountKind::Admin => crate::db::Table::Admin,
    };
    let has_token = state
        .db
        .has_column(table_key, "token")
        .await
        .unwrap_or(false)
        && state
            .db
            .has_column(table_key, "token_validity")
            .await
            .unwrap_or(false);
    let has_email = state
        .db
        .has_column(table_key, "email_other")
        .await
        .unwrap_or(false);
    if has_token {
        let table = state.db.table(table_key);
        let email_expr = if has_email {
            "email_other"
        } else {
            "'' AS email_other"
        };
        let active_expr = state.db.flag("active", "active");
        let sql = state.db.q(&format!(
            "SELECT {active_expr},{email_expr} FROM {table} WHERE username=? LIMIT 1"
        ));
        if let Some(row) = sqlx::query(&sql)
            .bind(&username)
            .fetch_optional(state.db.pool())
            .await?
            && crate::db::row_bool(&row, "active")
        {
            let token = crate::auth::random_token(18);
            let token_hash = passwords::hash_internal_secret(&token)?;
            let expiry = match state.db.dialect() {
                crate::db::Dialect::MySql => "DATE_ADD(CURRENT_TIMESTAMP, INTERVAL 1 HOUR)",
                crate::db::Dialect::Postgres => "CURRENT_TIMESTAMP + INTERVAL '1 hour'",
                crate::db::Dialect::Sqlite => "datetime('now','+1 hour')",
            };
            let cooldown = match state.db.dialect() {
                crate::db::Dialect::MySql => "DATE_SUB(CURRENT_TIMESTAMP, INTERVAL 5 MINUTE)",
                crate::db::Dialect::Postgres => "CURRENT_TIMESTAMP - INTERVAL '5 minutes'",
                crate::db::Dialect::Sqlite => "datetime('now','-5 minutes')",
            };
            let update = state.db.q(&format!("UPDATE {table} SET token=?,token_validity={expiry},modified=CURRENT_TIMESTAMP WHERE username=? AND active=? AND (token IS NULL OR token='' OR modified<={cooldown})"));
            if sqlx::query(&update)
                .bind(token_hash)
                .bind(&username)
                .bind(true)
                .execute(state.db.pool())
                .await?
                .rows_affected()
                == 1
            {
                let to = crate::db::row_string(&row, "email_other");
                if !to.trim().is_empty() {
                    let base = state.config.normalized_base_path();
                    let body = format!(
                        "Password recovery code for {username}: {token}\n\nThe code expires in one hour. Open {base} and use the password recovery form."
                    );
                    let from = recovery_sender(&state.config, &username);
                    if let Err(error) = crate::mailer::send_text(
                        &state.config,
                        &from,
                        &to,
                        "Password recovery",
                        &body,
                    )
                    .await
                    {
                        tracing::warn!(%error,%username,"password recovery mail failed");
                    }
                } else {
                    tracing::warn!(%username,"password recovery requested but no email_other is configured");
                }
            }
        }
    }
    let elapsed = started.elapsed();
    if elapsed < Duration::from_secs(2) {
        tokio::time::sleep(Duration::from_secs(2) - elapsed).await;
    }
    Ok(Json(
        serde_json::json!({"ok":true,"message":"If the account is eligible, a recovery code has been sent."}),
    ))
}

pub async fn recovery_reset(
    State(state): State<Arc<AppState>>,
    ClientIp(client_ip): ClientIp,
    Json(input): Json<RecoveryResetInput>,
) -> AppResult<Json<serde_json::Value>> {
    routes::require_writable(&state)?;
    let username = input.username.trim().to_ascii_lowercase();
    if !state
        .auth
        .login_allowed(client_ip, &format!("reset:{username}"))
    {
        return Err(AppError::too_many("Too many reset attempts"));
    }
    let enabled = match input.kind {
        AccountKind::User => {
            state.config.features.forgotten_user_password_reset
                && state.config.hooks.mailbox_postpassword.is_empty()
        }
        AccountKind::Admin => state.config.features.forgotten_admin_password_reset,
    };
    if !enabled {
        return Err(AppError::forbidden("Password recovery is disabled"));
    }
    let table_key = match input.kind {
        AccountKind::User => crate::db::Table::Mailbox,
        AccountKind::Admin => crate::db::Table::Admin,
    };
    if !state.db.has_column(table_key, "token").await?
        || !state.db.has_column(table_key, "token_validity").await?
    {
        return Err(AppError::conflict(
            "Database schema does not support password recovery",
        ));
    }
    let table = state.db.table(table_key);
    let now = match state.db.dialect() {
        crate::db::Dialect::Sqlite => "datetime('now')",
        _ => "CURRENT_TIMESTAMP",
    };
    let sql=state.db.q(&format!("SELECT token FROM {table} WHERE username=? AND active=? AND token IS NOT NULL AND token<>'' AND token_validity>{now} LIMIT 1"));
    let row = sqlx::query(&sql)
        .bind(&username)
        .bind(true)
        .fetch_optional(state.db.pool())
        .await?
        .ok_or_else(|| AppError::unauthorized("Invalid or expired recovery code"))?;
    if !passwords::verify(
        &state.config,
        &input.token,
        &crate::db::row_string(&row, "token"),
        &username,
    )
    .await
    {
        tracing::warn!(ip = %client_ip, username = ?username, "password recovery failed: wrong code");
        return Err(AppError::unauthorized("Invalid or expired recovery code"));
    }
    let hash = passwords::hash(&state.config, &input.new_password, &username).await?;
    let sql=state.db.q(&format!("UPDATE {table} SET password=?,token='',token_validity='2000-01-01 00:00:00',modified=CURRENT_TIMESTAMP WHERE username=?"));
    sqlx::query(&sql)
        .bind(hash)
        .bind(&username)
        .execute(state.db.pool())
        .await?;
    // Whoever held a session before the reset must sign in again.
    state.auth.revoke_user(input.kind, &username, None);
    if input.kind == AccountKind::User {
        passwords::refresh_mailbox_expiry(&state.config, &state.db, &username).await?;
    }
    state
        .auth
        .clear_attempts(client_ip, &format!("reset:{username}"));
    let domain = username.rsplit_once('@').map(|(_, d)| d).unwrap_or("");
    state
        .db
        .log(
            &state.config,
            &username,
            domain,
            "password_recovery",
            &username,
        )
        .await;
    Ok(Json(serde_json::json!({"ok":true})))
}

fn recovery_sender(config: &crate::config::AppConfig, username: &str) -> String {
    if !config.smtp.admin_email.trim().is_empty() {
        return config.smtp.admin_email.trim().to_owned();
    }
    let domain = username
        .rsplit_once('@')
        .map(|(_, d)| d)
        .filter(|d| !d.is_empty())
        .unwrap_or("localhost");
    format!("postmaster@{domain}")
}
