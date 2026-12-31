use crate::{
    auth,
    db::{Table, row_i64, row_opt_string, row_string},
    error::{AppError, AppResult},
    hooks,
    models::{
        AccountKind, AppPasswordInput, AppPasswordSummary, PasswordChangeInput, TotpExceptionInput,
        TotpExceptionSummary,
    },
    net::ClientIp,
    passwords, routes,
    state::AppState,
};
use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use axum_extra::extract::cookie::CookieJar;
use data_encoding::BASE32_NOPAD;
use rand::RngCore;
use serde::Deserialize;
use std::sync::Arc;

#[derive(Deserialize)]
pub struct TotpConfirm {
    pub secret: String,
    pub code: String,
    pub current_password: String,
}
#[derive(Deserialize)]
pub struct TotpDisable {
    pub current_password: String,
}

pub async fn change_password(
    State(state): State<Arc<AppState>>,
    ClientIp(client_ip): ClientIp,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<PasswordChangeInput>,
) -> AppResult<Json<serde_json::Value>> {
    let s = routes::mutation_session(&state, &jar, &headers).await?;
    let attempt_key = format!("pwchange:{}", s.username);
    if !state.auth.login_allowed(client_ip, &attempt_key) {
        return Err(AppError::too_many("Too many password change attempts"));
    }
    if input.new_password == input.current_password {
        return Err(AppError::bad_request(
            "The new password must differ from the current password",
        ));
    }
    let (table, col) = account_table(&s);
    let t = state.db.table(table);
    let q = state
        .db
        .q(&format!("SELECT password FROM {t} WHERE {col}=?"));
    let r = sqlx::query(&q)
        .bind(&s.username)
        .fetch_optional(state.db.pool())
        .await?
        .ok_or_else(|| AppError::not_found("Account not found"))?;
    if !passwords::verify(
        &state.config,
        &input.current_password,
        &row_string(&r, "password"),
        &s.username,
    )
    .await
    {
        return Err(AppError::forbidden("Current password is incorrect"));
    }
    let hash = passwords::hash(&state.config, &input.new_password, &s.username).await?;
    let q = state.db.q(&format!(
        "UPDATE {t} SET password=?,modified=CURRENT_TIMESTAMP WHERE {col}=?"
    ));
    sqlx::query(&q)
        .bind(hash)
        .bind(&s.username)
        .execute(state.db.pool())
        .await?;
    state.auth.clear_attempts(client_ip, &attempt_key);
    // Sign out every other session of this account.
    state.auth.revoke_user(
        s.kind,
        &s.username,
        jar.get("pa_session").map(|c| c.value()),
    );
    if s.kind == AccountKind::User {
        passwords::refresh_mailbox_expiry(&state.config, &state.db, &s.username).await?;
    }
    let domain = s.username.rsplit_once('@').map(|(_, d)| d).unwrap_or("");
    if s.kind == AccountKind::User {
        let hook_stdin = format!("{}\0{}\0", input.current_password, input.new_password);
        hooks::run(
            &state.config.hooks.mailbox_postpassword,
            &[("username", &s.username), ("domain", domain)],
            Some(hook_stdin.as_bytes()),
        )
        .await?;
        if let Some(cookie) = jar.get("pa_session") {
            state
                .auth
                .update_mail_password(cookie.value(), input.new_password.clone());
        }
    }
    state
        .db
        .log(
            &state.config,
            &s.username,
            domain,
            "edit_password",
            &s.username,
        )
        .await;
    Ok(Json(serde_json::json!({"ok":true})))
}

pub async fn totp_setup(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let s = routes::mutation_session(&state, &jar, &headers).await?;
    if !state.config.features.totp {
        return Err(AppError::forbidden("TOTP is disabled"));
    }
    let (table, _) = account_table(&s);
    if !state.db.has_column(table, "totp_secret").await? {
        return Err(AppError::conflict("Database schema has no TOTP field"));
    }
    let mut bytes = [0u8; 20];
    rand::rng().fill_bytes(&mut bytes);
    let secret = BASE32_NOPAD.encode(&bytes);
    let label = urlencoding::encode(&s.username);
    let issuer = urlencoding::encode("PostfixAdmin-RS");
    let uri = format!(
        "otpauth://totp/{issuer}:{label}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits=6&period=30"
    );
    Ok(Json(serde_json::json!({"secret":secret,"otpauth_uri":uri})))
}

pub async fn totp_confirm(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<TotpConfirm>,
) -> AppResult<Json<serde_json::Value>> {
    let s = routes::mutation_session(&state, &jar, &headers).await?;
    if !state.config.features.totp {
        return Err(AppError::forbidden("TOTP is disabled"));
    }
    verify_current(&state, &s, &input.current_password).await?;
    if !auth::verify_totp(&input.secret, &input.code) {
        return Err(AppError::bad_request("Invalid TOTP code"));
    }
    let (table, col) = account_table(&s);
    let t = state.db.table(table);
    if !state.db.has_column(table, "totp_secret").await? {
        return Err(AppError::conflict("Database schema has no TOTP field"));
    }
    let q = state.db.q(&format!(
        "UPDATE {t} SET totp_secret=?,modified=CURRENT_TIMESTAMP WHERE {col}=?"
    ));
    sqlx::query(&q)
        .bind(input.secret.trim().to_ascii_uppercase())
        .bind(&s.username)
        .execute(state.db.pool())
        .await?;
    let d = s.username.rsplit_once('@').map(|(_, d)| d).unwrap_or("");
    log(&state, &s, "enable_totp", &s.username).await;
    hooks::run(
        &state.config.hooks.mailbox_post_totp_change,
        &[("username", &s.username), ("domain", d)],
        None,
    )
    .await?;
    Ok(Json(serde_json::json!({"ok":true})))
}

pub async fn totp_disable(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<TotpDisable>,
) -> AppResult<Json<serde_json::Value>> {
    let s = routes::mutation_session(&state, &jar, &headers).await?;
    verify_current(&state, &s, &input.current_password).await?;
    let (table, col) = account_table(&s);
    let t = state.db.table(table);
    if state.db.has_column(table, "totp_secret").await? {
        let q = state.db.q(&format!(
            "UPDATE {t} SET totp_secret=NULL,modified=CURRENT_TIMESTAMP WHERE {col}=?"
        ));
        sqlx::query(&q)
            .bind(&s.username)
            .execute(state.db.pool())
            .await?;
    }
    log(&state, &s, "disable_totp", &s.username).await;
    Ok(Json(serde_json::json!({"ok":true})))
}

pub async fn list_exceptions(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
) -> AppResult<Json<Vec<TotpExceptionSummary>>> {
    let s = routes::session(&state, &jar).await?;
    if !state.config.features.totp || !state.db.has_table(Table::TotpException).await {
        return Ok(Json(Vec::new()));
    }
    let t = state.db.table(Table::TotpException);
    let rows = if s.role.is_global() {
        sqlx::query(&format!(
            "SELECT id,ip,username,description FROM {t} ORDER BY id"
        ))
        .fetch_all(state.db.pool())
        .await?
    } else {
        let q=state.db.q(&format!("SELECT id,ip,username,description FROM {t} WHERE username=? OR username IS NULL ORDER BY id"));
        sqlx::query(&q)
            .bind(&s.username)
            .fetch_all(state.db.pool())
            .await?
    };
    Ok(Json(
        rows.iter()
            .map(|r| TotpExceptionSummary {
                id: row_i64(r, "id"),
                ip: row_string(r, "ip"),
                username: row_opt_string(r, "username"),
                description: row_string(r, "description"),
            })
            .collect(),
    ))
}

pub async fn add_exception(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<TotpExceptionInput>,
) -> AppResult<Json<serde_json::Value>> {
    let s = routes::mutation_session(&state, &jar, &headers).await?;
    if !state.config.features.totp {
        return Err(AppError::forbidden("TOTP is disabled"));
    }
    let ip: std::net::IpAddr = input
        .ip
        .parse()
        .map_err(|_| AppError::bad_request("Invalid IP address"))?;
    verify_current(&state, &s, input.current_password.as_deref().unwrap_or("")).await?;
    let username = if s.role.is_global() {
        input.username.as_deref().unwrap_or(&s.username).to_string()
    } else {
        s.username.clone()
    };
    let t = state.db.table(Table::TotpException);
    let q = state.db.q(&format!(
        "INSERT INTO {t} (ip,username,description) VALUES (?,?,?)"
    ));
    sqlx::query(&q)
        .bind(ip.to_string())
        .bind(&username)
        .bind(&input.description)
        .execute(state.db.pool())
        .await?;
    let ip_text = ip.to_string();
    log(
        &state,
        &s,
        "create_totp_exception",
        &format!("{username}: {ip}"),
    )
    .await;
    hooks::run(
        &state.config.hooks.mailbox_post_totp_exception_add,
        &[("username", &username), ("ip", &ip_text)],
        None,
    )
    .await?;
    Ok(Json(serde_json::json!({"ok":true})))
}

pub async fn remove_exception(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let s = routes::mutation_session(&state, &jar, &headers).await?;
    let t = state.db.table(Table::TotpException);
    let get = state
        .db
        .q(&format!("SELECT username,ip FROM {t} WHERE id=?"));
    let r = sqlx::query(&get)
        .bind(id)
        .fetch_optional(state.db.pool())
        .await?
        .ok_or_else(|| AppError::not_found("TOTP exception not found"))?;
    let owner = row_opt_string(&r, "username");
    if !s.role.is_global() && owner.as_deref() != Some(&s.username) {
        return Err(AppError::forbidden(
            "TOTP exception is outside this account",
        ));
    }
    let q = state.db.q(&format!("DELETE FROM {t} WHERE id=?"));
    sqlx::query(&q).bind(id).execute(state.db.pool()).await?;
    let ip_text = row_string(&r, "ip");
    log(
        &state,
        &s,
        "delete_totp_exception",
        &format!(
            "{}: {}",
            owner.as_deref().unwrap_or(""),
            row_string(&r, "ip")
        ),
    )
    .await;
    hooks::run(
        &state.config.hooks.mailbox_post_totp_exception_delete,
        &[
            ("username", owner.as_deref().unwrap_or("")),
            ("ip", &ip_text),
        ],
        None,
    )
    .await?;
    Ok(Json(serde_json::json!({"ok":true})))
}

pub async fn list_app_passwords(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
) -> AppResult<Json<Vec<AppPasswordSummary>>> {
    let s = routes::session(&state, &jar).await?;
    if !state.config.features.app_passwords || !state.db.has_table(Table::MailboxAppPassword).await
    {
        return Ok(Json(Vec::new()));
    }
    let t = state.db.table(Table::MailboxAppPassword);
    let rows = if s.role.is_global() {
        sqlx::query(&format!(
            "SELECT id,username,description FROM {t} ORDER BY username,id"
        ))
        .fetch_all(state.db.pool())
        .await?
    } else {
        let q = state.db.q(&format!(
            "SELECT id,username,description FROM {t} WHERE username=? ORDER BY id"
        ));
        sqlx::query(&q)
            .bind(&s.username)
            .fetch_all(state.db.pool())
            .await?
    };
    Ok(Json(
        rows.iter()
            .map(|r| AppPasswordSummary {
                id: row_i64(r, "id"),
                username: row_string(r, "username"),
                description: row_string(r, "description"),
            })
            .collect(),
    ))
}

pub async fn add_app_password(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<AppPasswordInput>,
) -> AppResult<Json<serde_json::Value>> {
    let s = routes::mutation_session(&state, &jar, &headers).await?;
    if s.kind != AccountKind::User {
        return Err(AppError::forbidden(
            "Application passwords are created by mailbox users",
        ));
    }
    if !state.config.features.app_passwords {
        return Err(AppError::forbidden("Application passwords are disabled"));
    }
    if input.description.trim().is_empty() {
        return Err(AppError::bad_request("Description is required"));
    }
    verify_current(&state, &s, &input.current_password).await?;
    let hash = passwords::hash(&state.config, &input.password, &s.username).await?;
    let t = state.db.table(Table::MailboxAppPassword);
    let q = state.db.q(&format!(
        "INSERT INTO {t} (username,description,password_hash) VALUES (?,?,?)"
    ));
    sqlx::query(&q)
        .bind(&s.username)
        .bind(&input.description)
        .bind(&hash)
        .execute(state.db.pool())
        .await?;
    log(&state, &s, "create_app_password", &input.description).await;
    hooks::run(
        &state.config.hooks.mailbox_post_app_password,
        &[
            ("username", &s.username),
            ("description", &input.description),
        ],
        Some(hash.as_bytes()),
    )
    .await?;
    Ok(Json(serde_json::json!({"ok":true})))
}

pub async fn remove_app_password(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let s = routes::mutation_session(&state, &jar, &headers).await?;
    let t = state.db.table(Table::MailboxAppPassword);
    let q = if s.role.is_global() {
        state.db.q(&format!("DELETE FROM {t} WHERE id=?"))
    } else {
        state
            .db
            .q(&format!("DELETE FROM {t} WHERE id=? AND username=?"))
    };
    let mut x = sqlx::query(&q).bind(id);
    if !s.role.is_global() {
        x = x.bind(&s.username);
    }
    if x.execute(state.db.pool()).await?.rows_affected() != 1 {
        return Err(AppError::not_found("Application password not found"));
    }
    log(&state, &s, "delete_app_password", &id.to_string()).await;
    Ok(Json(serde_json::json!({"ok":true})))
}

fn account_table(s: &crate::auth::Session) -> (Table, &'static str) {
    match s.kind {
        AccountKind::Admin => (Table::Admin, "username"),
        AccountKind::User => (Table::Mailbox, "username"),
    }
}
async fn log(state: &AppState, s: &auth::Session, action: &str, data: &str) {
    let domain = s.username.rsplit_once('@').map_or("", |(_, d)| d);
    state
        .db
        .log(&state.config, &s.username, domain, action, data)
        .await;
}
async fn verify_current(state: &AppState, s: &crate::auth::Session, p: &str) -> AppResult<()> {
    let (t, c) = account_table(s);
    let table = state.db.table(t);
    let q = state
        .db
        .q(&format!("SELECT password FROM {table} WHERE {c}=?"));
    let r = sqlx::query(&q)
        .bind(&s.username)
        .fetch_optional(state.db.pool())
        .await?
        .ok_or_else(|| AppError::not_found("Account not found"))?;
    let key = format!("verify:{:?}:{}", s.kind, s.username);
    let any_client = std::net::IpAddr::from([0, 0, 0, 0]);
    if !state.auth.login_allowed(any_client, &key) {
        return Err(AppError::too_many("Too many password attempts"));
    }
    if passwords::verify(&state.config, p, &row_string(&r, "password"), &s.username).await {
        state.auth.clear_attempts(any_client, &key);
        Ok(())
    } else {
        Err(AppError::forbidden("Current password is incorrect"))
    }
}
