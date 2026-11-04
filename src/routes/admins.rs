use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use axum_extra::extract::cookie::CookieJar;

use crate::{
    db::{Table, row_bool, row_string},
    error::{AppError, AppResult},
    models::{AdminInput, AdminSummary},
    passwords, routes,
    state::AppState,
    validation,
};

pub async fn list(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
) -> AppResult<Json<Vec<AdminSummary>>> {
    let session = routes::session(&state, &jar).await?;
    session.require_global()?;
    let admin = state.db.table(Table::Admin);
    let da = state.db.table(Table::DomainAdmins);
    let phone = if state.db.has_column(Table::Admin, "phone").await? {
        "phone"
    } else {
        "'' AS phone"
    };
    let email_other = if state.db.has_column(Table::Admin, "email_other").await? {
        "email_other"
    } else {
        "'' AS email_other"
    };
    let totp = if state.db.has_column(Table::Admin, "totp_secret").await? {
        "totp_secret"
    } else {
        "NULL AS totp_secret"
    };
    let superadmin = state.db.flag("superadmin", "superadmin");
    let active = state.db.flag("active", "active");
    let sql = format!(
        "SELECT username,{superadmin},{active},{phone},{email_other},{totp} FROM {admin} ORDER BY username"
    );
    let rows = sqlx::query(&sql).fetch_all(state.db.pool()).await?;
    let mut result = Vec::with_capacity(rows.len());
    for row in rows {
        let username = row_string(&row, "username");
        let q = state.db.q(&format!(
            "SELECT domain FROM {da} WHERE username=? AND active=? ORDER BY domain"
        ));
        let domains = sqlx::query(&q)
            .bind(&username)
            .bind(true)
            .fetch_all(state.db.pool())
            .await?
            .iter()
            .map(|r| row_string(r, "domain"))
            .collect::<Vec<_>>();
        let has_all = domains.iter().any(|d| d == "ALL");
        let domains = domains.into_iter().filter(|d| d != "ALL").collect();
        result.push(AdminSummary {
            username,
            superadmin: row_bool(&row, "superadmin") || has_all,
            active: row_bool(&row, "active"),
            phone: row_string(&row, "phone"),
            email_other: row_string(&row, "email_other"),
            domains,
            totp_enabled: !row_string(&row, "totp_secret").is_empty(),
        });
    }
    Ok(Json(result))
}

pub async fn create(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(mut input): Json<AdminInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    session.require_global()?;
    input.username = validation::resolvable_email(&state.config, &input.username).await?;
    let password = input
        .password
        .as_deref()
        .ok_or_else(|| AppError::bad_request("Password is required"))?;
    let hash = passwords::hash(&state.config, password, &input.username).await?;
    let admin = state.db.table(Table::Admin);
    let check = state
        .db
        .q(&format!("SELECT 1 FROM {admin} WHERE username=? LIMIT 1"));
    if sqlx::query(&check)
        .bind(&input.username)
        .fetch_optional(state.db.pool())
        .await?
        .is_some()
    {
        return Err(AppError::conflict("Administrator already exists"));
    }
    validate_domains(&state, &input.domains, input.superadmin).await?;
    let has_phone = state.db.has_column(Table::Admin, "phone").await?;
    let has_other = state.db.has_column(Table::Admin, "email_other").await?;
    let mut cols = vec![
        "username",
        "password",
        "superadmin",
        "created",
        "modified",
        "active",
    ];
    let mut vals = vec!["?", "?", "?", "CURRENT_TIMESTAMP", "CURRENT_TIMESTAMP", "?"];
    if has_phone {
        cols.insert(3, "phone");
        vals.insert(3, "?");
    }
    if has_other {
        let pos = if has_phone { 4 } else { 3 };
        cols.insert(pos, "email_other");
        vals.insert(pos, "?");
    }
    let sql = state.db.q(&format!(
        "INSERT INTO {admin} ({}) VALUES ({})",
        cols.join(","),
        vals.join(",")
    ));
    let mut q = sqlx::query(&sql)
        .bind(&input.username)
        .bind(hash)
        .bind(input.superadmin);
    if has_phone {
        q = q.bind(&input.phone);
    }
    if has_other {
        q = q.bind(&input.email_other);
    }
    q.bind(input.active).execute(state.db.pool()).await?;
    sync_domains(&state, &input.username, &input.domains, input.superadmin).await?;
    state
        .db
        .log(
            &state.config,
            &session.username,
            "",
            "create_admin",
            &input.username,
        )
        .await;
    Ok(Json(
        serde_json::json!({"ok":true,"username":input.username}),
    ))
}

pub async fn update(
    State(state): State<Arc<AppState>>,
    Path(path_user): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(mut input): Json<AdminInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    session.require_global()?;
    let username = validation::email(&path_user)?;
    input.username = validation::email(&input.username)?;
    if input.username != username {
        return Err(AppError::bad_request(
            "Renaming administrators is not supported",
        ));
    }
    validate_domains(&state, &input.domains, input.superadmin).await?;
    if username.eq_ignore_ascii_case(&session.username) && (!input.active || !input.superadmin) {
        return Err(AppError::conflict(
            "You cannot deactivate yourself or remove your own global administrator role",
        ));
    }
    let admin = state.db.table(Table::Admin);
    let exists = state
        .db
        .q(&format!("SELECT 1 FROM {admin} WHERE username=? LIMIT 1"));
    if sqlx::query(&exists)
        .bind(&username)
        .fetch_optional(state.db.pool())
        .await?
        .is_none()
    {
        return Err(AppError::not_found("Administrator not found"));
    }
    let has_phone = state.db.has_column(Table::Admin, "phone").await?;
    let has_other = state.db.has_column(Table::Admin, "email_other").await?;
    let password_changed = input.password.as_deref().is_some_and(|p| !p.is_empty());
    let new_hash = if let Some(password) = input.password.as_deref().filter(|p| !p.is_empty()) {
        Some(passwords::hash(&state.config, password, &username).await?)
    } else {
        None
    };
    let mut sets = vec![
        "superadmin=?".to_string(),
        "active=?".to_string(),
        "modified=CURRENT_TIMESTAMP".to_string(),
    ];
    if has_phone {
        sets.push("phone=?".into());
    }
    if has_other {
        sets.push("email_other=?".into());
    }
    if new_hash.is_some() {
        sets.push("password=?".into());
    }
    let sql = state.db.q(&format!(
        "UPDATE {admin} SET {} WHERE username=?",
        sets.join(",")
    ));
    let mut q = sqlx::query(&sql).bind(input.superadmin).bind(input.active);
    if has_phone {
        q = q.bind(&input.phone);
    }
    if has_other {
        q = q.bind(&input.email_other);
    }
    if let Some(hash) = new_hash {
        q = q.bind(hash);
    }
    q.bind(&username).execute(state.db.pool()).await?;
    sync_domains(&state, &username, &input.domains, input.superadmin).await?;
    if password_changed || !input.active {
        state
            .auth
            .revoke_user(crate::models::AccountKind::Admin, &username, None);
    }
    state
        .db
        .log(
            &state.config,
            &session.username,
            "",
            "edit_admin",
            &username,
        )
        .await;
    Ok(Json(serde_json::json!({"ok":true})))
}

pub async fn remove(
    State(state): State<Arc<AppState>>,
    Path(path_user): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    session.require_global()?;
    let username = validation::email(&path_user)?;
    if username.eq_ignore_ascii_case(&session.username) {
        return Err(AppError::conflict(
            "You cannot delete the currently logged-in administrator",
        ));
    }
    let da = state.db.table(Table::DomainAdmins);
    let admin = state.db.table(Table::Admin);
    let sql = state.db.q(&format!("DELETE FROM {da} WHERE username=?"));
    sqlx::query(&sql)
        .bind(&username)
        .execute(state.db.pool())
        .await?;
    let sql = state.db.q(&format!("DELETE FROM {admin} WHERE username=?"));
    if sqlx::query(&sql)
        .bind(&username)
        .execute(state.db.pool())
        .await?
        .rows_affected()
        != 1
    {
        return Err(AppError::not_found("Administrator not found"));
    }
    if state.db.has_table(Table::AdminPreferences).await {
        let prefs = state.db.table(Table::AdminPreferences);
        let sql = state.db.q(&format!("DELETE FROM {prefs} WHERE username=?"));
        sqlx::query(&sql)
            .bind(&username)
            .execute(state.db.pool())
            .await?;
    }
    state
        .auth
        .revoke_user(crate::models::AccountKind::Admin, &username, None);
    state
        .db
        .log(
            &state.config,
            &session.username,
            "",
            "delete_admin",
            &username,
        )
        .await;
    Ok(Json(serde_json::json!({"ok":true})))
}

async fn validate_domains(
    state: &AppState,
    domains: &[String],
    _superadmin: bool,
) -> AppResult<()> {
    let table = state.db.table(Table::Domain);
    for raw in domains {
        if raw.eq_ignore_ascii_case("ALL") {
            continue;
        }
        let domain = validation::domain(raw)?;
        let sql = state
            .db
            .q(&format!("SELECT 1 FROM {table} WHERE domain=? LIMIT 1"));
        if sqlx::query(&sql)
            .bind(domain)
            .fetch_optional(state.db.pool())
            .await?
            .is_none()
        {
            return Err(AppError::bad_request(format!("Unknown domain: {raw}")));
        }
    }
    Ok(())
}

async fn sync_domains(
    state: &AppState,
    username: &str,
    domains: &[String],
    superadmin: bool,
) -> AppResult<()> {
    let table = state.db.table(Table::DomainAdmins);
    let sql = state.db.q(&format!("DELETE FROM {table} WHERE username=?"));
    let mut tx = state.db.pool().begin().await?;
    sqlx::query(&sql).bind(username).execute(&mut *tx).await?;
    let mut assigned: Vec<String> = domains
        .iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty() && d != "all")
        .collect();
    assigned.sort();
    assigned.dedup();
    if superadmin {
        assigned.push("ALL".into());
    }
    for domain in assigned {
        let sql = state.db.q(&format!(
            "INSERT INTO {table} (username,domain,created,active) VALUES (?,?,CURRENT_TIMESTAMP,?)"
        ));
        sqlx::query(&sql)
            .bind(username)
            .bind(domain)
            .bind(true)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

#[derive(serde::Deserialize)]
pub struct ActiveInput {
    pub active: bool,
}

/// `editactive.php?table=admin`
pub async fn set_active(
    State(state): State<Arc<AppState>>,
    Path(path_user): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<ActiveInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    session.require_global()?;
    let username = validation::email(&path_user)?;
    if username.eq_ignore_ascii_case(&session.username) && !input.active {
        return Err(AppError::conflict("You cannot deactivate yourself"));
    }
    let admin = state.db.table(Table::Admin);
    let sql = state.db.q(&format!(
        "UPDATE {admin} SET active=?,modified=CURRENT_TIMESTAMP WHERE username=?"
    ));
    if sqlx::query(&sql)
        .bind(input.active)
        .bind(&username)
        .execute(state.db.pool())
        .await?
        .rows_affected()
        == 0
    {
        return Err(AppError::not_found("Administrator not found"));
    }
    if !input.active {
        state
            .auth
            .revoke_user(crate::models::AccountKind::Admin, &username, None);
    }
    state
        .db
        .log(
            &state.config,
            &session.username,
            "",
            "edit_admin",
            &username,
        )
        .await;
    Ok(Json(serde_json::json!({"ok":true})))
}
