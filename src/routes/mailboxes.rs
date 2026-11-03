use std::{process::Stdio, sync::Arc};

use axum::{
    Json,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;
use tokio::process::Command;

use crate::{
    db::{Table, row_bool, row_i64, row_opt_bool, row_opt_string, row_string},
    error::{AppError, AppResult},
    hooks, mailer,
    models::{AccountKind, MailboxInput, MailboxSummary},
    passwords, routes,
    state::AppState,
    validation,
};

#[derive(Deserialize)]
pub struct Filter {
    pub domain: Option<String>,
}

pub async fn list(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    Query(filter): Query<Filter>,
) -> AppResult<Json<Vec<MailboxSummary>>> {
    let session = routes::session(&state, &jar)?;
    let mailbox = state.db.table(Table::Mailbox);
    let vacation = state.db.table(Table::Vacation);
    let has_smtp = state.db.has_column(Table::Mailbox, "smtp_active").await?;
    let has_expiry = state
        .db
        .has_column(Table::Mailbox, "password_expiry")
        .await?;
    let has_phone = state.db.has_column(Table::Mailbox, "phone").await?;
    let has_email = state.db.has_column(Table::Mailbox, "email_other").await?;
    let has_created = state.db.has_column(Table::Mailbox, "created").await?;
    let has_modified = state.db.has_column(Table::Mailbox, "modified").await?;
    let active = state.db.flag("m.active", "active");
    let smtp = if has_smtp {
        state.db.flag("m.smtp_active", "smtp_active")
    } else {
        "NULL AS smtp_active".into()
    };
    let expiry = if has_expiry {
        format!(
            "{} AS password_expiry",
            state.db.cast_text("m.password_expiry")
        )
    } else {
        "NULL AS password_expiry".into()
    };
    let phone = if has_phone { "m.phone" } else { "'' AS phone" };
    let email = if has_email {
        "m.email_other"
    } else {
        "'' AS email_other"
    };
    let created = if has_created {
        format!("{} AS created", state.db.cast_text("m.created"))
    } else {
        "NULL AS created".into()
    };
    let modified = if has_modified {
        format!("{} AS modified", state.db.cast_text("m.modified"))
    } else {
        "NULL AS modified".into()
    };
    let vacation_expr = if state.db.has_table(Table::Vacation).await {
        state.db.flag(
            "CASE WHEN v.email IS NULL THEN 0 ELSE v.active END",
            "vacation_active",
        )
    } else {
        "0 AS vacation_active".into()
    };
    let vacation_join = if state.db.has_table(Table::Vacation).await {
        format!("LEFT JOIN {vacation} v ON v.email=m.username")
    } else {
        String::new()
    };
    let mut used_expr = "NULL AS used_quota_bytes".to_string();
    let mut used_join = String::new();
    if state.config.features.used_quotas {
        let qt = if state.config.features.new_quota_table {
            Table::Quota2
        } else {
            Table::Quota
        };
        if state.db.has_table(qt).await {
            let q = state.db.table(qt);
            if matches!(qt, Table::Quota2) {
                used_expr = "q.bytes AS used_quota_bytes".into();
                used_join = format!("LEFT JOIN {q} q ON q.username=m.username");
            } else {
                used_expr = "q.current AS used_quota_bytes".into();
                used_join =
                    format!("LEFT JOIN {q} q ON q.username=m.username AND q.path='quota/storage'");
            }
        }
    }
    let mut sql = format!(
        "SELECT m.username,m.name,m.maildir,m.quota,m.local_part,m.domain,{active},{smtp},{expiry},{phone},{email},{created},{modified},{used_expr},{vacation_expr} FROM {mailbox} m {vacation_join} {used_join} WHERE 1=1"
    );
    let mut binds = Vec::new();
    if session.kind == AccountKind::User {
        sql.push_str(" AND m.username=?");
        binds.push(session.username.clone());
    } else if let Some(raw) = filter.domain {
        let d = validation::domain(&raw)?;
        session.require_domain(&d)?;
        sql.push_str(" AND m.domain=?");
        binds.push(d);
    } else if !session.role.is_global() {
        let ds: Vec<_> = session
            .allowed_domains
            .iter()
            .filter(|d| d.as_str() != "ALL")
            .cloned()
            .collect();
        if ds.is_empty() {
            return Ok(Json(Vec::new()));
        }
        sql.push_str(" AND m.domain IN (");
        sql.push_str(&vec!["?"; ds.len()].join(","));
        sql.push(')');
        binds.extend(ds);
    }
    sql.push_str(" ORDER BY m.username");
    let sql = state.db.q(&sql);
    let mut q = sqlx::query(&sql);
    for b in binds {
        q = q.bind(b);
    }
    let rows = q.fetch_all(state.db.pool()).await?;
    Ok(Json(
        rows.iter()
            .map(|r| MailboxSummary {
                username: row_string(r, "username"),
                name: row_string(r, "name"),
                maildir: row_string(r, "maildir"),
                quota: row_i64(r, "quota"),
                local_part: row_string(r, "local_part"),
                domain: row_string(r, "domain"),
                active: row_bool(r, "active"),
                smtp_active: row_opt_bool(r, "smtp_active"),
                password_expiry: row_opt_string(r, "password_expiry"),
                phone: row_string(r, "phone"),
                email_other: row_string(r, "email_other"),
                used_quota_bytes: crate::db::row_opt_i64(r, "used_quota_bytes"),
                vacation_active: row_bool(r, "vacation_active"),
                created: row_opt_string(r, "created"),
                modified: row_opt_string(r, "modified"),
            })
            .collect(),
    ))
}

pub async fn create(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<MailboxInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers)?;
    session.require_admin()?;
    let domain = validation::resolvable_domain(&state.config, &input.domain).await?;
    session.require_domain(&domain)?;
    let local = if let Some(u) = input.username.as_deref() {
        let e = validation::resolvable_email(&state.config, u).await?;
        let (l, d) = e.rsplit_once('@').unwrap();
        if d != domain {
            return Err(AppError::bad_request(
                "Mailbox domain does not match domain",
            ));
        }
        l.to_string()
    } else {
        validation::local_part(
            input
                .local_part
                .as_deref()
                .ok_or_else(|| AppError::bad_request("local_part or username is required"))?,
        )?
    };
    let username = format!("{local}@{domain}");
    let password = input
        .password
        .as_deref()
        .ok_or_else(|| AppError::bad_request("Password is required"))?;
    enforce_mailbox_limit(&state, &domain).await?;
    let mailbox = state.db.table(Table::Mailbox);
    let alias = state.db.table(Table::Alias);
    let check = state
        .db
        .q(&format!("SELECT 1 FROM {mailbox} WHERE username=? LIMIT 1"));
    if sqlx::query(&check)
        .bind(&username)
        .fetch_optional(state.db.pool())
        .await?
        .is_some()
    {
        return Err(AppError::conflict("Mailbox already exists"));
    }
    let check = state
        .db
        .q(&format!("SELECT 1 FROM {alias} WHERE address=? LIMIT 1"));
    if sqlx::query(&check)
        .bind(&username)
        .fetch_optional(state.db.pool())
        .await?
        .is_some()
    {
        return Err(AppError::conflict(
            "An alias with this address already exists",
        ));
    }
    let quota_mb = mailbox_quota(&state, &domain, input.quota, None).await?;
    let quota = quota_mb.saturating_mul(state.config.defaults.quota_multiplier);
    let maildir = maildir(&state.config, &domain, &local, &username)?;
    let hash = passwords::hash(&state.config, password, &username).await?;
    let has_smtp = state.db.has_column(Table::Mailbox, "smtp_active").await?;
    let has_expiry = state
        .db
        .has_column(Table::Mailbox, "password_expiry")
        .await?;
    let has_phone = state.db.has_column(Table::Mailbox, "phone").await?;
    let has_email = state.db.has_column(Table::Mailbox, "email_other").await?;
    let expiry = if has_expiry {
        password_expiry_days(&state, &domain).await?
    } else {
        0
    };
    if has_email && !input.email_other.trim().is_empty() {
        let _ = validation::email(&input.email_other)?;
    }
    let mut cols = vec![
        "username",
        "password",
        "name",
        "maildir",
        "quota",
        "local_part",
        "domain",
        "created",
        "modified",
        "active",
    ];
    let mut vals = vec![
        "?",
        "?",
        "?",
        "?",
        "?",
        "?",
        "?",
        "CURRENT_TIMESTAMP",
        "CURRENT_TIMESTAMP",
        "?",
    ];
    if has_smtp {
        cols.push("smtp_active");
        vals.push("?");
    }
    if has_phone {
        cols.push("phone");
        vals.push("?");
    }
    if has_email {
        cols.push("email_other");
        vals.push("?");
    }
    if has_expiry {
        cols.push("password_expiry");
        vals.push(if expiry > 0 {
            "CURRENT_TIMESTAMP"
        } else {
            "'9999-12-31 23:59:59'"
        });
    }
    let sql = state.db.q(&format!(
        "INSERT INTO {mailbox} ({}) VALUES ({})",
        cols.join(","),
        vals.join(",")
    ));
    let mut q = sqlx::query(&sql)
        .bind(&username)
        .bind(hash)
        .bind(&input.name)
        .bind(&maildir)
        .bind(quota)
        .bind(&local)
        .bind(&domain)
        .bind(input.active);
    if has_smtp {
        q = q.bind(input.smtp_active.unwrap_or(true));
    }
    if has_phone {
        q = q.bind(&input.phone);
    }
    if has_email {
        q = q.bind(&input.email_other);
    }
    q.execute(state.db.pool()).await?;
    if has_expiry {
        passwords::refresh_mailbox_expiry(&state.config, &state.db, &username).await?;
    }
    let has_desc = state.db.has_column(Table::Alias, "description").await?;
    let sql = if has_desc {
        state.db.q(&format!("INSERT INTO {alias} (address,goto,domain,description,created,modified,active) VALUES (?,?,?,'',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,?)"))
    } else {
        state.db.q(&format!("INSERT INTO {alias} (address,goto,domain,created,modified,active) VALUES (?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,?)"))
    };
    sqlx::query(&sql)
        .bind(&username)
        .bind(&username)
        .bind(&domain)
        .bind(input.active)
        .execute(state.db.pool())
        .await?;
    let quota_text = quota.to_string();
    hooks::run(
        &state.config.hooks.mailbox_postcreation,
        &[
            ("username", &username),
            ("domain", &domain),
            ("maildir", &maildir),
            ("quota", &quota_text),
        ],
        None,
    )
    .await?;
    let subdirs_created = match create_mailbox_subdirs(&state.config, &username).await {
        Ok(value) => value,
        Err(error) => {
            tracing::warn!(%error, %username, "mailbox created but automatic subfolder creation failed");
            false
        }
    };
    if input.send_welcome {
        let subject = "Welcome";
        if let Err(e) = mailer::send_text(
            &state.config,
            &session.username,
            &username,
            subject,
            &state.config.defaults.welcome_text,
        )
        .await
        {
            tracing::warn!(%e,"welcome mail failed after mailbox creation");
        }
    }
    state
        .db
        .log(
            &state.config,
            &session.username,
            &domain,
            "create_mailbox",
            &username,
        )
        .await;
    Ok(Json(
        serde_json::json!({"ok":true,"username":username,"maildir":maildir,"quota_bytes":quota,"subdirs_created":subdirs_created}),
    ))
}

pub async fn update(
    State(state): State<Arc<AppState>>,
    Path(path_user): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<MailboxInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers)?;
    session.require_admin()?;
    let username = validation::email(&path_user)?;
    let (_, domain) = username.rsplit_once('@').unwrap();
    session.require_domain(domain)?;
    if let Some(u) = input.username.as_deref()
        && validation::email(u)? != username
    {
        return Err(AppError::bad_request("Renaming mailboxes is not supported"));
    }
    let mailbox = state.db.table(Table::Mailbox);
    let exists = state
        .db
        .q(&format!("SELECT 1 FROM {mailbox} WHERE username=? LIMIT 1"));
    if sqlx::query(&exists)
        .bind(&username)
        .fetch_optional(state.db.pool())
        .await?
        .is_none()
    {
        return Err(AppError::not_found("Mailbox not found"));
    }
    let quota_mb = mailbox_quota(&state, domain, input.quota, Some(&username)).await?;
    let quota = quota_mb.saturating_mul(state.config.defaults.quota_multiplier);
    let has_smtp = state.db.has_column(Table::Mailbox, "smtp_active").await?;
    let has_phone = state.db.has_column(Table::Mailbox, "phone").await?;
    let has_email = state.db.has_column(Table::Mailbox, "email_other").await?;
    if has_email && !input.email_other.trim().is_empty() {
        let _ = validation::email(&input.email_other)?;
    }
    let mut sets = vec![
        "name=?",
        "quota=?",
        "active=?",
        "modified=CURRENT_TIMESTAMP",
    ];
    let new_hash = if let Some(p) = input.password.as_deref() {
        Some(passwords::hash(&state.config, p, &username).await?)
    } else {
        None
    };
    let password_changed = new_hash.is_some();
    if has_smtp {
        sets.push("smtp_active=?");
    }
    if has_phone {
        sets.push("phone=?");
    }
    if has_email {
        sets.push("email_other=?");
    }
    if new_hash.is_some() {
        sets.push("password=?");
    }
    let sql = state.db.q(&format!(
        "UPDATE {mailbox} SET {} WHERE username=?",
        sets.join(",")
    ));
    let mut q = sqlx::query(&sql)
        .bind(&input.name)
        .bind(quota)
        .bind(input.active);
    if has_smtp {
        q = q.bind(input.smtp_active.unwrap_or(true));
    }
    if has_phone {
        q = q.bind(&input.phone);
    }
    if has_email {
        q = q.bind(&input.email_other);
    }
    if let Some(hash) = new_hash {
        q = q.bind(hash);
    }
    q.bind(&username).execute(state.db.pool()).await?;
    if password_changed {
        passwords::refresh_mailbox_expiry(&state.config, &state.db, &username).await?;
    }
    let alias = state.db.table(Table::Alias);
    let sql = state.db.q(&format!(
        "UPDATE {alias} SET active=?,modified=CURRENT_TIMESTAMP WHERE address=? AND goto=?"
    ));
    sqlx::query(&sql)
        .bind(input.active)
        .bind(&username)
        .bind(&username)
        .execute(state.db.pool())
        .await?;
    let local = username.split('@').next().unwrap_or("");
    let md = maildir(&state.config, domain, local, &username)?;
    let quota_text = quota.to_string();
    hooks::run(
        &state.config.hooks.mailbox_postedit,
        &[
            ("username", &username),
            ("domain", domain),
            ("maildir", &md),
            ("quota", &quota_text),
        ],
        None,
    )
    .await?;
    state
        .db
        .log(
            &state.config,
            &session.username,
            domain,
            "edit_mailbox",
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
    let session = routes::mutation_session(&state, &jar, &headers)?;
    session.require_admin()?;
    let username = validation::email(&path_user)?;
    let (_, domain) = username.rsplit_once('@').unwrap();
    session.require_domain(domain)?;
    let mailbox = state.db.table(Table::Mailbox);
    let sql = state
        .db
        .q(&format!("SELECT maildir FROM {mailbox} WHERE username=?"));
    let row = sqlx::query(&sql)
        .bind(&username)
        .fetch_optional(state.db.pool())
        .await?
        .ok_or_else(|| AppError::not_found("Mailbox not found"))?;
    let maildir = row_string(&row, "maildir");
    for (table, col) in [
        (Table::Fetchmail, "mailbox"),
        (Table::Vacation, "email"),
        (Table::Quota, "username"),
        (Table::Quota2, "username"),
        (Table::MailboxAppPassword, "username"),
        (Table::TotpException, "username"),
    ] {
        if state.db.has_table(table).await {
            let t = state.db.table(table);
            let sql = state.db.q(&format!("DELETE FROM {t} WHERE {col}=?"));
            let _ = sqlx::query(&sql)
                .bind(&username)
                .execute(state.db.pool())
                .await;
        }
    }
    if state.db.has_table(Table::VacationNotification).await {
        let t = state.db.table(Table::VacationNotification);
        let sql = state.db.q(&format!(
            "DELETE FROM {t} WHERE on_vacation=? OR notified=?"
        ));
        let _ = sqlx::query(&sql)
            .bind(&username)
            .bind(&username)
            .execute(state.db.pool())
            .await;
    }
    let alias = state.db.table(Table::Alias);
    let sql = state.db.q(&format!("DELETE FROM {alias} WHERE address=?"));
    sqlx::query(&sql)
        .bind(&username)
        .execute(state.db.pool())
        .await?;
    let sql = state
        .db
        .q(&format!("DELETE FROM {mailbox} WHERE username=?"));
    sqlx::query(&sql)
        .bind(&username)
        .execute(state.db.pool())
        .await?;
    hooks::run(
        &state.config.hooks.mailbox_postdeletion,
        &[
            ("username", &username),
            ("domain", domain),
            ("maildir", &maildir),
        ],
        None,
    )
    .await?;
    state
        .db
        .log(
            &state.config,
            &session.username,
            domain,
            "delete_mailbox",
            &username,
        )
        .await;
    Ok(Json(serde_json::json!({"ok":true})))
}

fn maildir(
    config: &crate::config::AppConfig,
    domain: &str,
    local: &str,
    username: &str,
) -> AppResult<String> {
    let mut value = if !config.defaults.maildir_template.trim().is_empty() {
        config
            .defaults
            .maildir_template
            .replace("{domain}", domain)
            .replace("{local_part}", local)
            .replace("{username}", username)
    } else if config.defaults.domain_path {
        if config.defaults.domain_in_mailbox {
            format!("{domain}/{username}/")
        } else {
            format!("{domain}/{local}/")
        }
    } else {
        format!("{username}/")
    };
    value = value.trim().to_string();
    if value.is_empty() || value.starts_with('/') || value.contains("..") || value.contains('\0') {
        return Err(AppError::config("generated maildir path is unsafe"));
    }
    if !value.ends_with('/') {
        value.push('/');
    }
    Ok(value)
}

async fn create_mailbox_subdirs(
    config: &crate::config::AppConfig,
    username: &str,
) -> AppResult<bool> {
    if config.defaults.create_mailbox_subdirs.is_empty() {
        return Ok(false);
    }
    let program = config
        .password
        .doveadm
        .split_whitespace()
        .next()
        .ok_or_else(|| AppError::config("password.doveadm is empty"))?;
    for subdir in &config.defaults.create_mailbox_subdirs {
        let mailbox = format!(
            "{}{}",
            config.defaults.create_mailbox_subdirs_prefix,
            subdir.trim()
        );
        let output = Command::new(program)
            .args(["mailbox", "create", "-u", username, "-s", &mailbox])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await?;
        if !output.status.success() {
            return Err(AppError::config(format!(
                "doveadm mailbox create failed for {mailbox}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
    }
    Ok(true)
}
async fn enforce_mailbox_limit(state: &AppState, domain: &str) -> AppResult<()> {
    let d = state.db.table(Table::Domain);
    let m = state.db.table(Table::Mailbox);
    let sql = state
        .db
        .q(&format!("SELECT mailboxes FROM {d} WHERE domain=?"));
    let row = sqlx::query(&sql)
        .bind(domain)
        .fetch_optional(state.db.pool())
        .await?
        .ok_or_else(|| AppError::not_found("Domain not found"))?;
    let limit = row_i64(&row, "mailboxes");
    if limit < 0 {
        return Err(AppError::forbidden(
            "Mailboxes are disabled for this domain",
        ));
    }
    if limit == 0 {
        return Ok(());
    }
    let sql = state
        .db
        .q(&format!("SELECT COUNT(*) AS n FROM {m} WHERE domain=?"));
    let row = sqlx::query(&sql)
        .bind(domain)
        .fetch_one(state.db.pool())
        .await?;
    if row_i64(&row, "n") >= limit {
        return Err(AppError::conflict("Domain mailbox limit reached"));
    }
    Ok(())
}
async fn mailbox_quota(
    state: &AppState,
    domain: &str,
    requested: Option<i64>,
    exclude: Option<&str>,
) -> AppResult<i64> {
    if !state.config.features.quota {
        return Ok(0);
    }
    let d = state.db.table(Table::Domain);
    let sql = state
        .db
        .q(&format!("SELECT maxquota,quota FROM {d} WHERE domain=?"));
    let row = sqlx::query(&sql)
        .bind(domain)
        .fetch_optional(state.db.pool())
        .await?
        .ok_or_else(|| AppError::not_found("Domain not found"))?;
    let max = row_i64(&row, "maxquota");
    let q = requested.unwrap_or(max.max(0));
    if q < 0 {
        return Err(AppError::bad_request("Quota cannot be negative"));
    }
    if max > 0 && q > max {
        return Err(AppError::bad_request(
            "Mailbox quota exceeds domain maxquota",
        ));
    }
    if state.config.features.domain_quota {
        let domain_limit = row_i64(&row, "quota");
        if domain_limit > 0 {
            let m = state.db.table(Table::Mailbox);
            let (sql, bind_exclude) = if exclude.is_some() {
                (state.db.q(&format!("SELECT COALESCE(SUM(quota),0) AS total FROM {m} WHERE domain=? AND username<>?")),true)
            } else {
                (
                    state.db.q(&format!(
                        "SELECT COALESCE(SUM(quota),0) AS total FROM {m} WHERE domain=?"
                    )),
                    false,
                )
            };
            let mut query = sqlx::query(&sql).bind(domain);
            if bind_exclude {
                query = query.bind(exclude.unwrap());
            }
            let r = query.fetch_one(state.db.pool()).await?;
            let current = row_i64(&r, "total") / state.config.defaults.quota_multiplier.max(1);
            if current.saturating_add(q) > domain_limit {
                return Err(AppError::bad_request("Domain quota would be exceeded"));
            }
        }
    }
    Ok(q)
}
async fn password_expiry_days(state: &AppState, domain: &str) -> AppResult<i64> {
    if !state.config.features.password_expiration {
        return Ok(0);
    }
    let d = state.db.table(Table::Domain);
    let sql = state
        .db
        .q(&format!("SELECT password_expiry FROM {d} WHERE domain=?"));
    let row = sqlx::query(&sql)
        .bind(domain)
        .fetch_optional(state.db.pool())
        .await?;
    Ok(row
        .as_ref()
        .map(|r| row_i64(r, "password_expiry"))
        .unwrap_or(0))
}
