//! Mailboxes – port of PostfixAdmin's `MailboxHandler`.

use std::{process::Stdio, sync::Arc};

use axum::{
    Json,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use axum_extra::extract::cookie::CookieJar;
use serde::{Deserialize, Serialize};
use tokio::process::Command;

use crate::{
    auth::Session,
    db::{
        Table, like_pattern, row_bool, row_i64, row_opt_bool, row_opt_i64, row_opt_string,
        row_string,
    },
    error::{AppError, AppResult},
    hooks,
    limits::{self, DomainProps},
    mailer,
    models::{AccountKind, ListQuery, MailboxInput, MailboxSummary, Page},
    passwords, routes,
    routes::aliases,
    state::AppState,
    validation,
};

pub async fn list(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    Query(query): Query<ListQuery>,
) -> AppResult<Json<Page<MailboxSummary>>> {
    let session = routes::session(&state, &jar).await?;
    let (limit, offset, page, page_size) = query.paging(state.config.defaults.page_size);
    let mut filter = MailboxFilter::default();
    if session.kind == AccountKind::User {
        filter.username = Some(session.username.clone());
    } else if let Some(raw) = query.domain.as_deref().filter(|d| !d.is_empty()) {
        let d = validation::domain(raw)?;
        session.require_domain(&d)?;
        filter.domains = Some(vec![d]);
    } else if !session.role.is_global() {
        let ds = routes::scoped_domains(&session);
        if ds.is_empty() {
            return Ok(Json(Page {
                items: Vec::new(),
                total: 0,
                page,
                page_size,
            }));
        }
        filter.domains = Some(ds);
    }
    filter.search = query.search();
    let (items, total) = load_mailboxes(&state, &filter, limit, offset).await?;
    Ok(Json(Page {
        items,
        total,
        page,
        page_size,
    }))
}

pub async fn get(
    State(state): State<Arc<AppState>>,
    Path(path_user): Path<String>,
    jar: CookieJar,
) -> AppResult<Json<MailboxSummary>> {
    let session = routes::session(&state, &jar).await?;
    let username = validation::email(&path_user)?.to_ascii_lowercase();
    authorize_read(&session, &username)?;
    one(&state, &username).await.map(Json)
}

pub(crate) async fn one(state: &AppState, username: &str) -> AppResult<MailboxSummary> {
    let filter = MailboxFilter {
        username: Some(username.to_string()),
        ..Default::default()
    };
    load_mailboxes(state, &filter, Some(1), 0)
        .await?
        .0
        .into_iter()
        .next()
        .ok_or_else(|| AppError::not_found("Mailbox does not exist"))
}

fn authorize_read(session: &Session, username: &str) -> AppResult<()> {
    if session.kind == AccountKind::User {
        if session.username.eq_ignore_ascii_case(username) {
            return Ok(());
        }
        return Err(AppError::forbidden("Mailbox is outside this account"));
    }
    let (_, domain) = username
        .rsplit_once('@')
        .ok_or_else(|| AppError::bad_request("Invalid mailbox"))?;
    session.require_domain(domain)
}

#[derive(Default)]
pub(crate) struct MailboxFilter {
    pub username: Option<String>,
    pub domains: Option<Vec<String>>,
    pub search: Option<String>,
}

pub(crate) async fn load_mailboxes(
    state: &AppState,
    filter: &MailboxFilter,
    limit: Option<i64>,
    offset: i64,
) -> AppResult<(Vec<MailboxSummary>, i64)> {
    let db = &state.db;
    let mailbox = db.table(Table::Mailbox);
    let alias = db.table(Table::Alias);
    let has_smtp = db.has_column(Table::Mailbox, "smtp_active").await?;
    let has_expiry = db.has_column(Table::Mailbox, "password_expiry").await?;
    let has_domain_expiry = db.has_column(Table::Domain, "password_expiry").await?;
    let has_phone = db.has_column(Table::Mailbox, "phone").await?;
    let has_email = db.has_column(Table::Mailbox, "email_other").await?;
    let has_created = db.has_column(Table::Mailbox, "created").await?;
    let has_modified = db.has_column(Table::Mailbox, "modified").await?;
    let has_totp = db.has_column(Table::Mailbox, "totp_secret").await?;
    let has_vacation = db.has_table(Table::Vacation).await;
    let active = db.flag("m.active", "active");
    let smtp = if has_smtp {
        db.flag("m.smtp_active", "smtp_active")
    } else {
        "NULL AS smtp_active".into()
    };
    let expiry = if has_expiry {
        format!("{} AS password_expiry", db.cast_text("m.password_expiry"))
    } else {
        "NULL AS password_expiry".into()
    };
    let now = match db.dialect() {
        crate::db::Dialect::Sqlite => "datetime('now')",
        _ => "CURRENT_TIMESTAMP",
    };
    let expired = if has_expiry && has_domain_expiry && state.config.features.password_expiration {
        let d = db.table(Table::Domain);
        db.flag(
            &format!(
                "CASE WHEN m.password_expiry <= {now} AND (SELECT dx.password_expiry FROM {d} dx WHERE dx.domain=m.domain) > 0 THEN 1 ELSE 0 END"
            ),
            "password_expired",
        )
    } else {
        "0 AS password_expired".into()
    };
    let phone = if has_phone { "m.phone" } else { "'' AS phone" };
    let email = if has_email {
        "m.email_other"
    } else {
        "'' AS email_other"
    };
    let created = if has_created {
        format!("{} AS created", db.cast_text("m.created"))
    } else {
        "NULL AS created".into()
    };
    let modified = if has_modified {
        format!("{} AS modified", db.cast_text("m.modified"))
    } else {
        "NULL AS modified".into()
    };
    let totp = if has_totp {
        db.flag(
            "CASE WHEN m.totp_secret IS NULL OR m.totp_secret = '' THEN 0 ELSE 1 END",
            "totp_enabled",
        )
    } else {
        "0 AS totp_enabled".into()
    };
    let (vacation_expr, vacation_join) = if has_vacation {
        let vacation = db.table(Table::Vacation);
        (
            db.flag("CASE WHEN v.active THEN 1 ELSE 0 END", "vacation_active"),
            format!("LEFT JOIN {vacation} v ON v.email=m.username"),
        )
    } else {
        ("0 AS vacation_active".into(), String::new())
    };
    let (used_expr, used_join) = match crate::routes::domains::used_quota_source(state).await {
        Some((Table::Quota2, q)) => (
            "q.bytes AS used_quota_bytes".to_string(),
            format!("LEFT JOIN {q} q ON q.username=m.username"),
        ),
        Some((_, q)) => (
            "q.current AS used_quota_bytes".to_string(),
            format!("LEFT JOIN {q} q ON q.username=m.username AND q.path='quota/storage'"),
        ),
        None => ("NULL AS used_quota_bytes".to_string(), String::new()),
    };

    let mut where_sql = String::from(" WHERE 1=1");
    let mut binds: Vec<String> = Vec::new();
    if let Some(username) = &filter.username {
        where_sql.push_str(" AND m.username=?");
        binds.push(username.clone());
    }
    if let Some(domains) = &filter.domains {
        if domains.is_empty() {
            return Ok((Vec::new(), 0));
        }
        where_sql.push_str(" AND m.domain IN (");
        where_sql.push_str(&vec!["?"; domains.len()].join(","));
        where_sql.push(')');
        binds.extend(domains.iter().cloned());
    }
    if let Some(search) = &filter.search {
        let pattern = like_pattern(search);
        where_sql.push_str(
            " AND (LOWER(m.username) LIKE ? ESCAPE '!' OR LOWER(m.name) LIKE ? ESCAPE '!')",
        );
        binds.push(pattern.clone());
        binds.push(pattern);
    }

    let count_sql = db.q(&format!("SELECT COUNT(*) AS n FROM {mailbox} m{where_sql}"));
    let mut count_query = sqlx::query(&count_sql);
    for b in &binds {
        count_query = count_query.bind(b.as_str());
    }
    let total = row_i64(&count_query.fetch_one(db.pool()).await?, "n");

    let mut sql = format!(
        "SELECT m.username,m.name,m.maildir,m.quota,m.local_part,m.domain,{active},{smtp},{expiry},{expired},{phone},{email},{created},{modified},{totp},{used_expr},{vacation_expr}, a.goto AS alias_goto \
         FROM {mailbox} m {vacation_join} {used_join} LEFT JOIN {alias} a ON a.address=m.username{where_sql} ORDER BY m.username"
    );
    if limit.is_some() {
        sql.push_str(" LIMIT ? OFFSET ?");
    }
    let sql = db.q(&sql);
    let mut query = sqlx::query(&sql);
    for b in &binds {
        query = query.bind(b.as_str());
    }
    if let Some(limit) = limit {
        query = query.bind(limit).bind(offset);
    }
    let rows = query.fetch_all(db.pool()).await?;
    let multiplier = state.config.defaults.quota_multiplier.max(1);
    let items = rows
        .iter()
        .map(|r| {
            let username = row_string(r, "username");
            let quota = row_i64(r, "quota");
            let goto = aliases::split_goto(&row_string(r, "alias_goto"));
            let vacation = aliases::vacation_destination(state, &username);
            let deliver_to_mailbox = goto.iter().any(|g| g.eq_ignore_ascii_case(&username));
            let forward_to = goto
                .into_iter()
                .filter(|g| {
                    !g.eq_ignore_ascii_case(&username) && !g.eq_ignore_ascii_case(&vacation)
                })
                .collect();
            MailboxSummary {
                name: row_string(r, "name"),
                maildir: row_string(r, "maildir"),
                quota,
                quota_mb: if quota < 0 { -1 } else { quota / multiplier },
                local_part: row_string(r, "local_part"),
                domain: row_string(r, "domain"),
                active: row_bool(r, "active"),
                smtp_active: row_opt_bool(r, "smtp_active"),
                password_expiry: row_opt_string(r, "password_expiry"),
                password_expired: row_bool(r, "password_expired"),
                phone: row_string(r, "phone"),
                email_other: row_string(r, "email_other"),
                used_quota_bytes: row_opt_i64(r, "used_quota_bytes"),
                vacation_active: row_bool(r, "vacation_active"),
                created: row_opt_string(r, "created"),
                modified: row_opt_string(r, "modified"),
                totp_enabled: row_bool(r, "totp_enabled"),
                forward_to,
                deliver_to_mailbox,
                username,
            }
        })
        .collect();
    Ok((items, total))
}

#[derive(Deserialize)]
pub struct QuotaHintQuery {
    pub domain: String,
    pub username: Option<String>,
}

#[derive(Serialize)]
pub struct QuotaHint {
    /// Maximum quota (MB) for this mailbox; 0 = unlimited, <0 = disabled.
    pub allowed_mb: i64,
    pub maxquota_mb: i64,
    pub domain_quota_mb: i64,
    pub domain_allocated_mb: i64,
    pub default_mb: i64,
    pub mailboxes: i64,
    pub mailbox_count: i64,
    pub quota_enabled: bool,
}

/// Quota limits for the mailbox form (PostfixAdmin shows them as the quota
/// field description: "max: N MB / unlimited / disabled").
pub async fn quota_hint(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    Query(query): Query<QuotaHintQuery>,
) -> AppResult<Json<QuotaHint>> {
    let session = routes::session(&state, &jar).await?;
    let domain = validation::domain(&query.domain)?;
    session.require_domain(&domain)?;
    let props = DomainProps::require(&state, &domain).await?;
    let current_mb = match query.username.as_deref() {
        Some(u) if !u.is_empty() => {
            let u = validation::email(u)?.to_ascii_lowercase();
            if u.rsplit_once('@').map(|(_, d)| d) != Some(domain.as_str()) {
                return Err(AppError::bad_request(
                    "Mailbox does not belong to this domain",
                ));
            }
            one(&state, &u).await.map(|m| m.quota_mb).unwrap_or(0)
        }
        _ => 0,
    };
    let f = &state.config.features;
    let allowed = limits::allowed_quota(f.quota, f.domain_quota, &props, current_mb);
    Ok(Json(QuotaHint {
        allowed_mb: allowed,
        maxquota_mb: props.maxquota,
        domain_quota_mb: props.quota,
        domain_allocated_mb: props.total_quota,
        default_mb: default_quota(&props, allowed),
        mailboxes: props.mailboxes,
        mailbox_count: props.mailbox_count,
        quota_enabled: f.quota,
    }))
}

fn default_quota(props: &DomainProps, allowed: i64) -> i64 {
    if props.maxquota < 0 {
        -1
    } else if allowed > 0 {
        allowed
    } else {
        0
    }
}

fn validate_name(name: &str) -> AppResult<String> {
    // PostfixAdmin: up to 255 characters, no control characters.
    if name.chars().count() > 255 || name.chars().any(char::is_control) {
        return Err(AppError::bad_request(
            "The name may contain up to 255 characters and no control characters",
        ));
    }
    Ok(name.trim().to_string())
}

fn validate_other_email(value: &str) -> AppResult<String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(String::new());
    }
    validation::email(value)
}

fn validate_phone(value: &str) -> AppResult<String> {
    let value = value.trim();
    if value.len() > 40
        || !value
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '+' | ' ' | '-' | '(' | ')' | '/'))
    {
        return Err(AppError::bad_request("Invalid phone number"));
    }
    Ok(value.to_string())
}

pub async fn create(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<MailboxInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    session.require_admin()?;
    let (local, domain) = match input.username.as_deref().filter(|u| !u.trim().is_empty()) {
        Some(u) => {
            let e = validation::resolvable_email(&state.config, u).await?;
            let (l, d) = e.rsplit_once('@').expect("validated email");
            (l.to_ascii_lowercase(), d.to_string())
        }
        None => {
            let domain = validation::resolvable_domain(&state.config, &input.domain).await?;
            let raw = input.local_part.as_deref().ok_or_else(|| {
                AppError::bad_request("The mailbox name (local part) is required")
            })?;
            if raw.contains('@') {
                return Err(AppError::bad_request(
                    "The local part must not contain an @ sign",
                ));
            }
            (validation::local_part(raw)?.to_ascii_lowercase(), domain)
        }
    };
    if !input.domain.trim().is_empty() && validation::domain(&input.domain)? != domain {
        return Err(AppError::bad_request(
            "Mailbox domain does not match domain",
        ));
    }
    session.require_domain(&domain)?;
    let username = format!("{local}@{domain}");
    let name = validate_name(input.name.as_deref().unwrap_or(""))?;
    let email_other = validate_other_email(input.email_other.as_deref().unwrap_or(""))?;
    let phone = validate_phone(input.phone.as_deref().unwrap_or(""))?;

    let props = DomainProps::require(&state, &domain).await?;
    props.ensure_mailbox_allowed()?;
    let mailbox = state.db.table(Table::Mailbox);
    let alias = state.db.table(Table::Alias);
    for (table, column, message) in [
        (
            &mailbox,
            "username",
            "A mailbox with this address already exists",
        ),
        (
            &alias,
            "address",
            "An alias with this address already exists",
        ),
    ] {
        let check = state
            .db
            .q(&format!("SELECT 1 FROM {table} WHERE {column}=? LIMIT 1"));
        if sqlx::query(&check)
            .bind(&username)
            .fetch_optional(state.db.pool())
            .await?
            .is_some()
        {
            return Err(AppError::conflict(message));
        }
    }

    let f = &state.config.features;
    let allowed = limits::allowed_quota(f.quota, f.domain_quota, &props, 0);
    let quota_mb = input
        .quota
        .unwrap_or_else(|| default_quota(&props, allowed));
    let others = limits::others_total_quota(&state, &domain, None).await?;
    limits::check_quota(f.quota, f.domain_quota, &props, quota_mb, others)?;
    let quota_bytes = quota_to_bytes(&state, quota_mb);

    // PostfixAdmin: an empty password is auto-generated when generate_password is on.
    let supplied = input.password.as_deref().unwrap_or("");
    let (password, generated) = if supplied.is_empty() {
        if f.generate_password {
            (passwords::generate_password(&state.config), true)
        } else {
            return Err(AppError::bad_request("Password is required"));
        }
    } else {
        (supplied.to_string(), false)
    };
    let hash = passwords::hash(&state.config, &password, &username).await?;
    let maildir = maildir(&state.config, &domain, &local, &username)?;

    let has_smtp = state.db.has_column(Table::Mailbox, "smtp_active").await?;
    let has_expiry = state
        .db
        .has_column(Table::Mailbox, "password_expiry")
        .await?;
    let has_phone = state.db.has_column(Table::Mailbox, "phone").await?;
    let has_email = state.db.has_column(Table::Mailbox, "email_other").await?;
    let has_alias_desc = state.db.has_column(Table::Alias, "description").await?;
    let active = input.active.unwrap_or(true);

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
        vals.push("'9999-12-31 23:59:59'");
    }
    let sql = state.db.q(&format!(
        "INSERT INTO {mailbox} ({}) VALUES ({})",
        cols.join(","),
        vals.join(",")
    ));
    let mut tx = state.db.pool().begin().await?;
    let mut q = sqlx::query(&sql)
        .bind(&username)
        .bind(&hash)
        .bind(&name)
        .bind(&maildir)
        .bind(quota_bytes)
        .bind(&local)
        .bind(&domain)
        .bind(active);
    if has_smtp {
        q = q.bind(input.smtp_active.unwrap_or(true));
    }
    if has_phone {
        q = q.bind(&phone);
    }
    if has_email {
        q = q.bind(&email_other);
    }
    q.execute(&mut *tx).await?;
    // Every mailbox gets an alias pointing to itself (PostfixAdmin "alias control").
    let sql = if has_alias_desc {
        state.db.q(&format!("INSERT INTO {alias} (address,goto,domain,description,created,modified,active) VALUES (?,?,?,'',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,?)"))
    } else {
        state.db.q(&format!("INSERT INTO {alias} (address,goto,domain,created,modified,active) VALUES (?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,?)"))
    };
    sqlx::query(&sql)
        .bind(&username)
        .bind(&username)
        .bind(&domain)
        .bind(active)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    if has_expiry {
        passwords::refresh_mailbox_expiry(&state.config, &state.db, &username).await?;
    }

    let mut warnings = Vec::new();
    let quota_text = quota_bytes.max(0).to_string();
    if let Err(error) = hooks::run(
        &state.config.hooks.mailbox_postcreation,
        &[
            ("username", &username),
            ("domain", &domain),
            ("maildir", &maildir),
            ("quota", &quota_text),
        ],
        None,
    )
    .await
    {
        tracing::warn!(%error, %username, "mailbox post-creation hook failed");
        warnings.push("The mailbox post-creation script failed".to_string());
    }
    let stdin = format!("\0{password}\0");
    if let Err(error) = hooks::run(
        &state.config.hooks.mailbox_postpassword,
        &[("username", &username), ("domain", &domain)],
        Some(stdin.as_bytes()),
    )
    .await
    {
        tracing::warn!(%error, %username, "mailbox post-password hook failed");
        warnings.push("The mailbox password script failed".to_string());
    }
    let subdirs_created = match create_mailbox_subdirs(&state.config, &username).await {
        Ok(value) => value,
        Err(error) => {
            tracing::warn!(%error, %username, "mailbox created but automatic subfolder creation failed");
            warnings.push("Mailbox folders could not be created".to_string());
            false
        }
    };
    if input.send_welcome {
        // Never block mailbox creation on SMTP; deliver the welcome mail in the background.
        let config = state.config.clone();
        let recipient = username.clone();
        tokio::spawn(async move {
            if let Err(e) = mailer::send_text(
                &config,
                &recipient,
                &recipient,
                "Welcome",
                &config.defaults.welcome_text,
            )
            .await
            {
                tracing::warn!(%e, username = %recipient, "welcome mail failed after mailbox creation");
            }
        });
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
    let reveal = generated || f.show_password;
    Ok(Json(serde_json::json!({
        "ok": true,
        "username": username,
        "maildir": maildir,
        "quota_bytes": quota_bytes,
        "subdirs_created": subdirs_created,
        "warnings": warnings,
        "password": if reveal { Some(password) } else { None },
        "password_generated": generated,
    })))
}

fn quota_to_bytes(state: &AppState, quota_mb: i64) -> i64 {
    if quota_mb < 0 {
        -1
    } else {
        quota_mb.saturating_mul(state.config.defaults.quota_multiplier.max(1))
    }
}

pub async fn update(
    State(state): State<Arc<AppState>>,
    Path(path_user): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<MailboxInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    session.require_admin()?;
    let username = validation::email(&path_user)?.to_ascii_lowercase();
    let (local, domain) = username.rsplit_once('@').expect("validated email");
    session.require_domain(domain)?;
    if let Some(u) = input.username.as_deref().filter(|u| !u.is_empty())
        && !validation::email(u)?.eq_ignore_ascii_case(&username)
    {
        return Err(AppError::bad_request("Renaming mailboxes is not supported"));
    }
    let current = one(&state, &username).await?;
    let props = DomainProps::require(&state, domain).await?;
    let f = &state.config.features;

    let name = match input.name.as_deref() {
        Some(n) => validate_name(n)?,
        None => current.name.clone(),
    };
    let quota_mb = input.quota.unwrap_or(current.quota_mb);
    if quota_mb != current.quota_mb {
        let others = limits::others_total_quota(&state, domain, Some(&username)).await?;
        limits::check_quota(f.quota, f.domain_quota, &props, quota_mb, others)?;
    }
    let quota_bytes = if quota_mb == current.quota_mb {
        current.quota
    } else {
        quota_to_bytes(&state, quota_mb)
    };
    let active = input.active.unwrap_or(current.active);
    let smtp_active = input.smtp_active.or(current.smtp_active).unwrap_or(true);
    let phone = match input.phone.as_deref() {
        Some(p) => validate_phone(p)?,
        None => current.phone.clone(),
    };
    let email_other = match input.email_other.as_deref() {
        Some(e) => validate_other_email(e)?,
        None => current.email_other.clone(),
    };
    let new_password = input.password.as_deref().filter(|p| !p.is_empty());
    if new_password.is_some() && !state.config.hooks.mailbox_postpassword.is_empty() {
        return Err(AppError::forbidden(
            "Passwords are managed by the mailbox_postpassword hook and cannot be changed here",
        ));
    }
    let new_hash = match new_password {
        Some(p) => Some(passwords::hash(&state.config, p, &username).await?),
        None => None,
    };

    let mailbox = state.db.table(Table::Mailbox);
    let has_smtp = state.db.has_column(Table::Mailbox, "smtp_active").await?;
    let has_phone = state.db.has_column(Table::Mailbox, "phone").await?;
    let has_email = state.db.has_column(Table::Mailbox, "email_other").await?;
    let mut sets = vec![
        "name=?",
        "quota=?",
        "active=?",
        "modified=CURRENT_TIMESTAMP",
    ];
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
    let mut tx = state.db.pool().begin().await?;
    let mut q = sqlx::query(&sql).bind(&name).bind(quota_bytes).bind(active);
    if has_smtp {
        q = q.bind(smtp_active);
    }
    if has_phone {
        q = q.bind(&phone);
    }
    if has_email {
        q = q.bind(&email_other);
    }
    if let Some(hash) = &new_hash {
        q = q.bind(hash);
    }
    q.bind(&username).execute(&mut *tx).await?;
    // PostfixAdmin keeps the mailbox alias' active flag in sync with the mailbox.
    let alias = state.db.table(Table::Alias);
    let sql = state.db.q(&format!(
        "UPDATE {alias} SET active=?,modified=CURRENT_TIMESTAMP WHERE address=?"
    ));
    sqlx::query(&sql)
        .bind(active)
        .bind(&username)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    if new_hash.is_some() {
        passwords::refresh_mailbox_expiry(&state.config, &state.db, &username).await?;
        state.auth.revoke_user(AccountKind::User, &username, None);
    }
    if !active {
        state.auth.revoke_user(AccountKind::User, &username, None);
    }
    run_postedit(
        &state,
        &username,
        domain,
        local,
        &current.maildir,
        quota_bytes,
    )
    .await;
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

async fn run_postedit(
    state: &AppState,
    username: &str,
    domain: &str,
    local: &str,
    maildir_value: &str,
    quota_bytes: i64,
) {
    let md = if maildir_value.is_empty() {
        maildir(&state.config, domain, local, username).unwrap_or_default()
    } else {
        maildir_value.to_string()
    };
    let quota_text = quota_bytes.max(0).to_string();
    if let Err(error) = hooks::run(
        &state.config.hooks.mailbox_postedit,
        &[
            ("username", username),
            ("domain", domain),
            ("maildir", &md),
            ("quota", &quota_text),
        ],
        None,
    )
    .await
    {
        tracing::warn!(%error, %username, "mailbox post-edit hook failed");
    }
}

#[derive(Deserialize)]
pub struct ActiveInput {
    pub active: bool,
}

/// `editactive.php?table=mailbox` – toggles mailbox and its alias together.
pub async fn set_active(
    State(state): State<Arc<AppState>>,
    Path(path_user): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<ActiveInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    session.require_admin()?;
    let username = validation::email(&path_user)?.to_ascii_lowercase();
    let (local, domain) = username.rsplit_once('@').expect("validated email");
    session.require_domain(domain)?;
    let current = one(&state, &username).await?;
    let mailbox = state.db.table(Table::Mailbox);
    let alias = state.db.table(Table::Alias);
    let mut tx = state.db.pool().begin().await?;
    for sql in [
        format!("UPDATE {mailbox} SET active=?,modified=CURRENT_TIMESTAMP WHERE username=?"),
        format!("UPDATE {alias} SET active=?,modified=CURRENT_TIMESTAMP WHERE address=?"),
    ] {
        let sql = state.db.q(&sql);
        sqlx::query(&sql)
            .bind(input.active)
            .bind(&username)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    if !input.active {
        state.auth.revoke_user(AccountKind::User, &username, None);
    }
    run_postedit(
        &state,
        &username,
        domain,
        local,
        &current.maildir,
        current.quota,
    )
    .await;
    state
        .db
        .log(
            &state.config,
            &session.username,
            domain,
            "edit_mailbox_state",
            &format!(
                "{username}: {}",
                if input.active { "active" } else { "inactive" }
            ),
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
    session.require_admin()?;
    let username = validation::email(&path_user)?.to_ascii_lowercase();
    let (_, domain) = username.rsplit_once('@').expect("validated email");
    session.require_domain(domain)?;
    let current = one(&state, &username).await?;
    let mut targets = Vec::new();
    for (table, col) in [
        (Table::Fetchmail, "mailbox"),
        (Table::Vacation, "email"),
        (Table::VacationNotification, "on_vacation"),
        (Table::Quota, "username"),
        (Table::Quota2, "username"),
        (Table::MailboxAppPassword, "username"),
        (Table::TotpException, "username"),
    ] {
        if state.db.has_table(table).await {
            targets.push((state.db.table(table), col));
        }
    }
    let alias = state.db.table(Table::Alias);
    let mailbox = state.db.table(Table::Mailbox);
    targets.push((alias, "address"));
    targets.push((mailbox, "username"));
    let mut tx = state.db.pool().begin().await?;
    for (table, col) in targets {
        let sql = state.db.q(&format!("DELETE FROM {table} WHERE {col}=?"));
        sqlx::query(&sql).bind(&username).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    state.auth.revoke_user(AccountKind::User, &username, None);
    if let Err(error) = hooks::run(
        &state.config.hooks.mailbox_postdeletion,
        &[
            ("username", &username),
            ("domain", domain),
            ("maildir", &current.maildir),
        ],
        None,
    )
    .await
    {
        tracing::warn!(%error, %username, "mailbox post-deletion hook failed");
    }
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

#[derive(Deserialize)]
pub struct ForwardingInput {
    /// Forwarding targets (without the mailbox itself).
    #[serde(default)]
    pub forward_to: Vec<String>,
    /// Keep a copy in the mailbox ("Forward and store").
    #[serde(default = "default_true")]
    pub deliver_to_mailbox: bool,
}
fn default_true() -> bool {
    true
}

/// Edit the alias belonging to a mailbox (`edit.php?table=alias&edit=<mailbox>`
/// for admins, `users/edit-alias.php` for the mailbox owner).
pub async fn set_forwarding(
    State(state): State<Arc<AppState>>,
    Path(path_user): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<ForwardingInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    let username = validation::email(&path_user)?.to_ascii_lowercase();
    let (_, domain) = username.rsplit_once('@').expect("validated email");
    aliases::require_mailbox_alias_control(&state, &session, &username)?;
    let _ = one(&state, &username).await?;
    let mut goto =
        aliases::validate_destinations(&state, &username, &input.forward_to, false).await?;
    if input.deliver_to_mailbox {
        goto.insert(0, username.clone());
    }
    if goto.is_empty() {
        return Err(AppError::bad_request(
            "Enter at least one forwarding address or keep delivery to the mailbox",
        ));
    }
    aliases::append_vacation_if_active(&state, &username, &mut goto).await?;
    let alias = state.db.table(Table::Alias);
    let sql = state.db.q(&format!(
        "UPDATE {alias} SET goto=?,modified=CURRENT_TIMESTAMP WHERE address=?"
    ));
    let affected = sqlx::query(&sql)
        .bind(goto.join(","))
        .bind(&username)
        .execute(state.db.pool())
        .await?
        .rows_affected();
    if affected == 0 {
        // Repair a missing mailbox alias.
        let sql = state.db.q(&format!("INSERT INTO {alias} (address,goto,domain,created,modified,active) VALUES (?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,?)"));
        sqlx::query(&sql)
            .bind(&username)
            .bind(goto.join(","))
            .bind(domain)
            .bind(true)
            .execute(state.db.pool())
            .await?;
    }
    state
        .db
        .log(
            &state.config,
            &session.username,
            domain,
            "edit_alias",
            &username,
        )
        .await;
    Ok(Json(serde_json::json!({"ok":true})))
}

#[derive(Deserialize)]
pub struct NameInput {
    pub name: String,
}

/// Mailbox users may edit their own display name when `edit_mailbox_name`
/// allows it globally or for their domain (PostfixAdmin 4.x master).
pub async fn set_own_name(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<NameInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    if session.kind != AccountKind::User {
        return Err(AppError::forbidden(
            "Only mailbox users can use this endpoint",
        ));
    }
    let (_, domain) = session
        .username
        .rsplit_once('@')
        .ok_or_else(|| AppError::bad_request("Invalid account"))?;
    if !state.config.features.edit_mailbox_name.allows(domain) {
        return Err(AppError::forbidden(
            "Changing the display name is not enabled",
        ));
    }
    let name = validate_name(&input.name)?;
    let mailbox = state.db.table(Table::Mailbox);
    let sql = state.db.q(&format!(
        "UPDATE {mailbox} SET name=?,modified=CURRENT_TIMESTAMP WHERE username=?"
    ));
    sqlx::query(&sql)
        .bind(&name)
        .bind(&session.username)
        .execute(state.db.pool())
        .await?;
    state
        .db
        .log(
            &state.config,
            &session.username,
            domain,
            "edit_mailbox",
            &session.username,
        )
        .await;
    Ok(Json(serde_json::json!({"ok":true,"name":name})))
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
        // domain_path = NO forces domain_in_mailbox = YES (PostfixAdmin).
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
