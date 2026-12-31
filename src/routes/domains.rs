use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use axum_extra::extract::cookie::CookieJar;
use hickory_resolver::{TokioResolver, proto::rr::RData};
use serde::{Deserialize, Serialize};
use tokio::{net::UdpSocket, time::timeout};

use crate::{
    db::{Table, row_bool, row_i64, row_opt_bool, row_opt_i64, row_opt_string, row_string},
    error::{AppError, AppResult},
    hooks,
    models::{DomainInput, DomainSummary},
    routes,
    state::AppState,
    validation,
};

/// PostfixAdmin `PASSWORD_EXPIRATION_MAX_DAYS`.
const PASSWORD_EXPIRATION_MAX_DAYS: i64 = 36_500;

pub async fn list(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
) -> AppResult<Json<Vec<DomainSummary>>> {
    let session = routes::session(&state, &jar).await?;
    session.require_admin()?;
    let domains: Option<Vec<String>> = if session.role.is_global() {
        None
    } else {
        Some(routes::scoped_domains(&session))
    };
    if domains.as_ref().is_some_and(|d| d.is_empty()) {
        return Ok(Json(Vec::new()));
    }
    Ok(Json(
        load_domains(&state, domains.as_deref(), session.role.is_global()).await?,
    ))
}

pub async fn get(
    State(state): State<Arc<AppState>>,
    Path(domain_path): Path<String>,
    jar: CookieJar,
) -> AppResult<Json<DomainSummary>> {
    let session = routes::session(&state, &jar).await?;
    let domain = validation::domain(&domain_path)?;
    session.require_domain(&domain)?;
    load_domains(&state, Some(&[domain]), session.role.is_global())
        .await?
        .into_iter()
        .next()
        .map(Json)
        .ok_or_else(|| AppError::not_found("Domain does not exist"))
}

pub(crate) async fn load_domains(
    state: &AppState,
    only: Option<&[String]>,
    can_edit: bool,
) -> AppResult<Vec<DomainSummary>> {
    let domain = state.db.table(Table::Domain);
    let alias = state.db.table(Table::Alias);
    let mailbox = state.db.table(Table::Mailbox);
    let has_expiry = state
        .db
        .has_column(Table::Domain, "password_expiry")
        .await?;
    let has_dns = state.db.has_column(Table::Domain, "dns_active").await?;
    let has_dns_checked = state.db.has_column(Table::Domain, "dns_checked").await?;
    let has_description = state.db.has_column(Table::Domain, "description").await?;
    let expiry_expr = if has_expiry {
        "d.password_expiry"
    } else {
        "NULL AS password_expiry"
    };
    let description = if has_description {
        "d.description"
    } else {
        "'' AS description"
    };
    let backupmx_expr = state.db.flag("d.backupmx", "backupmx");
    let active_expr = state.db.flag("d.active", "active");
    let dns_expr = match (has_dns, has_dns_checked) {
        (true, true) => format!(
            "{}, {} AS dns_checked",
            state.db.flag("d.dns_active", "dns_active"),
            state.db.cast_text("d.dns_checked")
        ),
        (true, false) => format!(
            "{}, NULL AS dns_checked",
            state.db.flag("d.dns_active", "dns_active")
        ),
        (false, _) => "NULL AS dns_active, NULL AS dns_checked".into(),
    };
    let used_expr = match used_quota_source(state).await {
        Some((Table::Quota2, t)) => format!(
            "{} AS used_bytes",
            state.db.cast_i64(&format!("(SELECT COALESCE(SUM(q.bytes),0) FROM {t} q INNER JOIN {mailbox} mq ON mq.username=q.username WHERE mq.domain=d.domain)"))
        ),
        Some((_, t)) => format!(
            "{} AS used_bytes",
            state.db.cast_i64(&format!("(SELECT COALESCE(SUM(q.current),0) FROM {t} q INNER JOIN {mailbox} mq ON mq.username=q.username WHERE mq.domain=d.domain AND q.path='quota/storage')"))
        ),
        None => "NULL AS used_bytes".into(),
    };
    let allocated = state.db.cast_i64(&format!(
        "(SELECT COALESCE(SUM(CASE WHEN m2.quota > 0 THEN m2.quota ELSE 0 END),0) FROM {mailbox} m2 WHERE m2.domain=d.domain)"
    ));
    let mut sql = format!(
        "SELECT d.domain,{description},d.aliases,d.mailboxes,d.maxquota,d.quota,d.transport,{backupmx_expr},{active_expr},{expiry_expr},{dns_expr},{used_expr}, \
         (SELECT COUNT(*) FROM {alias} a WHERE a.domain=d.domain) AS all_alias_count, \
         (SELECT COUNT(*) FROM {mailbox} m WHERE m.domain=d.domain) AS mailbox_count, \
         {allocated} AS allocated_bytes \
         FROM {domain} d WHERE d.domain <> 'ALL'"
    );
    if let Some(only) = only {
        sql.push_str(" AND d.domain IN (");
        sql.push_str(&vec!["?"; only.len()].join(","));
        sql.push(')');
    }
    sql.push_str(" ORDER BY d.domain");
    let sql = state.db.q(&sql);
    let mut query = sqlx::query(&sql);
    if let Some(only) = only {
        for d in only {
            query = query.bind(d.as_str());
        }
    }
    let rows = query.fetch_all(state.db.pool()).await?;
    let multiplier = state.config.defaults.quota_multiplier.max(1);
    Ok(rows
        .iter()
        .map(|r| {
            let mailbox_count = row_i64(r, "mailbox_count");
            DomainSummary {
                domain: row_string(r, "domain"),
                description: row_string(r, "description"),
                aliases: row_i64(r, "aliases"),
                mailboxes: row_i64(r, "mailboxes"),
                maxquota: row_i64(r, "maxquota"),
                quota: row_i64(r, "quota"),
                transport: row_string(r, "transport"),
                backupmx: row_bool(r, "backupmx"),
                active: row_bool(r, "active"),
                password_expiry: row_opt_i64(r, "password_expiry"),
                dns_active: row_opt_bool(r, "dns_active"),
                dns_checked: row_opt_string(r, "dns_checked"),
                alias_count: (row_i64(r, "all_alias_count") - mailbox_count).max(0),
                mailbox_count,
                quota_allocated_mb: row_i64(r, "allocated_bytes") / multiplier,
                quota_used_mb: row_opt_i64(r, "used_bytes").map(|b| b / multiplier),
                can_edit,
            }
        })
        .collect())
}

/// Table holding Dovecot's used-quota values, if enabled and present.
pub(crate) async fn used_quota_source(state: &AppState) -> Option<(Table, String)> {
    if !state.config.features.used_quotas {
        return None;
    }
    let table = if state.config.features.new_quota_table {
        Table::Quota2
    } else {
        Table::Quota
    };
    if state.db.has_table(table).await {
        Some((table, state.db.table(table)))
    } else {
        None
    }
}

fn validate_limit(name: &str, value: i64) -> AppResult<i64> {
    if value < -1 {
        return Err(AppError::bad_request(format!(
            "{name} must be -1 (disabled), 0 (unlimited) or a positive number"
        )));
    }
    Ok(value)
}

struct DomainValues {
    description: String,
    aliases: i64,
    mailboxes: i64,
    maxquota: i64,
    quota: i64,
    transport: String,
    backupmx: bool,
    active: bool,
    password_expiry: i64,
}

fn domain_values(
    state: &AppState,
    input: &DomainInput,
    current: Option<&DomainSummary>,
) -> AppResult<DomainValues> {
    let d = &state.config.defaults;
    let f = &state.config.features;
    let aliases = validate_limit(
        "Aliases",
        input
            .aliases
            .or(current.map(|c| c.aliases))
            .unwrap_or(d.aliases),
    )?;
    let mailboxes = validate_limit(
        "Mailboxes",
        input
            .mailboxes
            .or(current.map(|c| c.mailboxes))
            .unwrap_or(d.mailboxes),
    )?;
    let maxquota = validate_limit(
        "Max quota",
        input
            .maxquota
            .or(current.map(|c| c.maxquota))
            .unwrap_or(d.maxquota_mb),
    )?;
    let quota = validate_limit(
        "Domain quota",
        input
            .quota
            .or(current.map(|c| c.quota))
            .unwrap_or(d.domain_quota_mb),
    )?;
    if f.quota && f.domain_quota && quota > 0 && maxquota > quota {
        return Err(AppError::bad_request(
            "The maximum mailbox quota cannot be larger than the domain quota",
        ));
    }
    let transport = if f.transport {
        let value = input
            .transport
            .clone()
            .filter(|t| !t.trim().is_empty())
            .or(current.map(|c| c.transport.clone()))
            .unwrap_or_else(|| d.transport_default.clone());
        if !d.transport_options.iter().any(|x| x == &value)
            && current.is_none_or(|c| c.transport != value)
        {
            return Err(AppError::bad_request(format!(
                "Unsupported transport: {value}"
            )));
        }
        value
    } else {
        current
            .map(|c| c.transport.clone())
            .unwrap_or_else(|| d.transport_default.clone())
    };
    let password_expiry = input
        .password_expiry
        .or(current.and_then(|c| c.password_expiry))
        .unwrap_or(0);
    if !(0..=PASSWORD_EXPIRATION_MAX_DAYS).contains(&password_expiry) {
        return Err(AppError::bad_request(format!(
            "Password expiration must be between 0 (never) and {PASSWORD_EXPIRATION_MAX_DAYS} days"
        )));
    }
    let description = input.description.trim().to_string();
    if description.chars().count() > 255 {
        return Err(AppError::bad_request("Description is too long"));
    }
    Ok(DomainValues {
        description,
        aliases,
        mailboxes,
        maxquota,
        quota,
        transport,
        backupmx: input.backupmx,
        active: input.active,
        password_expiry,
    })
}

pub async fn create(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(mut input): Json<DomainInput>,
) -> AppResult<Json<DomainSummary>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    session.require_global()?;
    input.domain = validation::resolvable_domain(&state.config, &input.domain).await?;
    if input
        .domain
        .eq_ignore_ascii_case(state.config.defaults.vacation_domain.trim())
    {
        return Err(AppError::bad_request(
            "This domain is configured as the vacation (autoreply) domain",
        ));
    }
    let values = domain_values(&state, &input, None)?;
    let table = state.db.table(Table::Domain);
    let exists_sql = state
        .db
        .q(&format!("SELECT 1 FROM {table} WHERE domain=? LIMIT 1"));
    if sqlx::query(&exists_sql)
        .bind(&input.domain)
        .fetch_optional(state.db.pool())
        .await?
        .is_some()
    {
        return Err(AppError::conflict("Domain already exists"));
    }
    if state.config.features.alias_domain && state.db.has_table(Table::AliasDomain).await {
        let ad = state.db.table(Table::AliasDomain);
        let sql = state
            .db
            .q(&format!("SELECT 1 FROM {ad} WHERE alias_domain=? LIMIT 1"));
        if sqlx::query(&sql)
            .bind(&input.domain)
            .fetch_optional(state.db.pool())
            .await?
            .is_some()
        {
            return Err(AppError::conflict(
                "A stale alias-domain entry with this name exists; remove it first",
            ));
        }
    }
    let has_expiry = state
        .db
        .has_column(Table::Domain, "password_expiry")
        .await?;
    let has_description = state.db.has_column(Table::Domain, "description").await?;
    let mut cols = vec![
        "domain",
        "aliases",
        "mailboxes",
        "maxquota",
        "quota",
        "transport",
        "backupmx",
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
    if has_description {
        cols.push("description");
        vals.push("?");
    }
    if has_expiry {
        cols.push("password_expiry");
        vals.push("?");
    }
    let sql = state.db.q(&format!(
        "INSERT INTO {table} ({}) VALUES ({})",
        cols.join(","),
        vals.join(",")
    ));
    let mut tx = state.db.pool().begin().await?;
    let mut q = sqlx::query(&sql)
        .bind(&input.domain)
        .bind(values.aliases)
        .bind(values.mailboxes)
        .bind(values.maxquota)
        .bind(values.quota)
        .bind(&values.transport)
        .bind(values.backupmx)
        .bind(values.active);
    if has_description {
        q = q.bind(&values.description);
    }
    if has_expiry {
        q = q.bind(values.password_expiry);
    }
    q.execute(&mut *tx).await?;

    if input.default_aliases {
        let alias_table = state.db.table(Table::Alias);
        for (local, target) in &state.config.defaults.default_aliases {
            let address = format!("{}@{}", local.to_ascii_lowercase(), input.domain);
            // PostfixAdmin: if the target has no '@', it points into the new domain.
            let goto = if target.contains('@') {
                target.clone()
            } else {
                format!("{target}@{}", input.domain)
            };
            let sql = state.db.q(&format!("INSERT INTO {alias_table} (address,goto,domain,created,modified,active) VALUES (?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,?)"));
            sqlx::query(&sql)
                .bind(address)
                .bind(goto)
                .bind(&input.domain)
                .bind(true)
                .execute(&mut *tx)
                .await?;
        }
    }
    tx.commit().await?;
    if let Err(error) = hooks::run(
        &state.config.hooks.domain_postcreation,
        &[("domain", &input.domain)],
        None,
    )
    .await
    {
        tracing::warn!(%error, domain = %input.domain, "domain post-creation hook failed");
    }
    state
        .db
        .log(
            &state.config,
            &session.username,
            &input.domain,
            "create_domain",
            &input.domain,
        )
        .await;
    load_domains(&state, Some(std::slice::from_ref(&input.domain)), true)
        .await?
        .into_iter()
        .next()
        .map(Json)
        .ok_or_else(|| AppError::not_found("Domain does not exist"))
}

pub async fn update(
    State(state): State<Arc<AppState>>,
    Path(domain_path): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<DomainInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    session.require_global()?;
    let domain_name = validation::domain(&domain_path)?;
    if !input.domain.trim().is_empty() && validation::domain(&input.domain)? != domain_name {
        return Err(AppError::bad_request(
            "Renaming domains is not supported; create a new domain instead",
        ));
    }
    let current = load_domains(&state, Some(std::slice::from_ref(&domain_name)), true)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| AppError::not_found("Domain does not exist"))?;
    let values = domain_values(&state, &input, Some(&current))?;
    let table = state.db.table(Table::Domain);
    let has_expiry = state
        .db
        .has_column(Table::Domain, "password_expiry")
        .await?;
    let has_description = state.db.has_column(Table::Domain, "description").await?;
    let mut sets = vec![
        "aliases=?",
        "mailboxes=?",
        "maxquota=?",
        "quota=?",
        "transport=?",
        "backupmx=?",
        "active=?",
        "modified=CURRENT_TIMESTAMP",
    ];
    if has_description {
        sets.push("description=?");
    }
    if has_expiry {
        sets.push("password_expiry=?");
    }
    let sql = state.db.q(&format!(
        "UPDATE {table} SET {} WHERE domain=?",
        sets.join(",")
    ));
    let mut q = sqlx::query(&sql)
        .bind(values.aliases)
        .bind(values.mailboxes)
        .bind(values.maxquota)
        .bind(values.quota)
        .bind(&values.transport)
        .bind(values.backupmx)
        .bind(values.active);
    if has_description {
        q = q.bind(&values.description);
    }
    if has_expiry {
        q = q.bind(values.password_expiry);
    }
    q.bind(&domain_name).execute(state.db.pool()).await?;
    run_postedit(&state, &domain_name).await;
    state
        .db
        .log(
            &state.config,
            &session.username,
            &domain_name,
            "edit_domain",
            &domain_name,
        )
        .await;
    Ok(Json(serde_json::json!({"ok":true})))
}

#[derive(Deserialize)]
pub struct ActiveInput {
    pub active: bool,
}

/// `editactive.php?table=domain`
pub async fn set_active(
    State(state): State<Arc<AppState>>,
    Path(domain_path): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<ActiveInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    session.require_global()?;
    let domain_name = validation::domain(&domain_path)?;
    let table = state.db.table(Table::Domain);
    let sql = state.db.q(&format!(
        "UPDATE {table} SET active=?,modified=CURRENT_TIMESTAMP WHERE domain=?"
    ));
    if sqlx::query(&sql)
        .bind(input.active)
        .bind(&domain_name)
        .execute(state.db.pool())
        .await?
        .rows_affected()
        == 0
    {
        return Err(AppError::not_found("Domain does not exist"));
    }
    run_postedit(&state, &domain_name).await;
    state
        .db
        .log(
            &state.config,
            &session.username,
            &domain_name,
            "edit_domain_state",
            &format!(
                "{domain_name}: {}",
                if input.active { "active" } else { "inactive" }
            ),
        )
        .await;
    Ok(Json(serde_json::json!({"ok":true})))
}

async fn run_postedit(state: &AppState, domain: &str) {
    if let Err(error) = hooks::run(
        &state.config.hooks.domain_postedit,
        &[("domain", domain)],
        None,
    )
    .await
    {
        tracing::warn!(%error, %domain, "domain post-edit hook failed");
    }
}

pub async fn remove(
    State(state): State<Arc<AppState>>,
    Path(domain_path): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    session.require_global()?;
    let domain_name = validation::domain(&domain_path)?;
    let table = state.db.table(Table::Domain);
    let exists = state
        .db
        .q(&format!("SELECT 1 FROM {table} WHERE domain=? LIMIT 1"));
    if sqlx::query(&exists)
        .bind(&domain_name)
        .fetch_optional(state.db.pool())
        .await?
        .is_none()
    {
        return Err(AppError::not_found("Domain does not exist"));
    }
    if state.config.features.alias_domain && state.db.has_table(Table::AliasDomain).await {
        let ad = state.db.table(Table::AliasDomain);
        let sql = state.db.q(&format!(
            "SELECT alias_domain FROM {ad} WHERE target_domain=? LIMIT 1"
        ));
        if let Some(row) = sqlx::query(&sql)
            .bind(&domain_name)
            .fetch_optional(state.db.pool())
            .await?
        {
            return Err(AppError::conflict(format!(
                "The domain is the target of the alias domain {}; delete that alias domain first",
                row_string(&row, "alias_domain")
            )));
        }
    }
    // PostfixAdmin deletes dependent rows directly on the database level.
    let like = format!("%@{domain_name}");
    let mut targets = vec![
        (Table::DomainAdmins, "domain", false),
        (Table::Alias, "domain", false),
        (Table::Mailbox, "domain", false),
        (Table::AliasDomain, "alias_domain", false),
        (Table::Vacation, "domain", false),
        (Table::VacationNotification, "on_vacation", true),
        (Table::Quota, "username", true),
        (Table::Quota2, "username", true),
        (Table::Fetchmail, "mailbox", true),
        (Table::MailboxAppPassword, "username", true),
        (Table::Log, "domain", false),
    ];
    let mut present = Vec::new();
    for item in targets.drain(..) {
        if state.db.has_table(item.0).await {
            present.push(item);
        }
    }
    let mut tx = state.db.pool().begin().await?;
    for (table, col, extra_like) in present {
        let t = state.db.table(table);
        let sql = if extra_like {
            state
                .db
                .q(&format!("DELETE FROM {t} WHERE {col}=? OR {col} LIKE ?"))
        } else {
            state.db.q(&format!("DELETE FROM {t} WHERE {col}=?"))
        };
        let mut q = sqlx::query(&sql).bind(&domain_name);
        if extra_like {
            q = q.bind(&like);
        }
        q.execute(&mut *tx).await?;
    }
    let sql = state.db.q(&format!("DELETE FROM {table} WHERE domain=?"));
    sqlx::query(&sql)
        .bind(&domain_name)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    if let Err(error) = hooks::run(
        &state.config.hooks.domain_postdeletion,
        &[("domain", &domain_name)],
        None,
    )
    .await
    {
        tracing::warn!(%error, domain = %domain_name, "domain post-deletion hook failed");
    }
    state
        .db
        .log(
            &state.config,
            &session.username,
            &domain_name,
            "delete_domain",
            &domain_name,
        )
        .await;
    Ok(Json(serde_json::json!({"ok":true})))
}

#[derive(Serialize)]
pub struct DnsRefreshResult {
    domain: String,
    active: bool,
}

pub async fn dns_refresh(
    State(state): State<Arc<AppState>>,
    Path(domain_path): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<DnsRefreshResult>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    let domain = validation::domain(&domain_path)?;
    session.require_domain(&domain)?;
    if state.config.features.domain_dns_status_check == 0 {
        return Err(AppError::bad_request("DNS status checks are disabled"));
    }
    if !state.db.has_column(Table::Domain, "dns_active").await?
        || !state.db.has_column(Table::Domain, "dns_checked").await?
    {
        return Err(AppError::bad_request(
            "Database schema has no dns_active/dns_checked columns",
        ));
    }
    let active = check_dns(&domain, state.config.features.domain_dns_status_check).await;
    let table = state.db.table(Table::Domain);
    let sql = state.db.q(&format!(
        "UPDATE {table} SET dns_active=?, dns_checked=CURRENT_TIMESTAMP WHERE domain=?"
    ));
    sqlx::query(&sql)
        .bind(active)
        .bind(&domain)
        .execute(state.db.pool())
        .await?;
    Ok(Json(DnsRefreshResult { domain, active }))
}

pub(crate) async fn check_dns(domain: &str, mode: u8) -> bool {
    let resolver = match TokioResolver::builder_tokio().and_then(|builder| builder.build()) {
        Ok(r) => r,
        Err(_) => return false,
    };
    if mode == 2 {
        let Ok(mx) = resolver.mx_lookup(domain).await else {
            return false;
        };
        for record in mx.answers() {
            let RData::MX(record) = &record.data else {
                continue;
            };
            let target = record.exchange.to_utf8();
            if resolver
                .lookup_ip(target)
                .await
                .is_ok_and(|ips| ips.iter().next().is_some())
            {
                return true;
            }
        }
        return false;
    }
    let Ok(ns) = resolver.ns_lookup(domain).await else {
        return false;
    };
    for record in ns.answers() {
        let RData::NS(name) = &record.data else {
            continue;
        };
        let target = name.to_utf8();
        let Ok(ips) = resolver.lookup_ip(target).await else {
            continue;
        };
        for ip in ips.iter() {
            if authoritative_soa(domain, ip).await {
                return true;
            }
        }
    }
    false
}

async fn authoritative_soa(domain: &str, ip: IpAddr) -> bool {
    let id: u16 = rand::random();
    let mut packet = Vec::with_capacity(512);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&[0u8; 6]);
    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&6u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    let bind = if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let Ok(socket) = UdpSocket::bind(bind).await else {
        return false;
    };
    if socket.connect(SocketAddr::new(ip, 53)).await.is_err() {
        return false;
    }
    if socket.send(&packet).await.ok() != Some(packet.len()) {
        return false;
    }
    let mut buf = [0u8; 4096];
    let Ok(Ok(size)) = timeout(Duration::from_secs(1), socket.recv(&mut buf)).await else {
        return false;
    };
    if size < 12 {
        return false;
    }
    let rid = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    rid == id && flags & 0x8000 != 0 && flags & 0x0400 != 0 && flags & 0x000f == 0
}
