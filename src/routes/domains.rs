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
use serde::Serialize;
use tokio::{net::UdpSocket, time::timeout};
use trust_dns_resolver::TokioAsyncResolver;

use crate::{
    db::{Table, row_bool, row_i64, row_opt_bool, row_opt_i64, row_opt_string, row_string},
    error::{AppError, AppResult},
    hooks,
    models::{DomainInput, DomainSummary},
    routes,
    state::AppState,
    validation,
};

pub async fn list(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
) -> AppResult<Json<Vec<DomainSummary>>> {
    let session = routes::session(&state, &jar)?;
    session.require_admin()?;
    let domain = state.db.table(Table::Domain);
    let alias = state.db.table(Table::Alias);
    let mailbox = state.db.table(Table::Mailbox);
    let has_expiry = state
        .db
        .has_column(Table::Domain, "password_expiry")
        .await?;
    let has_dns = state.db.has_column(Table::Domain, "dns_active").await?;
    let has_dns_checked = state.db.has_column(Table::Domain, "dns_checked").await?;
    let expiry_expr = if has_expiry {
        "d.password_expiry"
    } else {
        "NULL AS password_expiry"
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
    let mut sql = format!(
        "SELECT d.domain,d.description,d.aliases,d.mailboxes,d.maxquota,d.quota,d.transport,{backupmx_expr},{active_expr},{expiry_expr},{dns_expr},\n         (SELECT COUNT(*) FROM {alias} a WHERE a.domain=d.domain) AS alias_count,\n         (SELECT COUNT(*) FROM {mailbox} m WHERE m.domain=d.domain) AS mailbox_count\n         FROM {domain} d WHERE d.domain <> 'ALL'"
    );
    let mut query_domains = false;
    if !session.role.is_global() {
        if !session.allowed_domains.iter().any(|d| d.as_str() != "ALL") {
            return Ok(Json(Vec::new()));
        }
        sql.push_str(" AND d.domain IN (");
        for (i, _) in session
            .allowed_domains
            .iter()
            .filter(|d| d.as_str() != "ALL")
            .enumerate()
        {
            if i > 0 {
                sql.push(',');
            }
            sql.push('?');
        }
        sql.push(')');
        query_domains = true;
    }
    sql.push_str(" ORDER BY d.domain");
    let sql = state.db.q(&sql);
    let mut query = sqlx::query(&sql);
    if query_domains {
        for d in session
            .allowed_domains
            .iter()
            .filter(|d| d.as_str() != "ALL")
        {
            query = query.bind(d.as_str());
        }
    }
    let rows = query.fetch_all(state.db.pool()).await?;
    Ok(Json(
        rows.iter()
            .map(|r| DomainSummary {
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
                alias_count: row_i64(r, "alias_count"),
                mailbox_count: row_i64(r, "mailbox_count"),
            })
            .collect(),
    ))
}

pub async fn create(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(mut input): Json<DomainInput>,
) -> AppResult<Json<DomainSummary>> {
    let session = routes::mutation_session(&state, &jar, &headers)?;
    session.require_global()?;
    input.domain = validation::resolvable_domain(&state.config, &input.domain).await?;
    if state.config.features.transport
        && input.transport.as_deref().is_some_and(|v| {
            !state
                .config
                .defaults
                .transport_options
                .iter()
                .any(|x| x == v)
        })
    {
        return Err(AppError::bad_request("Unsupported transport"));
    }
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
    let aliases = input.aliases.unwrap_or(state.config.defaults.aliases);
    let mailboxes = input.mailboxes.unwrap_or(state.config.defaults.mailboxes);
    let maxquota = input.maxquota.unwrap_or(state.config.defaults.maxquota_mb);
    let quota = input.quota.unwrap_or(state.config.defaults.domain_quota_mb);
    let transport = if state.config.features.transport {
        input
            .transport
            .clone()
            .unwrap_or_else(|| state.config.defaults.transport_default.clone())
    } else {
        state.config.defaults.transport_default.clone()
    };
    let has_expiry = state
        .db
        .has_column(Table::Domain, "password_expiry")
        .await?;
    let sql = if has_expiry {
        state.db.q(&format!("INSERT INTO {table} (domain,description,aliases,mailboxes,maxquota,quota,transport,backupmx,created,modified,active,password_expiry) VALUES (?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,?,?)"))
    } else {
        state.db.q(&format!("INSERT INTO {table} (domain,description,aliases,mailboxes,maxquota,quota,transport,backupmx,created,modified,active) VALUES (?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,?)"))
    };
    let mut q = sqlx::query(&sql)
        .bind(&input.domain)
        .bind(&input.description)
        .bind(aliases)
        .bind(mailboxes)
        .bind(maxquota)
        .bind(quota)
        .bind(&transport)
        .bind(input.backupmx)
        .bind(input.active);
    if has_expiry {
        q = q.bind(input.password_expiry.unwrap_or(0));
    }
    q.execute(state.db.pool()).await?;

    if input.default_aliases {
        let alias_table = state.db.table(Table::Alias);
        for (local, target) in &state.config.defaults.default_aliases {
            let address = format!("{local}@{}", input.domain);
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
                .execute(state.db.pool())
                .await?;
        }
    }
    hooks::run(
        &state.config.hooks.domain_postcreation,
        &[("domain", &input.domain)],
        None,
    )
    .await?;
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
    Ok(Json(DomainSummary {
        domain: input.domain,
        description: input.description,
        aliases,
        mailboxes,
        maxquota,
        quota,
        transport,
        backupmx: input.backupmx,
        active: input.active,
        password_expiry: if has_expiry {
            Some(input.password_expiry.unwrap_or(0))
        } else {
            None
        },
        dns_active: None,
        dns_checked: None,
        alias_count: if input.default_aliases {
            state.config.defaults.default_aliases.len() as i64
        } else {
            0
        },
        mailbox_count: 0,
    }))
}

pub async fn update(
    State(state): State<Arc<AppState>>,
    Path(domain_path): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<DomainInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers)?;
    session.require_global()?;
    let domain_name = validation::domain(&domain_path)?;
    if validation::domain(&input.domain)? != domain_name {
        return Err(AppError::bad_request(
            "Renaming domains is not supported; create a new domain instead",
        ));
    }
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
        return Err(AppError::not_found("Domain not found"));
    }
    let has_expiry = state
        .db
        .has_column(Table::Domain, "password_expiry")
        .await?;
    let sql = if has_expiry {
        state.db.q(&format!("UPDATE {table} SET description=?,aliases=?,mailboxes=?,maxquota=?,quota=?,transport=?,backupmx=?,active=?,password_expiry=?,modified=CURRENT_TIMESTAMP WHERE domain=?"))
    } else {
        state.db.q(&format!("UPDATE {table} SET description=?,aliases=?,mailboxes=?,maxquota=?,quota=?,transport=?,backupmx=?,active=?,modified=CURRENT_TIMESTAMP WHERE domain=?"))
    };
    let mut q = sqlx::query(&sql)
        .bind(&input.description)
        .bind(input.aliases.unwrap_or(state.config.defaults.aliases))
        .bind(input.mailboxes.unwrap_or(state.config.defaults.mailboxes))
        .bind(input.maxquota.unwrap_or(state.config.defaults.maxquota_mb))
        .bind(input.quota.unwrap_or(state.config.defaults.domain_quota_mb))
        .bind(if state.config.features.transport {
            input
                .transport
                .as_deref()
                .unwrap_or(&state.config.defaults.transport_default)
        } else {
            &state.config.defaults.transport_default
        })
        .bind(input.backupmx)
        .bind(input.active);
    if has_expiry {
        q = q.bind(input.password_expiry.unwrap_or(0));
    }
    q = q.bind(&domain_name);
    q.execute(state.db.pool()).await?;
    hooks::run(
        &state.config.hooks.domain_postedit,
        &[("domain", &domain_name)],
        None,
    )
    .await?;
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

pub async fn remove(
    State(state): State<Arc<AppState>>,
    Path(domain_path): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers)?;
    session.require_global()?;
    let domain_name = validation::domain(&domain_path)?;
    if state.config.features.alias_domain && state.db.has_table(Table::AliasDomain).await {
        let ad = state.db.table(Table::AliasDomain);
        let sql = state
            .db
            .q(&format!("SELECT 1 FROM {ad} WHERE target_domain=? LIMIT 1"));
        if sqlx::query(&sql)
            .bind(&domain_name)
            .fetch_optional(state.db.pool())
            .await?
            .is_some()
        {
            return Err(AppError::conflict(
                "Domain is still the target of an alias domain",
            ));
        }
    }
    let like = format!("%@{domain_name}");
    for (table, col, extra_like) in [
        (Table::DomainAdmins, "domain", false),
        (Table::Alias, "domain", false),
        (Table::Mailbox, "domain", false),
        (Table::AliasDomain, "alias_domain", false),
        (Table::Vacation, "domain", false),
        (Table::VacationNotification, "on_vacation", true),
        (Table::Quota, "username", true),
        (Table::Quota2, "username", true),
        (Table::Fetchmail, "mailbox", true),
        (Table::Log, "domain", false),
    ] {
        if !state.db.has_table(table).await {
            continue;
        }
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
        q.execute(state.db.pool()).await?;
    }
    let table = state.db.table(Table::Domain);
    let sql = state.db.q(&format!("DELETE FROM {table} WHERE domain=?"));
    if sqlx::query(&sql)
        .bind(&domain_name)
        .execute(state.db.pool())
        .await?
        .rows_affected()
        != 1
    {
        return Err(AppError::not_found("Domain not found"));
    }
    hooks::run(
        &state.config.hooks.domain_postdeletion,
        &[("domain", &domain_name)],
        None,
    )
    .await?;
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
    let session = routes::mutation_session(&state, &jar, &headers)?;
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

async fn check_dns(domain: &str, mode: u8) -> bool {
    let resolver = match TokioAsyncResolver::tokio_from_system_conf() {
        Ok(r) => r,
        Err(_) => return false,
    };
    if mode == 2 {
        let Ok(mx) = resolver.mx_lookup(domain).await else {
            return false;
        };
        for record in mx.iter() {
            let target = record.exchange().to_utf8();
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
    for name in ns.iter() {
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
