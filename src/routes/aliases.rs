use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;

use crate::{
    db::{Table, row_bool, row_i64, row_string},
    error::{AppError, AppResult},
    models::{AccountKind, AliasDomainInput, AliasDomainSummary, AliasInput, AliasSummary},
    routes,
    state::AppState,
    validation,
};

#[derive(Deserialize)]
pub struct DomainFilter {
    pub domain: Option<String>,
}

pub async fn list(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    axum::extract::Query(filter): axum::extract::Query<DomainFilter>,
) -> AppResult<Json<Vec<AliasSummary>>> {
    let session = routes::session(&state, &jar)?;
    let alias = state.db.table(Table::Alias);
    let mailbox = state.db.table(Table::Mailbox);
    let has_description = state.db.has_column(Table::Alias, "description").await?;
    let description = if has_description {
        "a.description"
    } else {
        "'' AS description"
    };
    let active = state.db.flag("a.active", "active");
    let is_mailbox = state.db.flag(
        "CASE WHEN m.username IS NULL THEN 0 ELSE 1 END",
        "is_mailbox",
    );
    let mut sql = format!(
        "SELECT a.address,a.goto AS goto_value,a.domain,{active},{description},\
         {is_mailbox} \
         FROM {alias} a LEFT JOIN {mailbox} m ON m.username=a.address WHERE 1=1"
    );
    let mut binds = Vec::new();

    if session.kind == AccountKind::User {
        if !state.config.features.edit_alias {
            return Ok(Json(Vec::new()));
        }
        sql.push_str(" AND a.address=?");
        binds.push(session.username.clone());
    } else if let Some(raw) = filter.domain {
        let domain = validation::domain(&raw)?;
        session.require_domain(&domain)?;
        sql.push_str(" AND a.domain=?");
        binds.push(domain);
    } else if !session.role.is_global() {
        let domains: Vec<_> = session
            .allowed_domains
            .iter()
            .filter(|domain| domain.as_str() != "ALL")
            .cloned()
            .collect();
        if domains.is_empty() {
            return Ok(Json(Vec::new()));
        }
        sql.push_str(" AND a.domain IN (");
        sql.push_str(&vec!["?"; domains.len()].join(","));
        sql.push(')');
        binds.extend(domains);
    }
    sql.push_str(" ORDER BY a.address");

    let sql = state.db.q(&sql);
    let mut query = sqlx::query(&sql);
    for bind in binds {
        query = query.bind(bind);
    }
    let rows = query.fetch_all(state.db.pool()).await?;
    let mut result = Vec::with_capacity(rows.len());
    for row in &rows {
        let address = row_string(row, "address");
        let raw_gotos = split_goto(&row_string(row, "goto_value"));
        let internal_vacation = vacation_destination(&state, &address);
        let gotos: Vec<String> = raw_gotos
            .into_iter()
            .filter(|value| !value.eq_ignore_ascii_case(&internal_vacation))
            .collect();
        // The PostfixAdmin vacation transport is implementation detail, not a
        // user-visible alias destination and must not affect delivery status.
        let status = alias_status(&state, &session, &address, &gotos).await?;
        let local = address.split('@').next().unwrap_or("");
        let technical = state
            .config
            .defaults
            .default_aliases
            .keys()
            .any(|name| name.eq_ignore_ascii_case(local));
        result.push(AliasSummary {
            address,
            goto: gotos,
            domain: row_string(row, "domain"),
            description: row_string(row, "description"),
            active: row_bool(row, "active"),
            is_mailbox: row_bool(row, "is_mailbox"),
            technical,
            status,
        });
    }
    Ok(Json(result))
}

pub async fn create(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<AliasInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers)?;
    session.require_admin()?;
    let domain = validation::resolvable_domain(&state.config, &input.domain).await?;
    session.require_domain(&domain)?;
    require_alias_control(&state, &session)?;

    let local = match input.address.as_deref() {
        Some(address) => {
            let alias_address = validation::alias_address(address)?;
            let (local, address_domain) = alias_address
                .rsplit_once('@')
                .expect("validated alias address");
            if address_domain != domain {
                return Err(AppError::bad_request(
                    "Address domain does not match domain",
                ));
            }
            local.to_string()
        }
        None => {
            let raw = input
                .local_part
                .as_deref()
                .ok_or_else(|| AppError::bad_request("local_part or address is required"))?
                .trim();
            if raw == "*" {
                String::new()
            } else {
                validation::local_part(raw)?
            }
        }
    };
    // PostfixAdmin stores a catch-all entered as `*` in canonical Postfix form
    // `@domain`, not `*@domain`. Keep the database representation compatible.
    let address = if local.is_empty() {
        format!("@{domain}")
    } else {
        format!("{local}@{domain}")
    };
    protect_special_alias(&state, &session, &local)?;
    enforce_alias_limit(&state, &domain).await?;

    let table = state.db.table(Table::Alias);
    let check = state
        .db
        .q(&format!("SELECT 1 FROM {table} WHERE address=? LIMIT 1"));
    if sqlx::query(&check)
        .bind(&address)
        .fetch_optional(state.db.pool())
        .await?
        .is_some()
    {
        return Err(AppError::conflict("Alias already exists"));
    }

    let goto = build_goto(&state, &address, &input).await?;
    let has_description = state.db.has_column(Table::Alias, "description").await?;
    let sql = if has_description {
        state.db.q(&format!(
            "INSERT INTO {table} (address,goto,domain,description,created,modified,active) \
             VALUES (?,?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,?)"
        ))
    } else {
        state.db.q(&format!(
            "INSERT INTO {table} (address,goto,domain,created,modified,active) \
             VALUES (?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,?)"
        ))
    };
    let goto_value = goto.join(",");
    // Rebuild and execute with the same values while retaining the canonical goto string
    // for the optional per-admin default preference.
    let mut query = sqlx::query(&sql)
        .bind(&address)
        .bind(&goto_value)
        .bind(&domain);
    if has_description {
        query = query.bind(&input.description);
    }
    query.bind(input.active).execute(state.db.pool()).await?;
    if input.save_goto_default && state.db.has_table(Table::AdminPreferences).await {
        state
            .db
            .set_admin_pref(&session.username, "alias_goto_default", &goto_value)
            .await?;
    }
    state
        .db
        .log(
            &state.config,
            &session.username,
            &domain,
            "create_alias",
            &address,
        )
        .await;
    Ok(Json(serde_json::json!({"ok": true, "address": address})))
}

pub async fn update(
    State(state): State<Arc<AppState>>,
    Path(path_address): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<AliasInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers)?;
    let address = validation::alias_address(&path_address)?;
    let (_, domain) = address.rsplit_once('@').expect("validated email");
    if session.kind == AccountKind::User {
        if !state.config.features.edit_alias || !address.eq_ignore_ascii_case(&session.username) {
            return Err(AppError::forbidden("Alias is outside this account"));
        }
    } else {
        session.require_domain(domain)?;
        require_alias_control(&state, &session)?;
    }
    protect_special_alias(&state, &session, address.split('@').next().unwrap_or(""))?;
    let table = state.db.table(Table::Alias);
    let exists = state
        .db
        .q(&format!("SELECT 1 FROM {table} WHERE address=? LIMIT 1"));
    if sqlx::query(&exists)
        .bind(&address)
        .fetch_optional(state.db.pool())
        .await?
        .is_none()
    {
        return Err(AppError::not_found("Alias not found"));
    }
    if let Some(new_address) = input.address.as_deref()
        && validation::alias_address(new_address)? != address
    {
        return Err(AppError::bad_request("Renaming aliases is not supported"));
    }

    let goto = build_goto(&state, &address, &input).await?;
    let has_description = state.db.has_column(Table::Alias, "description").await?;
    // Mailbox users may only change forwarding, store-and-forward and active state.
    // Preserve description even if a crafted request tries to modify it.
    let can_edit_description = has_description && session.kind != AccountKind::User;
    let sql = if can_edit_description {
        state.db.q(&format!(
            "UPDATE {table} SET goto=?,description=?,active=?,modified=CURRENT_TIMESTAMP WHERE address=?"
        ))
    } else {
        state.db.q(&format!(
            "UPDATE {table} SET goto=?,active=?,modified=CURRENT_TIMESTAMP WHERE address=?"
        ))
    };
    let mut query = sqlx::query(&sql).bind(goto.join(","));
    if can_edit_description {
        query = query.bind(&input.description);
    }
    query = query.bind(input.active).bind(&address);
    query.execute(state.db.pool()).await?;
    state
        .db
        .log(
            &state.config,
            &session.username,
            domain,
            "edit_alias",
            &address,
        )
        .await;
    Ok(Json(serde_json::json!({"ok": true})))
}

pub async fn remove(
    State(state): State<Arc<AppState>>,
    Path(path_address): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers)?;
    let address = validation::alias_address(&path_address)?;
    let (local, domain) = address.rsplit_once('@').expect("validated email");
    if session.kind == AccountKind::User {
        return Err(AppError::forbidden(
            "Mailbox self-alias cannot be deleted by a user",
        ));
    }
    session.require_domain(domain)?;
    require_alias_control(&state, &session)?;
    protect_special_alias(&state, &session, local)?;

    let mailbox = state.db.table(Table::Mailbox);
    let check = state
        .db
        .q(&format!("SELECT 1 FROM {mailbox} WHERE username=? LIMIT 1"));
    if sqlx::query(&check)
        .bind(&address)
        .fetch_optional(state.db.pool())
        .await?
        .is_some()
    {
        return Err(AppError::conflict(
            "This alias belongs to a mailbox and is managed with the mailbox",
        ));
    }

    let table = state.db.table(Table::Alias);
    let sql = state.db.q(&format!("DELETE FROM {table} WHERE address=?"));
    if sqlx::query(&sql)
        .bind(&address)
        .execute(state.db.pool())
        .await?
        .rows_affected()
        != 1
    {
        return Err(AppError::not_found("Alias not found"));
    }
    state
        .db
        .log(
            &state.config,
            &session.username,
            domain,
            "delete_alias",
            &address,
        )
        .await;
    Ok(Json(serde_json::json!({"ok": true})))
}

pub async fn delete_inactive(
    State(state): State<Arc<AppState>>,
    Path(path_domain): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers)?;
    session.require_admin()?;
    let domain = validation::domain(&path_domain)?;
    session.require_domain(&domain)?;
    require_alias_control(&state, &session)?;

    let alias = state.db.table(Table::Alias);
    let mailbox = state.db.table(Table::Mailbox);
    let sql = state.db.q(&format!(
        "SELECT address FROM {alias} WHERE domain=? AND active=? ORDER BY address"
    ));
    let rows = sqlx::query(&sql)
        .bind(&domain)
        .bind(false)
        .fetch_all(state.db.pool())
        .await?;

    let mut deleted = 0u64;
    let mut skipped = 0u64;
    for row in rows {
        let address = row_string(&row, "address");
        let local = address.split('@').next().unwrap_or("");
        if protect_special_alias(&state, &session, local).is_err() {
            skipped += 1;
            continue;
        }
        let check = state
            .db
            .q(&format!("SELECT 1 FROM {mailbox} WHERE username=? LIMIT 1"));
        if sqlx::query(&check)
            .bind(&address)
            .fetch_optional(state.db.pool())
            .await?
            .is_some()
        {
            skipped += 1;
            continue;
        }
        let remove = state.db.q(&format!(
            "DELETE FROM {alias} WHERE address=? AND domain=? AND active=?"
        ));
        let affected = sqlx::query(&remove)
            .bind(&address)
            .bind(&domain)
            .bind(false)
            .execute(state.db.pool())
            .await?
            .rows_affected();
        if affected == 1 {
            deleted += 1;
            state
                .db
                .log(
                    &state.config,
                    &session.username,
                    &domain,
                    "delete_alias",
                    &address,
                )
                .await;
        } else {
            skipped += 1;
        }
    }

    Ok(Json(
        serde_json::json!({"ok": true, "deleted": deleted, "skipped": skipped}),
    ))
}

pub async fn list_domains(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
) -> AppResult<Json<Vec<AliasDomainSummary>>> {
    let session = routes::session(&state, &jar)?;
    session.require_admin()?;
    if !state.config.features.alias_domain || !state.db.has_table(Table::AliasDomain).await {
        return Ok(Json(Vec::new()));
    }
    let has_description = state
        .db
        .has_column(Table::AliasDomain, "description")
        .await?;
    let description = if has_description {
        "description"
    } else {
        "'' AS description"
    };
    let table = state.db.table(Table::AliasDomain);
    let active = state.db.flag("active", "active");
    let rows = sqlx::query(&format!(
        "SELECT alias_domain,target_domain,{description},{active} FROM {table} ORDER BY alias_domain"
    ))
    .fetch_all(state.db.pool())
    .await?;
    let values = rows
        .iter()
        .filter_map(|row| {
            let target = row_string(row, "target_domain");
            if session.can_manage_domain(&target) {
                Some(AliasDomainSummary {
                    alias_domain: row_string(row, "alias_domain"),
                    target_domain: target,
                    description: row_string(row, "description"),
                    active: row_bool(row, "active"),
                })
            } else {
                None
            }
        })
        .collect();
    Ok(Json(values))
}

pub async fn create_domain(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(mut input): Json<AliasDomainInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers)?;
    session.require_admin()?;
    if !state.config.features.alias_domain {
        return Err(AppError::forbidden("Alias domains are disabled"));
    }
    input.alias_domain = validation::resolvable_domain(&state.config, &input.alias_domain).await?;
    input.target_domain =
        validation::resolvable_domain(&state.config, &input.target_domain).await?;
    if input.alias_domain == input.target_domain {
        return Err(AppError::bad_request(
            "Alias and target domains must differ",
        ));
    }
    session.require_domain(&input.alias_domain)?;
    session.require_domain(&input.target_domain)?;
    ensure_real_domain(&state, &input.alias_domain).await?;
    ensure_real_domain(&state, &input.target_domain).await?;
    ensure_alias_domain_chain_safe(&state, &input.alias_domain, &input.target_domain, None).await?;

    let table = state.db.table(Table::AliasDomain);
    let has_description = state
        .db
        .has_column(Table::AliasDomain, "description")
        .await?;
    let sql = if has_description {
        state.db.q(&format!(
            "INSERT INTO {table} (alias_domain,target_domain,description,created,modified,active) \
             VALUES (?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,?)"
        ))
    } else {
        state.db.q(&format!(
            "INSERT INTO {table} (alias_domain,target_domain,created,modified,active) \
             VALUES (?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,?)"
        ))
    };
    let mut query = sqlx::query(&sql)
        .bind(&input.alias_domain)
        .bind(&input.target_domain);
    if has_description {
        query = query.bind(&input.description);
    }
    query
        .bind(input.active)
        .execute(state.db.pool())
        .await
        .map_err(|error| {
            if is_unique(&error) {
                AppError::conflict("Alias domain already exists")
            } else {
                error.into()
            }
        })?;
    state
        .db
        .log(
            &state.config,
            &session.username,
            &input.alias_domain,
            "create_alias_domain",
            &input.target_domain,
        )
        .await;
    Ok(Json(serde_json::json!({"ok": true})))
}

pub async fn update_domain(
    State(state): State<Arc<AppState>>,
    Path(path): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(mut input): Json<AliasDomainInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers)?;
    session.require_admin()?;
    let alias_domain = validation::domain(&path)?;
    input.alias_domain = validation::domain(&input.alias_domain)?;
    input.target_domain =
        validation::resolvable_domain(&state.config, &input.target_domain).await?;
    if input.alias_domain != alias_domain {
        return Err(AppError::bad_request(
            "Renaming alias domains is not supported",
        ));
    }
    if alias_domain == input.target_domain {
        return Err(AppError::bad_request(
            "Alias and target domains must differ",
        ));
    }
    session.require_domain(&alias_domain)?;
    session.require_domain(&input.target_domain)?;
    let table = state.db.table(Table::AliasDomain);
    let exists = state.db.q(&format!(
        "SELECT 1 FROM {table} WHERE alias_domain=? LIMIT 1"
    ));
    if sqlx::query(&exists)
        .bind(&alias_domain)
        .fetch_optional(state.db.pool())
        .await?
        .is_none()
    {
        return Err(AppError::not_found("Alias domain not found"));
    }
    ensure_real_domain(&state, &alias_domain).await?;
    ensure_real_domain(&state, &input.target_domain).await?;
    ensure_alias_domain_chain_safe(
        &state,
        &alias_domain,
        &input.target_domain,
        Some(&alias_domain),
    )
    .await?;

    let has_description = state
        .db
        .has_column(Table::AliasDomain, "description")
        .await?;
    let sql = if has_description {
        state.db.q(&format!(
            "UPDATE {table} SET target_domain=?,description=?,active=?,modified=CURRENT_TIMESTAMP WHERE alias_domain=?"
        ))
    } else {
        state.db.q(&format!(
            "UPDATE {table} SET target_domain=?,active=?,modified=CURRENT_TIMESTAMP WHERE alias_domain=?"
        ))
    };
    let mut query = sqlx::query(&sql).bind(&input.target_domain);
    if has_description {
        query = query.bind(&input.description);
    }
    query
        .bind(input.active)
        .bind(&alias_domain)
        .execute(state.db.pool())
        .await?;
    state
        .db
        .log(
            &state.config,
            &session.username,
            &alias_domain,
            "edit_alias_domain",
            &input.target_domain,
        )
        .await;
    Ok(Json(serde_json::json!({"ok": true})))
}

pub async fn remove_domain(
    State(state): State<Arc<AppState>>,
    Path(path): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers)?;
    session.require_admin()?;
    let alias_domain = validation::domain(&path)?;
    let table = state.db.table(Table::AliasDomain);
    let get = state.db.q(&format!(
        "SELECT target_domain FROM {table} WHERE alias_domain=?"
    ));
    let row = sqlx::query(&get)
        .bind(&alias_domain)
        .fetch_optional(state.db.pool())
        .await?
        .ok_or_else(|| AppError::not_found("Alias domain not found"))?;
    let target = row_string(&row, "target_domain");
    session.require_domain(&target)?;
    let sql = state
        .db
        .q(&format!("DELETE FROM {table} WHERE alias_domain=?"));
    sqlx::query(&sql)
        .bind(&alias_domain)
        .execute(state.db.pool())
        .await?;
    state
        .db
        .log(
            &state.config,
            &session.username,
            &alias_domain,
            "delete_alias_domain",
            &target,
        )
        .await;
    Ok(Json(serde_json::json!({"ok": true})))
}

async fn ensure_real_domain(state: &AppState, domain: &str) -> AppResult<()> {
    let table = state.db.table(Table::Domain);
    let sql = state.db.q(&format!(
        "SELECT 1 FROM {table} WHERE domain=? AND active=? LIMIT 1"
    ));
    if sqlx::query(&sql)
        .bind(domain)
        .bind(true)
        .fetch_optional(state.db.pool())
        .await?
        .is_none()
    {
        return Err(AppError::bad_request(format!(
            "Unknown or inactive domain: {domain}"
        )));
    }
    Ok(())
}

async fn ensure_alias_domain_chain_safe(
    state: &AppState,
    alias_domain: &str,
    target_domain: &str,
    current: Option<&str>,
) -> AppResult<()> {
    let table = state.db.table(Table::AliasDomain);
    let target_is_alias = state.db.q(&format!(
        "SELECT 1 FROM {table} WHERE alias_domain=? LIMIT 1"
    ));
    if sqlx::query(&target_is_alias)
        .bind(target_domain)
        .fetch_optional(state.db.pool())
        .await?
        .is_some()
    {
        return Err(AppError::conflict(
            "Target domain is itself an alias domain; chained alias domains are not supported",
        ));
    }

    let mut alias_is_target = format!("SELECT alias_domain FROM {table} WHERE target_domain=?");
    if current.is_some() {
        alias_is_target.push_str(" AND alias_domain<>?");
    }
    alias_is_target.push_str(" LIMIT 1");
    let alias_is_target = state.db.q(&alias_is_target);
    let mut query = sqlx::query(&alias_is_target).bind(alias_domain);
    if let Some(current) = current {
        query = query.bind(current);
    }
    if query.fetch_optional(state.db.pool()).await?.is_some() {
        return Err(AppError::conflict(
            "Alias domain is currently used as a target domain; chained alias domains are not supported",
        ));
    }
    Ok(())
}

fn require_alias_control(state: &AppState, session: &crate::auth::Session) -> AppResult<()> {
    if session.role.is_global() {
        if state.config.features.alias_control {
            Ok(())
        } else {
            Err(AppError::forbidden("Alias control is disabled"))
        }
    } else if state.config.features.alias_control_admin {
        Ok(())
    } else {
        Err(AppError::forbidden(
            "Alias control for domain administrators is disabled",
        ))
    }
}

fn protect_special_alias(
    state: &AppState,
    session: &crate::auth::Session,
    local: &str,
) -> AppResult<()> {
    if !session.role.is_global()
        && !state.config.features.special_alias_control
        && state.config.defaults.default_aliases.contains_key(local)
    {
        Err(AppError::forbidden(
            "Default/special aliases can only be edited by a global administrator",
        ))
    } else {
        Ok(())
    }
}

fn split_goto(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

fn vacation_destination(state: &AppState, address: &str) -> String {
    format!(
        "{}@{}",
        address.replace('@', "#"),
        state.config.defaults.vacation_domain
    )
}

async fn build_goto(state: &AppState, address: &str, input: &AliasInput) -> AppResult<Vec<String>> {
    let mut output = Vec::new();
    let internal_vacation = vacation_destination(state, address);
    for raw in &input.goto {
        let raw = raw.trim();
        // PostfixAdmin also permits a catch-all to forward the whole domain to
        // another domain using `@target.example`. Keep that compatibility only
        // for catch-all source aliases; regular aliases still require a normal
        // address or another explicitly allowed destination.
        let value = if address.starts_with('@') && raw.starts_with('@') {
            let target_domain = validation::resolvable_domain(
                &state.config,
                raw.trim_start_matches('@'),
            )
            .await?;
            format!("@{target_domain}")
        } else {
            validation::alias_destination_checked(
                &state.config,
                raw,
                state.config.security.allow_unsafe_alias_destinations,
            )
            .await?
        };
        // The vacation transport is an internal PostfixAdmin detail. Never let
        // alias editing expose, duplicate or remove it directly.
        if value.eq_ignore_ascii_case(&internal_vacation) {
            continue;
        }
        if state.config.features.emailcheck_localaliasonly
            && let Some((_, domain)) = value.rsplit_once('@')
        {
            let table = state.db.table(Table::Domain);
            let sql = state.db.q(&format!(
                "SELECT 1 FROM {table} WHERE domain=? AND active=? LIMIT 1"
            ));
            if sqlx::query(&sql)
                .bind(domain)
                .bind(true)
                .fetch_optional(state.db.pool())
                .await?
                .is_none()
            {
                return Err(AppError::bad_request(format!(
                    "Alias destinations must be hosted locally: {domain}"
                )));
            }
        }
        if !output.contains(&value) {
            output.push(value);
        }
    }

    let mailbox = state.db.table(Table::Mailbox);
    let sql = state
        .db
        .q(&format!("SELECT 1 FROM {mailbox} WHERE username=? LIMIT 1"));
    let is_mailbox = sqlx::query(&sql)
        .bind(address)
        .fetch_optional(state.db.pool())
        .await?
        .is_some();
    if is_mailbox
        && (input.store_and_forward || output.is_empty())
        && !output.iter().any(|value| value == address)
    {
        output.insert(0, address.to_string());
    }
    if output.is_empty() {
        return Err(AppError::bad_request(
            "At least one destination is required",
        ));
    }

    if state.config.features.vacation && state.db.has_table(Table::Vacation).await {
        let vacation = state.db.table(Table::Vacation);
        let sql = state.db.q(&format!(
            "SELECT 1 FROM {vacation} WHERE email=? AND active=? LIMIT 1"
        ));
        if sqlx::query(&sql)
            .bind(address)
            .bind(true)
            .fetch_optional(state.db.pool())
            .await?
            .is_some()
            && !output
                .iter()
                .any(|value| value.eq_ignore_ascii_case(&internal_vacation))
        {
            output.push(internal_vacation);
        }
    }
    Ok(output)
}

async fn enforce_alias_limit(state: &AppState, domain: &str) -> AppResult<()> {
    let domain_table = state.db.table(Table::Domain);
    let alias_table = state.db.table(Table::Alias);
    let sql = state.db.q(&format!(
        "SELECT aliases FROM {domain_table} WHERE domain=?"
    ));
    let row = sqlx::query(&sql)
        .bind(domain)
        .fetch_optional(state.db.pool())
        .await?
        .ok_or_else(|| AppError::not_found("Domain not found"))?;
    let limit = row_i64(&row, "aliases");
    if limit <= 0 {
        return Ok(());
    }
    let sql = state.db.q(&format!(
        "SELECT COUNT(*) AS n FROM {alias_table} WHERE domain=?"
    ));
    let row = sqlx::query(&sql)
        .bind(domain)
        .fetch_one(state.db.pool())
        .await?;
    if row_i64(&row, "n") >= limit {
        return Err(AppError::conflict("Domain alias limit reached"));
    }
    Ok(())
}

async fn alias_status(
    state: &AppState,
    session: &crate::auth::Session,
    address: &str,
    gotos: &[String],
) -> AppResult<Vec<String>> {
    if !state.config.features.show_status {
        return Ok(Vec::new());
    }

    let mut status = Vec::new();
    let alias_table = state.db.table(Table::Alias);
    let domain_table = state.db.table(Table::Domain);

    if state.config.features.show_undeliverable {
        let mut undeliverable = false;
        let mut external = false;
        for raw in gotos {
            let Ok(mut destination) = validation::email(raw) else {
                continue;
            };
            let (local, initial_domain) = destination
                .rsplit_once('@')
                .expect("validated email has domain");
            let local = local.to_string();
            let mut domain = initial_domain.to_string();
            if domain == state.config.defaults.vacation_domain
                || state
                    .config
                    .defaults
                    .show_undeliverable_exceptions
                    .iter()
                    .any(|item| item.eq_ignore_ascii_case(&domain))
            {
                continue;
            }

            if !session.role.is_global() && !session.can_manage_domain(&domain) {
                external = true;
                continue;
            }
            if session.role.is_global() {
                let sql = state.db.q(&format!(
                    "SELECT 1 FROM {domain_table} WHERE domain=? LIMIT 1"
                ));
                if sqlx::query(&sql)
                    .bind(&domain)
                    .fetch_optional(state.db.pool())
                    .await?
                    .is_none()
                {
                    external = true;
                    continue;
                }
            }

            if state.config.features.alias_domain && state.db.has_table(Table::AliasDomain).await {
                let alias_domain_table = state.db.table(Table::AliasDomain);
                let sql = state.db.q(&format!(
                    "SELECT target_domain FROM {alias_domain_table} WHERE alias_domain=? AND active=? LIMIT 1"
                ));
                if let Some(row) = sqlx::query(&sql)
                    .bind(&domain)
                    .bind(true)
                    .fetch_optional(state.db.pool())
                    .await?
                {
                    domain = row_string(&row, "target_domain");
                    if !session.role.is_global() && !session.can_manage_domain(&domain) {
                        external = true;
                        continue;
                    }
                    destination = format!("{local}@{domain}");
                }
            }

            let catch_all = format!("@{domain}");
            let base =
                recipient_delimiter_base(&destination, &state.config.defaults.recipient_delimiter);
            let sql = if base.is_some() {
                state.db.q(&format!(
                    "SELECT 1 FROM {alias_table} WHERE address=? OR address=? OR address=? LIMIT 1"
                ))
            } else {
                state.db.q(&format!(
                    "SELECT 1 FROM {alias_table} WHERE address=? OR address=? LIMIT 1"
                ))
            };
            let mut query = sqlx::query(&sql).bind(&destination).bind(&catch_all);
            if let Some(base) = base {
                query = query.bind(base);
            }
            if query.fetch_optional(state.db.pool()).await?.is_none() {
                undeliverable = true;
            }
        }
        if undeliverable {
            status.push("undeliverable".into());
        }
        if external {
            status.push("external".into());
        }
    }

    if state.config.features.show_vacation && state.db.has_table(Table::Vacation).await {
        let table = state.db.table(Table::Vacation);
        let sql = state.db.q(&format!(
            "SELECT 1 FROM {table} WHERE email=? AND active=? LIMIT 1"
        ));
        if sqlx::query(&sql)
            .bind(address)
            .bind(true)
            .fetch_optional(state.db.pool())
            .await?
            .is_some()
        {
            status.push("vacation".into());
        }
    }

    if state.config.features.show_disabled {
        let table = state.db.table(Table::Mailbox);
        let sql = state.db.q(&format!(
            "SELECT 1 FROM {table} WHERE username=? AND active=? LIMIT 1"
        ));
        if sqlx::query(&sql)
            .bind(address)
            .bind(false)
            .fetch_optional(state.db.pool())
            .await?
            .is_some()
        {
            status.push("disabled".into());
        }
    }

    if state.config.features.show_expired
        && state.config.features.password_expiration
        && state
            .db
            .has_column(Table::Mailbox, "password_expiry")
            .await?
        && state
            .db
            .has_column(Table::Domain, "password_expiry")
            .await?
    {
        let mailbox = state.db.table(Table::Mailbox);
        let domain = state.db.table(Table::Domain);
        let now = match state.db.dialect() {
            crate::db::Dialect::Sqlite => "datetime('now')",
            _ => "CURRENT_TIMESTAMP",
        };
        let sql = state.db.q(&format!(
            "SELECT 1 FROM {mailbox} m INNER JOIN {domain} d ON d.domain=m.domain \
             WHERE m.username=? AND m.password_expiry<={now} AND d.password_expiry>0 AND m.active=? LIMIT 1"
        ));
        if sqlx::query(&sql)
            .bind(address)
            .bind(true)
            .fetch_optional(state.db.pool())
            .await?
            .is_some()
        {
            status.push("expired".into());
        }
    }

    if state.config.features.show_popimap {
        let table = state.db.table(Table::Mailbox);
        let sql = state
            .db
            .q(&format!("SELECT 1 FROM {table} WHERE username=? LIMIT 1"));
        if sqlx::query(&sql)
            .bind(address)
            .fetch_optional(state.db.pool())
            .await?
            .is_some()
        {
            status.push("popimap".into());
        }
    }

    for custom_domain in &state.config.defaults.show_custom_domains {
        if gotos.iter().any(|goto| goto.contains(custom_domain)) {
            status.push(format!("custom:{custom_domain}"));
        }
    }
    Ok(status)
}

fn recipient_delimiter_base(address: &str, delimiter: &str) -> Option<String> {
    if delimiter.is_empty() {
        return None;
    }
    let (local, domain) = address.rsplit_once('@')?;
    let (base, _) = local.split_once(delimiter)?;
    if base.is_empty() {
        None
    } else {
        Some(format!("{base}@{domain}"))
    }
}

fn is_unique(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .is_some_and(|database_error| database_error.is_unique_violation())
}
