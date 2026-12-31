//! Aliases and alias domains – port of PostfixAdmin's `AliasHandler` and
//! `AliasdomainHandler`.

use std::{collections::HashSet, sync::Arc};

use axum::{
    Json,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use axum_extra::extract::cookie::CookieJar;
use once_cell::sync::Lazy;
use regex::Regex;
use serde::Deserialize;

use crate::{
    auth::Session,
    db::{Table, like_pattern, row_bool, row_i64, row_opt_string, row_string},
    error::{AppError, AppResult},
    limits::DomainProps,
    models::{
        AccountKind, AliasDomainInput, AliasDomainSummary, AliasInput, AliasSummary, ListQuery,
        Page,
    },
    routes,
    state::AppState,
    validation,
};

/// PostfixAdmin accepts a bare local system account (e.g. `root`) as target.
static LOCAL_ACCOUNT: Lazy<Regex> = Lazy::new(|| Regex::new(r"^[a-z0-9]+$").expect("valid regex"));

// ---------------------------------------------------------------------------
// shared helpers (also used by mailboxes/vacation)
// ---------------------------------------------------------------------------

pub(crate) fn split_goto(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

/// `user@example.com` -> `user#example.com@<vacation_domain>`
pub(crate) fn vacation_destination(state: &AppState, address: &str) -> String {
    format!(
        "{}@{}",
        address.replace('@', "#"),
        state.config.defaults.vacation_domain
    )
}

/// Who may edit the alias of a mailbox (its forwarding)?
/// * mailbox user: `edit_alias`, own mailbox only
/// * global admin: `alias_control`
/// * domain admin: `alias_control_admin`
pub(crate) fn require_mailbox_alias_control(
    state: &AppState,
    session: &Session,
    username: &str,
) -> AppResult<()> {
    let f = &state.config.features;
    if session.kind == AccountKind::User {
        if !f.edit_alias || !session.username.eq_ignore_ascii_case(username) {
            return Err(AppError::forbidden("Editing the forwarding is not allowed"));
        }
        return Ok(());
    }
    let (_, domain) = username
        .rsplit_once('@')
        .ok_or_else(|| AppError::bad_request("Invalid address"))?;
    session.require_domain(domain)?;
    let allowed = if session.role.is_global() {
        f.alias_control
    } else {
        f.alias_control_admin
    };
    if !allowed {
        return Err(AppError::forbidden(
            "Editing mailbox aliases is disabled for your role (alias_control / alias_control_admin)",
        ));
    }
    Ok(())
}

/// Validate a list of alias targets (`AliasHandler::_validate_goto`).
/// With `reject_self` an alias pointing at itself is an error; otherwise
/// (mailbox forwarding) the own address is dropped silently.
pub(crate) async fn validate_destinations(
    state: &AppState,
    address: &str,
    raw: &[String],
    reject_self: bool,
) -> AppResult<Vec<String>> {
    let internal_vacation = vacation_destination(state, address);
    let catch_all_source = address.starts_with('@');
    let mut out: Vec<String> = Vec::new();
    let mut local_domains: Option<HashSet<String>> = None;
    for item in raw.iter().flat_map(|v| v.split([',', '\n', ' '])) {
        let item = item.trim();
        if item.is_empty() || item.eq_ignore_ascii_case(&internal_vacation) {
            continue;
        }
        let value = if catch_all_source && item.starts_with('@') {
            // domain-wide forward, only allowed for catch-all aliases
            let domain = validation::resolvable_domain(&state.config, &item[1..]).await?;
            format!("@{domain}")
        } else if item.contains('@') {
            validation::alias_destination_checked(
                &state.config,
                item,
                state.config.security.allow_unsafe_alias_destinations,
            )
            .await?
            .to_ascii_lowercase()
        } else if LOCAL_ACCOUNT.is_match(item) {
            item.to_string()
        } else {
            validation::alias_destination(
                item,
                state.config.security.allow_unsafe_alias_destinations,
            )
            .map_err(|_| AppError::bad_request(format!("Invalid destination address: {item}")))?
        };
        if value.eq_ignore_ascii_case(address) {
            if reject_self {
                return Err(AppError::bad_request(format!(
                    "{value}: an alias must not point to itself"
                )));
            }
            continue;
        }
        if state.config.features.emailcheck_localaliasonly
            && let Some((_, domain)) = value.rsplit_once('@')
        {
            if local_domains.is_none() {
                local_domains = Some(all_domains(state).await?.into_iter().collect());
            }
            if !local_domains
                .as_ref()
                .is_some_and(|set| set.contains(&domain.to_ascii_lowercase()))
            {
                return Err(AppError::bad_request(format!(
                    "You may only make aliases to domains hosted on this server. {domain} is a remote domain name."
                )));
            }
        }
        if !out
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&value))
        {
            out.push(value);
        }
    }
    Ok(out)
}

/// Keep the internal vacation target if the mailbox has an active vacation.
pub(crate) async fn append_vacation_if_active(
    state: &AppState,
    address: &str,
    goto: &mut Vec<String>,
) -> AppResult<()> {
    if !state.config.features.vacation || !state.db.has_table(Table::Vacation).await {
        return Ok(());
    }
    let vacation = state.db.table(Table::Vacation);
    let sql = state.db.q(&format!(
        "SELECT 1 FROM {vacation} WHERE email=? AND active=? LIMIT 1"
    ));
    let active = sqlx::query(&sql)
        .bind(address)
        .bind(true)
        .fetch_optional(state.db.pool())
        .await?
        .is_some();
    let target = vacation_destination(state, address);
    if active && !goto.iter().any(|g| g.eq_ignore_ascii_case(&target)) {
        goto.push(target);
    }
    Ok(())
}

async fn all_domains(state: &AppState) -> AppResult<Vec<String>> {
    let domain = state.db.table(Table::Domain);
    let rows = sqlx::query(&format!(
        "SELECT domain FROM {domain} WHERE domain <> 'ALL'"
    ))
    .fetch_all(state.db.pool())
    .await?;
    Ok(rows
        .iter()
        .map(|r| row_string(r, "domain").to_ascii_lowercase())
        .collect())
}

fn is_special_alias(state: &AppState, local: &str) -> bool {
    state
        .config
        .defaults
        .default_aliases
        .keys()
        .any(|name| name.eq_ignore_ascii_case(local))
}

/// Aliases listed in `default_aliases` are read-only for domain admins unless
/// `special_alias_control` is enabled.
fn can_edit_special(state: &AppState, session: &Session, local: &str) -> bool {
    session.role.is_global()
        || state.config.features.special_alias_control
        || !is_special_alias(state, local)
}

fn protect_special_alias(state: &AppState, session: &Session, local: &str) -> AppResult<()> {
    if can_edit_special(state, session, local) {
        Ok(())
    } else {
        Err(AppError::forbidden(
            "Default/special aliases can only be edited by a global administrator",
        ))
    }
}

async fn is_mailbox(state: &AppState, address: &str) -> AppResult<bool> {
    let mailbox = state.db.table(Table::Mailbox);
    let sql = state
        .db
        .q(&format!("SELECT 1 FROM {mailbox} WHERE username=? LIMIT 1"));
    Ok(sqlx::query(&sql)
        .bind(address)
        .fetch_optional(state.db.pool())
        .await?
        .is_some())
}

// ---------------------------------------------------------------------------
// aliases
// ---------------------------------------------------------------------------

pub async fn list(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    Query(query): Query<ListQuery>,
) -> AppResult<Json<Page<AliasSummary>>> {
    let session = routes::session(&state, &jar).await?;
    let (limit, offset, page, page_size) = query.paging(state.config.defaults.page_size);
    let empty = || {
        Json(Page {
            items: Vec::new(),
            total: 0,
            page,
            page_size,
        })
    };
    let db = &state.db;
    let alias = db.table(Table::Alias);
    let mailbox = db.table(Table::Mailbox);
    let has_description = db.has_column(Table::Alias, "description").await?;
    let has_modified = db.has_column(Table::Alias, "modified").await?;
    let description = if has_description {
        "a.description"
    } else {
        "'' AS description"
    };
    let modified = if has_modified {
        format!("{} AS modified", db.cast_text("a.modified"))
    } else {
        "NULL AS modified".into()
    };
    let active = db.flag("a.active", "active");
    let is_mailbox = db.flag(
        "CASE WHEN m.username IS NULL THEN 0 ELSE 1 END",
        "is_mailbox",
    );
    let mut where_sql = String::from(" WHERE 1=1");
    let mut binds: Vec<String> = Vec::new();
    let mut bool_filter: Option<bool> = None;

    if session.kind == AccountKind::User {
        if !state.config.features.edit_alias {
            return Ok(empty());
        }
        where_sql.push_str(" AND a.address=?");
        binds.push(session.username.clone());
    } else {
        // Admin alias lists exclude mailbox aliases (PostfixAdmin).
        where_sql.push_str(" AND m.username IS NULL");
        let search = query.search();
        if let Some(raw) = query.domain.as_deref().filter(|d| !d.is_empty()) {
            let domain = validation::domain(raw)?;
            session.require_domain(&domain)?;
            where_sql.push_str(" AND a.domain=?");
            binds.push(domain);
        } else if !session.role.is_global() {
            let domains = routes::scoped_domains(&session);
            if domains.is_empty() {
                return Ok(empty());
            }
            where_sql.push_str(" AND a.domain IN (");
            where_sql.push_str(&vec!["?"; domains.len()].join(","));
            where_sql.push(')');
            binds.extend(domains);
        }
        if let Some(search) = search {
            let pattern = like_pattern(&search);
            where_sql.push_str(
                " AND (LOWER(a.address) LIKE ? ESCAPE '!' OR LOWER(a.goto) LIKE ? ESCAPE '!')",
            );
            binds.push(pattern.clone());
            binds.push(pattern);
        }
        match query.status.as_deref() {
            Some("active") => {
                where_sql.push_str(" AND a.active=?");
                bool_filter = Some(true);
            }
            Some("inactive") => {
                where_sql.push_str(" AND a.active=?");
                bool_filter = Some(false);
            }
            _ => {}
        }
    }

    let from = format!("FROM {alias} a LEFT JOIN {mailbox} m ON m.username=a.address");
    let count_sql = db.q(&format!("SELECT COUNT(*) AS n {from}{where_sql}"));
    let mut count_query = sqlx::query(&count_sql);
    for b in &binds {
        count_query = count_query.bind(b.as_str());
    }
    if let Some(flag) = bool_filter {
        count_query = count_query.bind(flag);
    }
    let total = row_i64(&count_query.fetch_one(db.pool()).await?, "n");

    let mut sql = format!(
        "SELECT a.address,a.goto AS goto_value,a.domain,{active},{description},{modified},{is_mailbox} {from}{where_sql} ORDER BY a.domain, a.address"
    );
    if limit.is_some() {
        sql.push_str(" LIMIT ? OFFSET ?");
    }
    let sql = db.q(&sql);
    let mut list_query = sqlx::query(&sql);
    for b in &binds {
        list_query = list_query.bind(b.as_str());
    }
    if let Some(flag) = bool_filter {
        list_query = list_query.bind(flag);
    }
    if let Some(limit) = limit {
        list_query = list_query.bind(limit).bind(offset);
    }
    let rows = list_query.fetch_all(db.pool()).await?;
    let ctx = StatusContext::load(&state, &session).await?;
    let mut items = Vec::with_capacity(rows.len());
    for row in &rows {
        let address = row_string(row, "address");
        let raw_goto = split_goto(&row_string(row, "goto_value"));
        let status = alias_status(&state, &ctx, &address, &raw_goto).await?;
        let internal_vacation = vacation_destination(&state, &address);
        let goto: Vec<String> = raw_goto
            .into_iter()
            .filter(|value| !value.eq_ignore_ascii_case(&internal_vacation))
            .collect();
        let local = address.split('@').next().unwrap_or("").to_string();
        let mailbox_alias = row_bool(row, "is_mailbox");
        let editable =
            session.kind == AccountKind::User || can_edit_special(&state, &session, &local);
        items.push(AliasSummary {
            goto,
            domain: row_string(row, "domain"),
            description: row_string(row, "description"),
            active: row_bool(row, "active"),
            is_mailbox: mailbox_alias,
            technical: is_special_alias(&state, &local),
            status,
            catch_all: local.is_empty(),
            can_edit: editable,
            can_delete: editable && !mailbox_alias && session.kind != AccountKind::User,
            modified: row_opt_string(row, "modified"),
            address,
        });
    }
    Ok(Json(Page {
        items,
        total,
        page,
        page_size,
    }))
}

fn parse_alias_address(input: &AliasInput) -> AppResult<(String, String)> {
    match input.address.as_deref().filter(|a| !a.trim().is_empty()) {
        Some(address) => {
            let address = validation::alias_address(&address.to_ascii_lowercase())?;
            let (local, domain) = address.rsplit_once('@').expect("validated alias address");
            Ok((local.to_string(), domain.to_string()))
        }
        None => {
            let domain = validation::domain(&input.domain)?;
            let raw = input
                .local_part
                .as_deref()
                .ok_or_else(|| AppError::bad_request("The alias name (local part) is required"))?
                .trim()
                .to_ascii_lowercase();
            if raw == "*" || raw.is_empty() {
                // catch-all: PostfixAdmin stores `@domain`, not `*@domain`
                Ok((String::new(), domain))
            } else {
                Ok((validation::local_part(&raw)?, domain))
            }
        }
    }
}

pub async fn create(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<AliasInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    session.require_admin()?;
    let (local, domain) = parse_alias_address(&input)?;
    let domain = validation::resolvable_domain(&state.config, &domain).await?;
    session.require_domain(&domain)?;
    let address = format!("{local}@{domain}");
    protect_special_alias(&state, &session, &local)?;
    let props = DomainProps::require(&state, &domain).await?;
    props.ensure_alias_allowed()?;

    let table = state.db.table(Table::Alias);
    let check = state
        .db
        .q(&format!("SELECT 1 FROM {table} WHERE address=? LIMIT 1"));
    if sqlx::query(&check)
        .bind(&address)
        .fetch_optional(state.db.pool())
        .await?
        .is_some()
        || is_mailbox(&state, &address).await?
    {
        return Err(AppError::conflict("This address already exists"));
    }
    let goto =
        validate_destinations(&state, &address, input.goto.as_deref().unwrap_or(&[]), true).await?;
    if goto.is_empty() {
        return Err(AppError::bad_request(
            "At least one destination is required",
        ));
    }
    let description = input
        .description
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_string();
    if description.chars().count() > 255 {
        return Err(AppError::bad_request("Description is too long"));
    }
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
    let mut query = sqlx::query(&sql)
        .bind(&address)
        .bind(&goto_value)
        .bind(&domain);
    if has_description {
        query = query.bind(&description);
    }
    query
        .bind(input.active.unwrap_or(true))
        .execute(state.db.pool())
        .await?;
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
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    let address = validation::alias_address(&path_address.to_ascii_lowercase())?;
    let (local, domain) = address.rsplit_once('@').expect("validated alias");
    // Permissions first: 403 and 404 must not reveal which foreign aliases exist.
    if session.kind == AccountKind::User {
        if !session.username.eq_ignore_ascii_case(&address) {
            return Err(AppError::forbidden("Alias is outside this account"));
        }
    } else {
        session.require_domain(domain)?;
    }
    if let Some(new_address) = input.address.as_deref().filter(|a| !a.is_empty())
        && validation::alias_address(&new_address.to_ascii_lowercase())? != address
    {
        return Err(AppError::bad_request("Renaming aliases is not supported"));
    }
    let table = state.db.table(Table::Alias);
    let has_description = state.db.has_column(Table::Alias, "description").await?;
    let description_expr = if has_description {
        "description"
    } else {
        "'' AS description"
    };
    let active_expr = state.db.flag("active", "active");
    let sql = state.db.q(&format!(
        "SELECT goto,{description_expr},{active_expr} FROM {table} WHERE address=?"
    ));
    let current = sqlx::query(&sql)
        .bind(&address)
        .fetch_optional(state.db.pool())
        .await?
        .ok_or_else(|| AppError::not_found("Alias does not exist"))?;
    let mailbox_alias = is_mailbox(&state, &address).await?;

    if mailbox_alias {
        // The alias of a mailbox is its forwarding; it has its own permission
        // model and keeps "deliver to mailbox" as stored unless changed.
        require_mailbox_alias_control(&state, &session, &address)?;
        let current_goto = split_goto(&row_string(&current, "goto"));
        let keep_mailbox = current_goto
            .iter()
            .any(|g| g.eq_ignore_ascii_case(&address));
        let wanted = input.goto.clone().unwrap_or_else(|| current_goto.clone());
        let deliver = keep_mailbox || wanted.iter().any(|g| g.eq_ignore_ascii_case(&address));
        let mut goto = validate_destinations(&state, &address, &wanted, false).await?;
        if deliver {
            goto.insert(0, address.clone());
        }
        if goto.is_empty() {
            return Err(AppError::bad_request(
                "At least one destination is required",
            ));
        }
        append_vacation_if_active(&state, &address, &mut goto).await?;
        let sql = state.db.q(&format!(
            "UPDATE {table} SET goto=?,modified=CURRENT_TIMESTAMP WHERE address=?"
        ));
        sqlx::query(&sql)
            .bind(goto.join(","))
            .bind(&address)
            .execute(state.db.pool())
            .await?;
    } else {
        if session.kind == AccountKind::User {
            return Err(AppError::forbidden("Alias is outside this account"));
        }
        session.require_domain(domain)?;
        protect_special_alias(&state, &session, local)?;
        let goto = match &input.goto {
            Some(list) => validate_destinations(&state, &address, list, true).await?,
            None => split_goto(&row_string(&current, "goto")),
        };
        if goto.is_empty() {
            return Err(AppError::bad_request(
                "At least one destination is required",
            ));
        }
        let description = input
            .description
            .clone()
            .unwrap_or_else(|| row_string(&current, "description"));
        if description.chars().count() > 255 {
            return Err(AppError::bad_request("Description is too long"));
        }
        let active = input.active.unwrap_or_else(|| row_bool(&current, "active"));
        let sql = if has_description {
            state.db.q(&format!(
                "UPDATE {table} SET goto=?,description=?,active=?,modified=CURRENT_TIMESTAMP WHERE address=?"
            ))
        } else {
            state.db.q(&format!(
                "UPDATE {table} SET goto=?,active=?,modified=CURRENT_TIMESTAMP WHERE address=?"
            ))
        };
        let mut query = sqlx::query(&sql).bind(goto.join(","));
        if has_description {
            query = query.bind(description.trim().to_string());
        }
        query
            .bind(active)
            .bind(&address)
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
            &address,
        )
        .await;
    Ok(Json(serde_json::json!({"ok": true})))
}

#[derive(Deserialize)]
pub struct ActiveInput {
    pub active: bool,
}

/// `editactive.php?table=alias`
pub async fn set_active(
    State(state): State<Arc<AppState>>,
    Path(path_address): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<ActiveInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    session.require_admin()?;
    let address = validation::alias_address(&path_address.to_ascii_lowercase())?;
    let (local, domain) = address.rsplit_once('@').expect("validated alias");
    session.require_domain(domain)?;
    protect_special_alias(&state, &session, local)?;
    if is_mailbox(&state, &address).await? {
        return Err(AppError::conflict(
            "The alias of a mailbox is activated together with the mailbox",
        ));
    }
    let table = state.db.table(Table::Alias);
    let sql = state.db.q(&format!(
        "UPDATE {table} SET active=?,modified=CURRENT_TIMESTAMP WHERE address=?"
    ));
    if sqlx::query(&sql)
        .bind(input.active)
        .bind(&address)
        .execute(state.db.pool())
        .await?
        .rows_affected()
        == 0
    {
        return Err(AppError::not_found("Alias does not exist"));
    }
    state
        .db
        .log(
            &state.config,
            &session.username,
            domain,
            "edit_alias_state",
            &format!(
                "{address}: {}",
                if input.active { "active" } else { "inactive" }
            ),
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
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    session.require_admin()?;
    let address = validation::alias_address(&path_address.to_ascii_lowercase())?;
    let (local, domain) = address.rsplit_once('@').expect("validated alias");
    session.require_domain(domain)?;
    delete_one(&state, &session, &address, local, domain).await?;
    Ok(Json(serde_json::json!({"ok": true})))
}

async fn delete_one(
    state: &AppState,
    session: &Session,
    address: &str,
    local: &str,
    domain: &str,
) -> AppResult<()> {
    protect_special_alias(state, session, local)?;
    if is_mailbox(state, address).await? {
        return Err(AppError::conflict(
            "The alias of a mailbox can only be deleted together with the mailbox",
        ));
    }
    let table = state.db.table(Table::Alias);
    let sql = state.db.q(&format!("DELETE FROM {table} WHERE address=?"));
    if sqlx::query(&sql)
        .bind(address)
        .execute(state.db.pool())
        .await?
        .rows_affected()
        != 1
    {
        return Err(AppError::not_found("Alias does not exist"));
    }
    state
        .db
        .log(
            &state.config,
            &session.username,
            domain,
            "delete_alias",
            address,
        )
        .await;
    Ok(())
}

/// `delete-inactive.php` – delete all inactive (non-mailbox, non-protected)
/// aliases of one domain.
pub async fn delete_inactive(
    State(state): State<Arc<AppState>>,
    Path(path_domain): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    session.require_admin()?;
    let domain = validation::domain(&path_domain)?;
    session.require_domain(&domain)?;
    let alias = state.db.table(Table::Alias);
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
        let local = address.split('@').next().unwrap_or("").to_string();
        match delete_one(&state, &session, &address, &local, &domain).await {
            Ok(()) => deleted += 1,
            Err(_) => skipped += 1,
        }
    }
    Ok(Json(
        serde_json::json!({"ok": true, "deleted": deleted, "skipped": skipped}),
    ))
}

// ---------------------------------------------------------------------------
// status (gen_show_status)
// ---------------------------------------------------------------------------

struct StatusContext {
    /// Domains the current admin may see (PostfixAdmin `$allowed_domains`).
    allowed: HashSet<String>,
}

impl StatusContext {
    async fn load(state: &AppState, session: &Session) -> AppResult<Self> {
        let allowed = if session.role.is_global() {
            all_domains(state).await?.into_iter().collect()
        } else {
            session
                .allowed_domains
                .iter()
                .map(|d| d.to_ascii_lowercase())
                .collect()
        };
        Ok(Self { allowed })
    }
}

async fn alias_status(
    state: &AppState,
    ctx: &StatusContext,
    address: &str,
    gotos: &[String],
) -> AppResult<Vec<String>> {
    let f = &state.config.features;
    if !f.show_status {
        return Ok(Vec::new());
    }
    let mut status = Vec::new();
    let alias_table = state.db.table(Table::Alias);
    let delimiter = &state.config.defaults.recipient_delimiter;

    if f.show_undeliverable {
        let mut undeliverable = false;
        let mut external = false;
        for raw in gotos {
            let Some((local, domain)) = raw.trim().rsplit_once('@') else {
                continue;
            };
            let mut domain = domain.to_ascii_lowercase();
            if domain == state.config.defaults.vacation_domain.to_ascii_lowercase()
                || state
                    .config
                    .defaults
                    .show_undeliverable_exceptions
                    .iter()
                    .any(|item| item.eq_ignore_ascii_case(&domain))
            {
                continue;
            }
            if !ctx.allowed.contains(&domain) {
                external = true;
                continue;
            }
            let mut destination = raw.trim().to_ascii_lowercase();
            if f.alias_domain && state.db.has_table(Table::AliasDomain).await {
                let ad = state.db.table(Table::AliasDomain);
                let sql = state.db.q(&format!(
                    "SELECT target_domain FROM {ad} WHERE alias_domain=? AND active=? LIMIT 1"
                ));
                if let Some(row) = sqlx::query(&sql)
                    .bind(&domain)
                    .bind(true)
                    .fetch_optional(state.db.pool())
                    .await?
                {
                    domain = row_string(&row, "target_domain").to_ascii_lowercase();
                    if !ctx.allowed.contains(&domain) {
                        external = true;
                        continue;
                    }
                    destination = format!("{local}@{domain}");
                }
            }
            let catch_all = format!("@{domain}");
            let base = recipient_delimiter_base(&destination, delimiter);
            let sql = state.db.q(&format!(
                "SELECT 1 FROM {alias_table} WHERE address=? OR address=? OR address=? LIMIT 1"
            ));
            if sqlx::query(&sql)
                .bind(&destination)
                .bind(&catch_all)
                .bind(&base)
                .fetch_optional(state.db.pool())
                .await?
                .is_none()
            {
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

    if f.show_vacation && state.db.has_table(Table::Vacation).await {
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

    if f.show_disabled {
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

    if f.show_expired
        && f.password_expiration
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

    // POP/IMAP: the address appears in its own goto (also via recipient delimiter).
    if f.show_popimap
        && gotos.iter().any(|g| {
            g.eq_ignore_ascii_case(address)
                || recipient_delimiter_base(g, delimiter).eq_ignore_ascii_case(address)
        })
    {
        status.push("popimap".into());
    }

    for custom_domain in &state.config.defaults.show_custom_domains {
        if gotos
            .iter()
            .any(|goto| goto.contains(custom_domain.as_str()))
        {
            status.push(format!("custom:{custom_domain}"));
        }
    }
    Ok(status)
}

/// Remove a recipient extension. Each character of `delimiters` is an
/// alternative delimiter (Postfix `recipient_delimiter` semantics, as in
/// PostfixAdmin master).
pub(crate) fn recipient_delimiter_base(address: &str, delimiters: &str) -> String {
    if delimiters.is_empty() {
        return address.to_string();
    }
    let Some((local, domain)) = address.rsplit_once('@') else {
        return address.to_string();
    };
    match local.find(|c: char| delimiters.contains(c)) {
        Some(position) => format!("{}@{domain}", &local[..position]),
        None => address.to_string(),
    }
}

// ---------------------------------------------------------------------------
// alias domains
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
pub struct AliasDomainQuery {
    pub domain: Option<String>,
}

pub async fn list_domains(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    Query(query): Query<AliasDomainQuery>,
) -> AppResult<Json<Vec<AliasDomainSummary>>> {
    let session = routes::session(&state, &jar).await?;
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
    let modified = format!("{} AS modified", state.db.cast_text("modified"));
    let filter = match query.domain.as_deref().filter(|d| !d.is_empty()) {
        Some(d) => Some(validation::domain(d)?),
        None => None,
    };
    let mut sql =
        format!("SELECT alias_domain,target_domain,{description},{active},{modified} FROM {table}");
    if filter.is_some() {
        sql.push_str(" WHERE alias_domain=? OR target_domain=?");
    }
    sql.push_str(" ORDER BY alias_domain");
    let sql = state.db.q(&sql);
    let mut q = sqlx::query(&sql);
    if let Some(d) = &filter {
        q = q.bind(d.as_str()).bind(d.as_str());
    }
    let rows = q.fetch_all(state.db.pool()).await?;
    let values = rows
        .iter()
        .filter_map(|row| {
            let alias_domain = row_string(row, "alias_domain");
            let target = row_string(row, "target_domain");
            if session.can_manage_domain(&alias_domain) || session.can_manage_domain(&target) {
                Some(AliasDomainSummary {
                    alias_domain,
                    target_domain: target,
                    description: row_string(row, "description"),
                    active: row_bool(row, "active"),
                    modified: row_opt_string(row, "modified"),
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
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    session.require_admin()?;
    if !state.config.features.alias_domain {
        return Err(AppError::forbidden("Alias domains are disabled"));
    }
    input.alias_domain = validation::domain(&input.alias_domain)?;
    input.target_domain = validation::domain(&input.target_domain)?;
    if input.alias_domain == input.target_domain {
        return Err(AppError::bad_request(
            "An alias domain cannot point to itself",
        ));
    }
    // Both must be domains of this administrator (enum options in PostfixAdmin).
    session.require_domain(&input.alias_domain)?;
    session.require_domain(&input.target_domain)?;
    ensure_domain_exists(&state, &input.alias_domain).await?;
    ensure_domain_exists(&state, &input.target_domain).await?;
    ensure_alias_domain_chain_safe(&state, &input.alias_domain, &input.target_domain, None).await?;
    if input.description.chars().count() > 255 {
        return Err(AppError::bad_request("Description is too long"));
    }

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
        query = query.bind(input.description.trim().to_string());
    }
    query
        .bind(input.active)
        .execute(state.db.pool())
        .await
        .map_err(|error| {
            if is_unique(&error) {
                AppError::conflict("This domain is already an alias domain")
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
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    session.require_admin()?;
    let alias_domain = validation::domain(&path)?;
    input.target_domain = validation::domain(&input.target_domain)?;
    if !input.alias_domain.is_empty() && validation::domain(&input.alias_domain)? != alias_domain {
        return Err(AppError::bad_request(
            "Renaming alias domains is not supported",
        ));
    }
    if alias_domain == input.target_domain {
        return Err(AppError::bad_request(
            "An alias domain cannot point to itself",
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
        return Err(AppError::not_found("Alias domain does not exist"));
    }
    ensure_domain_exists(&state, &input.target_domain).await?;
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
        query = query.bind(input.description.trim().to_string());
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

/// `editactive.php?table=aliasdomain`
pub async fn set_domain_active(
    State(state): State<Arc<AppState>>,
    Path(path): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<ActiveInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    session.require_admin()?;
    let alias_domain = validation::domain(&path)?;
    session.require_domain(&alias_domain)?;
    let table = state.db.table(Table::AliasDomain);
    let sql = state.db.q(&format!(
        "UPDATE {table} SET active=?,modified=CURRENT_TIMESTAMP WHERE alias_domain=?"
    ));
    if sqlx::query(&sql)
        .bind(input.active)
        .bind(&alias_domain)
        .execute(state.db.pool())
        .await?
        .rows_affected()
        == 0
    {
        return Err(AppError::not_found("Alias domain does not exist"));
    }
    state
        .db
        .log(
            &state.config,
            &session.username,
            &alias_domain,
            "edit_alias_domain_state",
            &format!(
                "{alias_domain}: {}",
                if input.active { "active" } else { "inactive" }
            ),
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
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    session.require_admin()?;
    let alias_domain = validation::domain(&path)?;
    session.require_domain(&alias_domain)?;
    let table = state.db.table(Table::AliasDomain);
    let get = state.db.q(&format!(
        "SELECT target_domain FROM {table} WHERE alias_domain=?"
    ));
    let row = sqlx::query(&get)
        .bind(&alias_domain)
        .fetch_optional(state.db.pool())
        .await?
        .ok_or_else(|| AppError::not_found("Alias domain does not exist"))?;
    let target = row_string(&row, "target_domain");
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

async fn ensure_domain_exists(state: &AppState, domain: &str) -> AppResult<()> {
    let table = state.db.table(Table::Domain);
    let sql = state
        .db
        .q(&format!("SELECT 1 FROM {table} WHERE domain=? LIMIT 1"));
    if sqlx::query(&sql)
        .bind(domain)
        .fetch_optional(state.db.pool())
        .await?
        .is_none()
    {
        return Err(AppError::bad_request(format!("Unknown domain: {domain}")));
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
            "The target domain is itself an alias domain; chained alias domains are not supported",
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
            "This domain is already the target of another alias domain",
        ));
    }
    Ok(())
}

fn is_unique(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .is_some_and(|database_error| database_error.is_unique_violation())
}

#[cfg(test)]
mod tests {
    use super::recipient_delimiter_base;

    #[test]
    fn recipient_delimiter_is_a_character_set() {
        assert_eq!(
            recipient_delimiter_base("john+tag@example.com", "+-"),
            "john@example.com"
        );
        assert_eq!(
            recipient_delimiter_base("john-tag+x@example.com", "+-"),
            "john@example.com"
        );
        assert_eq!(
            recipient_delimiter_base("john@example.com", "+"),
            "john@example.com"
        );
        assert_eq!(
            recipient_delimiter_base("john+x@example.com", ""),
            "john+x@example.com"
        );
    }
}
