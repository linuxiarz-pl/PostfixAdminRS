//! `viewlog.php` – audit log with domain filter and paging.

use crate::{
    db::{Table, row_i64, row_string},
    error::AppResult,
    models::{ListQuery, LogEntry, Page},
    routes,
    state::AppState,
    validation,
};
use axum::{
    Json,
    extract::{Query, State},
};
use axum_extra::extract::cookie::CookieJar;
use std::sync::Arc;

pub async fn list(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    Query(query): Query<ListQuery>,
) -> AppResult<Json<Page<LogEntry>>> {
    let session = routes::session(&state, &jar).await?;
    session.require_admin()?;
    let (limit, offset, page, page_size) = query.paging(50);
    let empty = || {
        Json(Page {
            items: Vec::new(),
            total: 0,
            page,
            page_size,
        })
    };
    if !state.config.features.logging || !state.db.has_table(Table::Log).await {
        return Ok(empty());
    }
    let table = state.db.table(Table::Log);
    let mut where_sql = String::from(" WHERE 1=1");
    let mut binds: Vec<String> = Vec::new();
    match query.domain.as_deref().filter(|d| !d.is_empty()) {
        Some(raw) => {
            let domain = validation::domain(raw)?;
            session.require_domain(&domain)?;
            where_sql.push_str(" AND domain=?");
            binds.push(domain);
        }
        None if !session.role.is_global() => {
            // "All domains" for a domain admin = all of his domains.
            let domains = routes::scoped_domains(&session);
            if domains.is_empty() {
                return Ok(empty());
            }
            where_sql.push_str(" AND domain IN (");
            where_sql.push_str(&vec!["?"; domains.len()].join(","));
            where_sql.push(')');
            binds.extend(domains);
        }
        None => {}
    }
    if let Some(search) = query.search() {
        let pattern = crate::db::like_pattern(&search);
        where_sql.push_str(
            " AND (LOWER(username) LIKE ? ESCAPE '!' OR LOWER(action) LIKE ? ESCAPE '!' OR LOWER(data) LIKE ? ESCAPE '!')",
        );
        binds.extend([pattern.clone(), pattern.clone(), pattern]);
    }
    let count_sql = state
        .db
        .q(&format!("SELECT COUNT(*) AS n FROM {table}{where_sql}"));
    let mut count = sqlx::query(&count_sql);
    for b in &binds {
        count = count.bind(b.as_str());
    }
    let total = row_i64(&count.fetch_one(state.db.pool()).await?, "n");
    let ts = state.db.cast_text("timestamp");
    let mut sql = format!(
        "SELECT {ts} AS timestamp,username,domain,action,data FROM {table}{where_sql} ORDER BY timestamp DESC"
    );
    if limit.is_some() {
        sql.push_str(" LIMIT ? OFFSET ?");
    }
    let sql = state.db.q(&sql);
    let mut q = sqlx::query(&sql);
    for b in &binds {
        q = q.bind(b.as_str());
    }
    if let Some(limit) = limit {
        q = q.bind(limit).bind(offset);
    }
    let rows = q.fetch_all(state.db.pool()).await?;
    Ok(Json(Page {
        items: rows.iter().map(map).collect(),
        total,
        page,
        page_size,
    }))
}

fn map(r: &sqlx::any::AnyRow) -> LogEntry {
    LogEntry {
        timestamp: row_string(r, "timestamp"),
        username: row_string(r, "username"),
        domain: row_string(r, "domain"),
        action: row_string(r, "action"),
        data: row_string(r, "data"),
    }
}
