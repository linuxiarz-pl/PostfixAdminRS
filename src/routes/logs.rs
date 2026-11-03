use crate::{
    db::{Table, row_string},
    error::AppResult,
    models::LogEntry,
    routes,
    state::AppState,
    validation,
};
use axum::{
    Json,
    extract::{Query, State},
};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;
use std::sync::Arc;
#[derive(Deserialize)]
pub struct Filter {
    pub domain: Option<String>,
    pub limit: Option<usize>,
}
pub async fn list(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    Query(f): Query<Filter>,
) -> AppResult<Json<Vec<LogEntry>>> {
    let s = routes::session(&state, &jar)?;
    s.require_admin()?;
    if !state.config.features.logging {
        return Ok(Json(Vec::new()));
    }
    let t = state.db.table(Table::Log);
    let ts = state.db.cast_text("timestamp");
    let mut qsql = format!("SELECT {ts} AS timestamp,username,domain,action,data FROM {t}");
    let mut bind = None;
    if let Some(raw) = f.domain {
        let d = validation::domain(&raw)?;
        s.require_domain(&d)?;
        qsql.push_str(" WHERE domain=?");
        bind = Some(d);
    } else if !s.role.is_global() {
        let ds: Vec<_> = s
            .allowed_domains
            .iter()
            .filter(|d| d.as_str() != "ALL")
            .cloned()
            .collect();
        if ds.is_empty() {
            return Ok(Json(Vec::new()));
        }
        qsql.push_str(" WHERE domain IN (");
        qsql.push_str(&vec!["?"; ds.len()].join(","));
        qsql.push(')');
        let sql = state.db.q(&(qsql + " ORDER BY timestamp DESC"));
        let mut q = sqlx::query(&sql);
        for d in ds {
            q = q.bind(d);
        }
        let rows = q.fetch_all(state.db.pool()).await?;
        return Ok(Json(
            rows.iter()
                .take(f.limit.unwrap_or(200).min(1000))
                .map(map)
                .collect(),
        ));
    }
    qsql.push_str(" ORDER BY timestamp DESC");
    let sql = state.db.q(&qsql);
    let mut q = sqlx::query(&sql);
    if let Some(b) = bind {
        q = q.bind(b);
    }
    let rows = q.fetch_all(state.db.pool()).await?;
    Ok(Json(
        rows.iter()
            .take(f.limit.unwrap_or(200).min(1000))
            .map(map)
            .collect(),
    ))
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
