use std::{process::Stdio, sync::Arc};

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use axum_extra::extract::cookie::CookieJar;
use serde::Serialize;
use tokio::{io::AsyncWriteExt, process::Command};

use crate::{
    db::{Table, row_i64, row_string},
    error::{AppError, AppResult},
    models::{DkimKeyInput, DkimKeySummary, DkimSigningInput},
    routes::{self, rspamd_dkim},
    state::AppState,
    validation,
};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct DkimDnsRecord {
    pub source: String,
    pub domain: String,
    pub selector: String,
    pub name: String,
    pub value: String,
    pub record: String,
}

impl DkimDnsRecord {
    pub(crate) fn from_value(source: &str, domain: &str, selector: &str, value: &str) -> Self {
        let value = value.trim().trim_matches('"').to_string();
        let name = format!("{selector}._domainkey.{domain}");
        let escaped = value.replace('"', "\\\"");
        Self {
            source: source.to_string(),
            domain: domain.to_string(),
            selector: selector.to_string(),
            name: name.clone(),
            value,
            record: format!("{name} IN TXT \"{escaped}\""),
        }
    }

    pub(crate) fn from_complete(source: &str, domain: &str, selector: &str, record: &str) -> Self {
        let name = format!("{selector}._domainkey.{domain}");
        Self {
            source: source.to_string(),
            domain: domain.to_string(),
            selector: selector.to_string(),
            name,
            value: extract_txt_value(record).unwrap_or_else(|| record.trim().to_string()),
            record: record.trim().to_string(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct DkimDnsResponse {
    read_only: bool,
    records: Vec<DkimDnsRecord>,
    warnings: Vec<String>,
}

pub async fn dns_records(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
) -> AppResult<Json<DkimDnsResponse>> {
    let session = routes::session(&state, &jar).await?;
    if !session.role.is_admin() && !state.config.dkim.user_read_only {
        return Err(AppError::forbidden(
            "DKIM read-only view is disabled for mailbox users",
        ));
    }

    let domains: Vec<String> = session
        .allowed_domains
        .iter()
        .filter(|domain| domain.as_str() != "ALL")
        .map(|domain| domain.to_ascii_lowercase())
        .collect();
    let mut records = Vec::new();
    let mut warnings = Vec::new();

    if state.config.features.dkim && state.db.has_table(Table::Dkim).await {
        let table = state.db.table(Table::Dkim);
        let rows = sqlx::query(&format!(
            "SELECT domain_name,selector,public_key FROM {table} ORDER BY domain_name,selector"
        ))
        .fetch_all(state.db.pool())
        .await?;
        for row in rows {
            let domain = row_string(&row, "domain_name").to_ascii_lowercase();
            if !session.role.is_global() && !domains.iter().any(|item| item == &domain) {
                continue;
            }
            let selector = row_string(&row, "selector");
            let public_key = row_string(&row, "public_key");
            if let Some(value) = public_key_to_dns_value(&public_key) {
                records.push(DkimDnsRecord::from_value(
                    "postfixadmin",
                    &domain,
                    &selector,
                    &value,
                ));
            }
        }
    }

    if state.config.rspamd_dkim.enabled {
        match rspamd_dkim::read_only_dns_records(&state.config.rspamd_dkim, &domains).await {
            Ok(mut values) => records.append(&mut values),
            Err(_) => warnings
                .push("Rspamd DKIM records are not readable on this application node".to_string()),
        }
    }

    records.sort_by(|a, b| {
        (&a.domain, &a.selector, &a.source).cmp(&(&b.domain, &b.selector, &b.source))
    });
    records
        .dedup_by(|a, b| a.domain == b.domain && a.selector == b.selector && a.record == b.record);

    Ok(Json(DkimDnsResponse {
        read_only: !session.role.is_admin() || state.config.database.read_only,
        records,
        warnings,
    }))
}

pub async fn list_keys(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
) -> AppResult<Json<Vec<DkimKeySummary>>> {
    let session = routes::session(&state, &jar).await?;
    dkim_role(&state, &session)?;
    if !state.db.has_table(Table::Dkim).await {
        return Ok(Json(Vec::new()));
    }
    let table = state.db.table(Table::Dkim);
    let rows = sqlx::query(&format!(
        "SELECT id,domain_name,description,selector,private_key,public_key FROM {table} ORDER BY domain_name,selector"
    ))
    .fetch_all(state.db.pool())
    .await?;
    Ok(Json(
        rows.iter()
            .filter(|row| session.can_manage_domain(&row_string(row, "domain_name")))
            .map(|row| DkimKeySummary {
                id: row_i64(row, "id"),
                domain_name: row_string(row, "domain_name"),
                description: row_string(row, "description"),
                selector: row_string(row, "selector"),
                public_key: row_string(row, "public_key"),
                has_private_key: !row_string(row, "private_key").is_empty(),
            })
            .collect(),
    ))
}

pub async fn create_key(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(mut input): Json<DkimKeyInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    dkim_role(&state, &session)?;
    input.domain_name = validation::domain(&input.domain_name)?;
    session.require_domain(&input.domain_name)?;
    validate_selector(&input.selector)?;
    let (private, public) = match (input.private_key.take(), input.public_key.take()) {
        (Some(private), Some(public)) => (private, public),
        (None, None) => generate_keypair().await?,
        _ => {
            return Err(AppError::bad_request(
                "Provide both private_key and public_key, or neither to auto-generate",
            ));
        }
    };
    if private.len() > 32768 || public.len() > 32768 {
        return Err(AppError::bad_request("DKIM key is too large"));
    }
    let table = state.db.table(Table::Dkim);
    let query = state.db.q(&format!(
        "INSERT INTO {table} (domain_name,description,selector,private_key,public_key,created,modified) VALUES (?,?,?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)"
    ));
    sqlx::query(&query)
        .bind(&input.domain_name)
        .bind(&input.description)
        .bind(&input.selector)
        .bind(private)
        .bind(public)
        .execute(state.db.pool())
        .await?;
    state
        .db
        .log(
            &state.config,
            &session.username,
            &input.domain_name,
            "create_dkim_entry",
            &input.description,
        )
        .await;
    Ok(Json(serde_json::json!({"ok":true})))
}

pub async fn update_key(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(mut input): Json<DkimKeyInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    dkim_role(&state, &session)?;
    let table = state.db.table(Table::Dkim);
    let get = state.db.q(&format!(
        "SELECT domain_name,private_key,public_key FROM {table} WHERE id=?"
    ));
    let row = sqlx::query(&get)
        .bind(id)
        .fetch_optional(state.db.pool())
        .await?
        .ok_or_else(|| AppError::not_found("DKIM key not found"))?;
    session.require_domain(&row_string(&row, "domain_name"))?;
    input.domain_name = validation::domain(&input.domain_name)?;
    session.require_domain(&input.domain_name)?;
    validate_selector(&input.selector)?;
    let private = input
        .private_key
        .take()
        .unwrap_or_else(|| row_string(&row, "private_key"));
    let public = input
        .public_key
        .take()
        .unwrap_or_else(|| row_string(&row, "public_key"));
    let query = state.db.q(&format!(
        "UPDATE {table} SET domain_name=?,description=?,selector=?,private_key=?,public_key=?,modified=CURRENT_TIMESTAMP WHERE id=?"
    ));
    sqlx::query(&query)
        .bind(&input.domain_name)
        .bind(&input.description)
        .bind(&input.selector)
        .bind(private)
        .bind(public)
        .bind(id)
        .execute(state.db.pool())
        .await?;
    Ok(Json(serde_json::json!({"ok":true})))
}

pub async fn remove_key(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    dkim_role(&state, &session)?;
    let table = state.db.table(Table::Dkim);
    let get = state.db.q(&format!(
        "SELECT domain_name,description FROM {table} WHERE id=?"
    ));
    let row = sqlx::query(&get)
        .bind(id)
        .fetch_optional(state.db.pool())
        .await?
        .ok_or_else(|| AppError::not_found("DKIM key not found"))?;
    let domain = row_string(&row, "domain_name");
    session.require_domain(&domain)?;
    let query = state.db.q(&format!("DELETE FROM {table} WHERE id=?"));
    sqlx::query(&query)
        .bind(id)
        .execute(state.db.pool())
        .await?;
    state
        .db
        .log(
            &state.config,
            &session.username,
            &domain,
            "delete_dkim_entry",
            &row_string(&row, "description"),
        )
        .await;
    Ok(Json(serde_json::json!({"ok":true})))
}

pub async fn list_signing(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
) -> AppResult<Json<Vec<serde_json::Value>>> {
    let session = routes::session(&state, &jar).await?;
    dkim_role(&state, &session)?;
    let signing = state.db.table(Table::DkimSigning);
    let keys = state.db.table(Table::Dkim);
    if !state.db.has_table(Table::DkimSigning).await {
        return Ok(Json(Vec::new()));
    }
    let rows = sqlx::query(&format!(
        "SELECT s.id,s.author,s.dkim_id,k.domain_name,k.selector,k.description FROM {signing} s LEFT JOIN {keys} k ON k.id=s.dkim_id ORDER BY k.domain_name,k.selector,s.author"
    ))
    .fetch_all(state.db.pool())
    .await?;
    Ok(Json(
        rows.iter()
            .filter_map(|row| {
                let author = row_string(row, "author");
                let domain = author
                    .rsplit_once('@')
                    .map(|(_, d)| d.to_string())
                    .unwrap_or_else(|| author.clone());
                if !session.can_manage_domain(&domain) {
                    return None;
                }
                Some(serde_json::json!({
                    "id": row_i64(row,"id"),
                    "author": author,
                    "dkim_id": row_i64(row,"dkim_id"),
                    "domain_name": row_string(row,"domain_name"),
                    "selector": row_string(row,"selector"),
                    "description": row_string(row,"description")
                }))
            })
            .collect(),
    ))
}

pub async fn create_signing(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<DkimSigningInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    dkim_role(&state, &session)?;
    let author = validate_author(&input.author)?;
    let domain = author.rsplit_once('@').map(|(_, d)| d).unwrap_or(&author);
    session.require_domain(domain)?;
    require_key_scope(&state, &session, input.dkim_id).await?;
    let table = state.db.table(Table::DkimSigning);
    let query = state.db.q(&format!(
        "INSERT INTO {table} (author,dkim_id,created,modified) VALUES (?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)"
    ));
    sqlx::query(&query)
        .bind(&author)
        .bind(input.dkim_id)
        .execute(state.db.pool())
        .await?;
    state
        .db
        .log(
            &state.config,
            &session.username,
            domain,
            "create_dkim_signing_entry",
            &author,
        )
        .await;
    Ok(Json(serde_json::json!({"ok":true})))
}

pub async fn update_signing(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<DkimSigningInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    dkim_role(&state, &session)?;
    let table = state.db.table(Table::DkimSigning);
    let get = state
        .db
        .q(&format!("SELECT author FROM {table} WHERE id=?"));
    let row = sqlx::query(&get)
        .bind(id)
        .fetch_optional(state.db.pool())
        .await?
        .ok_or_else(|| AppError::not_found("DKIM signing record not found"))?;
    let old = row_string(&row, "author");
    let old_domain = old.rsplit_once('@').map(|(_, d)| d).unwrap_or(&old);
    session.require_domain(old_domain)?;
    let author = validate_author(&input.author)?;
    let domain = author.rsplit_once('@').map(|(_, d)| d).unwrap_or(&author);
    session.require_domain(domain)?;
    require_key_scope(&state, &session, input.dkim_id).await?;
    let query = state.db.q(&format!(
        "UPDATE {table} SET author=?,dkim_id=?,modified=CURRENT_TIMESTAMP WHERE id=?"
    ));
    sqlx::query(&query)
        .bind(&author)
        .bind(input.dkim_id)
        .bind(id)
        .execute(state.db.pool())
        .await?;
    Ok(Json(serde_json::json!({"ok":true})))
}

pub async fn remove_signing(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    dkim_role(&state, &session)?;
    let table = state.db.table(Table::DkimSigning);
    let get = state
        .db
        .q(&format!("SELECT author FROM {table} WHERE id=?"));
    let row = sqlx::query(&get)
        .bind(id)
        .fetch_optional(state.db.pool())
        .await?
        .ok_or_else(|| AppError::not_found("DKIM signing record not found"))?;
    let author = row_string(&row, "author");
    let domain = author.rsplit_once('@').map(|(_, d)| d).unwrap_or(&author);
    session.require_domain(domain)?;
    let query = state.db.q(&format!("DELETE FROM {table} WHERE id=?"));
    sqlx::query(&query)
        .bind(id)
        .execute(state.db.pool())
        .await?;
    Ok(Json(serde_json::json!({"ok":true})))
}

fn dkim_role(state: &AppState, session: &crate::auth::Session) -> AppResult<()> {
    if !state.config.features.dkim {
        return Err(AppError::forbidden("DKIM management is disabled"));
    }
    if state.config.features.dkim_all_admins {
        session.require_admin()
    } else {
        session.require_global()
    }
}

fn validate_selector(selector: &str) -> AppResult<()> {
    if selector.is_empty()
        || selector.len() > 63
        || !selector
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Err(AppError::bad_request("Invalid DKIM selector"))
    } else {
        Ok(())
    }
}

fn validate_author(value: &str) -> AppResult<String> {
    if value.contains('@') {
        validation::email(value)
    } else {
        validation::domain(value)
    }
}

async fn require_key_scope(
    state: &AppState,
    session: &crate::auth::Session,
    id: i64,
) -> AppResult<()> {
    let table = state.db.table(Table::Dkim);
    let query = state
        .db
        .q(&format!("SELECT domain_name FROM {table} WHERE id=?"));
    let row = sqlx::query(&query)
        .bind(id)
        .fetch_optional(state.db.pool())
        .await?
        .ok_or_else(|| AppError::bad_request("Unknown DKIM key"))?;
    session.require_domain(&row_string(&row, "domain_name"))
}

async fn generate_keypair() -> AppResult<(String, String)> {
    let output = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await?;
    if !output.status.success() {
        return Err(AppError::config(format!(
            "openssl key generation failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let private = String::from_utf8(output.stdout)
        .map_err(|_| AppError::config("openssl returned non-UTF8 private key"))?;
    let mut child = Command::new("openssl")
        .args(["pkey", "-pubout"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(private.as_bytes()).await?;
    }
    let output = child.wait_with_output().await?;
    if !output.status.success() {
        return Err(AppError::config(format!(
            "openssl public key extraction failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let public = String::from_utf8(output.stdout)
        .map_err(|_| AppError::config("openssl returned non-UTF8 public key"))?;
    Ok((private.trim().into(), public.trim().into()))
}

fn public_key_to_dns_value(public_key: &str) -> Option<String> {
    let value = public_key.trim();
    if value.is_empty() {
        return None;
    }
    if value.to_ascii_lowercase().contains("v=dkim1") && value.to_ascii_lowercase().contains("p=") {
        return Some(
            extract_txt_value(value).unwrap_or_else(|| value.trim_matches('"').to_string()),
        );
    }
    let encoded: String = value
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("-----BEGIN") && !line.starts_with("-----END"))
        .collect();
    if encoded.is_empty() {
        None
    } else {
        Some(format!("v=DKIM1; k=rsa; p={encoded}"))
    }
}

fn extract_txt_value(record: &str) -> Option<String> {
    let trimmed = record.trim();
    let start = trimmed.find('"')? + 1;
    let end = trimmed.rfind('"')?;
    if end <= start {
        return None;
    }
    Some(trimmed[start..end].replace("\\\"", "\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_public_key_becomes_dns_value() {
        let pem = "-----BEGIN PUBLIC KEY-----\nABC123\nDEF456\n-----END PUBLIC KEY-----";
        assert_eq!(
            public_key_to_dns_value(pem).as_deref(),
            Some("v=DKIM1; k=rsa; p=ABC123DEF456")
        );
    }

    #[test]
    fn dns_record_is_complete() {
        let record =
            DkimDnsRecord::from_value("rspamd", "example.org", "mail", "v=DKIM1; k=rsa; p=ABC");
        assert_eq!(record.name, "mail._domainkey.example.org");
        assert_eq!(
            record.record,
            "mail._domainkey.example.org IN TXT \"v=DKIM1; k=rsa; p=ABC\""
        );
    }
}
