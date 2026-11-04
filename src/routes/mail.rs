use std::{collections::BTreeSet, sync::Arc};

use axum::{Json, extract::State, http::HeaderMap};
use axum_extra::extract::cookie::CookieJar;

use crate::{
    db::{Table, row_string},
    error::{AppError, AppResult},
    mailer,
    models::{BroadcastInput, SendMailInput},
    routes,
    state::AppState,
    validation,
};

pub async fn send(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<SendMailInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    session.require_admin()?;
    if !state.config.features.sendmail {
        return Err(AppError::forbidden("Send mail is disabled"));
    }
    if !session.role.is_global() && !state.config.features.sendmail_all_admins {
        return Err(AppError::forbidden(
            "Send mail is restricted to global administrators",
        ));
    }

    let to = validation::email(&input.to)?;
    if !session.role.is_global() {
        let (_, domain) = to.rsplit_once('@').expect("validated email has domain");
        session.require_domain(domain)?;
    }

    mailer::send_text(
        &state.config,
        &session.username,
        &to,
        &input.subject,
        &input.body,
    )
    .await?;
    let domain = to.rsplit_once('@').map(|(_, d)| d).unwrap_or("");
    state
        .db
        .log(&state.config, &session.username, domain, "send_mail", &to)
        .await;
    Ok(Json(serde_json::json!({"ok": true})))
}

pub async fn broadcast(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<BroadcastInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    session.require_admin()?;
    if !state.config.features.sendmail {
        return Err(AppError::forbidden("Broadcast mail is disabled"));
    }
    if !session.role.is_global() && !state.config.features.sendmail_all_admins {
        return Err(AppError::forbidden(
            "Broadcast is restricted to global administrators",
        ));
    }
    if input.name.trim().is_empty()
        || input.subject.trim().is_empty()
        || input.message.trim().is_empty()
    {
        return Err(AppError::bad_request(
            "Sender name, subject and message are required",
        ));
    }

    let domains = selected_domains(&state, &session, &input.domains).await?;
    if domains.is_empty() {
        return Err(AppError::bad_request("Select at least one domain"));
    }

    let mut recipients = BTreeSet::new();
    let mailbox_table = state.db.table(Table::Mailbox);
    let mailbox_sql = state.db.q(&format!(
        "SELECT username FROM {mailbox_table} WHERE domain=? AND active=? ORDER BY username"
    ));

    for domain in &domains {
        let rows = sqlx::query(&mailbox_sql)
            .bind(domain)
            .bind(true)
            .fetch_all(state.db.pool())
            .await?;
        for row in rows {
            let address = row_string(&row, "username");
            if let Ok(address) = validation::email(&address) {
                recipients.insert(address);
            }
        }
    }

    if !input.mailboxes_only {
        let alias_table = state.db.table(Table::Alias);
        let alias_sql = state.db.q(&format!(
            "SELECT goto FROM {alias_table} WHERE domain=? AND active=? ORDER BY address"
        ));
        for domain in &domains {
            let rows = sqlx::query(&alias_sql)
                .bind(domain)
                .bind(true)
                .fetch_all(state.db.pool())
                .await?;
            for row in rows {
                for raw in row_string(&row, "goto").split(',') {
                    if let Ok(address) = validation::email(raw.trim()) {
                        recipients.insert(address);
                    }
                }
            }
        }
    }

    let mut sent = 0usize;
    let mut failed = 0usize;
    for to in recipients {
        match mailer::send_text_named(
            &state.config,
            &session.username,
            Some(input.name.trim()),
            &to,
            &input.subject,
            &input.message,
        )
        .await
        {
            Ok(()) => sent += 1,
            Err(error) => {
                failed += 1;
                tracing::warn!(%error, %to, "broadcast delivery failed");
            }
        }
    }

    for domain in &domains {
        state
            .db
            .log(
                &state.config,
                &session.username,
                domain,
                "broadcast_message",
                &input.name,
            )
            .await;
    }

    Ok(Json(serde_json::json!({
        "ok": failed == 0,
        "sent": sent,
        "failed": failed
    })))
}

async fn selected_domains(
    state: &AppState,
    session: &crate::auth::Session,
    requested: &[String],
) -> AppResult<Vec<String>> {
    if !requested.is_empty() {
        let mut domains = Vec::with_capacity(requested.len());
        for raw in requested {
            let domain = validation::domain(raw)?;
            session.require_domain(&domain)?;
            if !domains.contains(&domain) {
                domains.push(domain);
            }
        }
        return Ok(domains);
    }

    if !session.role.is_global() {
        return Ok(session
            .allowed_domains
            .iter()
            .filter(|domain| domain.as_str() != "ALL")
            .cloned()
            .collect());
    }

    let table = state.db.table(Table::Domain);
    let sql = state.db.q(&format!(
        "SELECT domain FROM {table} WHERE domain<>? AND active=? ORDER BY domain"
    ));
    let rows = sqlx::query(&sql)
        .bind("ALL")
        .bind(true)
        .fetch_all(state.db.pool())
        .await?;
    Ok(rows.iter().map(|row| row_string(row, "domain")).collect())
}
