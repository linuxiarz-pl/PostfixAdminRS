use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use axum_extra::extract::cookie::CookieJar;

use crate::{
    db::{Table, row_bool, row_i64, row_opt_i64, row_opt_string, row_string},
    error::{AppError, AppResult},
    models::{FetchmailInput, FetchmailSummary},
    routes,
    state::AppState,
    validation,
};

#[derive(Clone, Copy)]
struct FetchmailColumns {
    domain: bool,
    src_port: bool,
    usessl: bool,
    sslcertck: bool,
    sslcertpath: bool,
    sslfingerprint: bool,
    created: bool,
    modified: bool,
    active: bool,
}

impl FetchmailColumns {
    async fn detect(state: &AppState) -> AppResult<Self> {
        Ok(Self {
            domain: state.db.has_column(Table::Fetchmail, "domain").await?,
            src_port: state.db.has_column(Table::Fetchmail, "src_port").await?,
            usessl: state.db.has_column(Table::Fetchmail, "usessl").await?,
            sslcertck: state.db.has_column(Table::Fetchmail, "sslcertck").await?,
            sslcertpath: state.db.has_column(Table::Fetchmail, "sslcertpath").await?,
            sslfingerprint: state
                .db
                .has_column(Table::Fetchmail, "sslfingerprint")
                .await?,
            created: state.db.has_column(Table::Fetchmail, "created").await?,
            modified: state.db.has_column(Table::Fetchmail, "modified").await?,
            active: state.db.has_column(Table::Fetchmail, "active").await?,
        })
    }
}

pub async fn list(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
) -> AppResult<Json<Vec<FetchmailSummary>>> {
    let session = routes::session(&state, &jar).await?;
    if !state.config.features.fetchmail {
        return Ok(Json(Vec::new()));
    }
    let columns = FetchmailColumns::detect(&state).await?;
    let table = state.db.table(Table::Fetchmail);
    let domain = if columns.domain {
        "domain"
    } else {
        "'' AS domain"
    };
    let port = if columns.src_port {
        "src_port"
    } else {
        "NULL AS src_port"
    };
    let fetchall = state.db.flag("fetchall", "fetchall");
    let keep = state.db.flag("keep", "keep");
    let usessl = if columns.usessl {
        state.db.flag("usessl", "usessl")
    } else {
        "0 AS usessl".into()
    };
    let sslcertck = if columns.sslcertck {
        state.db.flag("sslcertck", "sslcertck")
    } else {
        "0 AS sslcertck".into()
    };
    let sslcertpath = if columns.sslcertpath {
        "sslcertpath"
    } else {
        "'' AS sslcertpath"
    };
    let sslfingerprint = if columns.sslfingerprint {
        "sslfingerprint"
    } else {
        "'' AS sslfingerprint"
    };
    let active = if columns.active {
        state.db.flag("active", "active")
    } else {
        "1 AS active".into()
    };
    let sql = format!(
        "SELECT id,{domain},mailbox,src_server,{port},src_auth,src_user,src_folder,poll_time,{fetchall},{keep},protocol,\
         {usessl},{sslcertck},{sslcertpath},{sslfingerprint},extra_options,returned_text,mda,{active} \
         FROM {table} ORDER BY mailbox,id"
    );
    let rows = sqlx::query(&sql).fetch_all(state.db.pool()).await?;
    let values = rows
        .iter()
        .filter(|row| {
            let mailbox = row_string(row, "mailbox");
            if session.role.is_admin() {
                mailbox
                    .rsplit_once('@')
                    .is_some_and(|(_, domain)| session.can_manage_domain(domain))
            } else {
                mailbox == session.username
            }
        })
        .map(map)
        .collect();
    Ok(Json(values))
}

pub async fn create(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<FetchmailInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    require(&state, &session, &input.mailbox)?;
    let mailbox = validation::email(&input.mailbox)?;
    let (_, domain) = mailbox.rsplit_once('@').expect("validated email");
    assert_mailbox(&state, &mailbox).await?;
    validate(&state, &input, true)?;

    let columns = FetchmailColumns::detect(&state).await?;
    let table = state.db.table(Table::Fetchmail);
    let mut names = Vec::new();
    let mut values = Vec::new();
    if columns.domain {
        names.push("domain");
        values.push("?");
    }
    names.extend(["mailbox", "src_server"]);
    values.extend(["?", "?"]);
    if columns.src_port {
        names.push("src_port");
        values.push("?");
    }
    names.extend([
        "src_auth",
        "src_user",
        "src_password",
        "src_folder",
        "poll_time",
        "fetchall",
        "keep",
        "protocol",
    ]);
    values.extend(["?", "?", "?", "?", "?", "?", "?", "?"]);
    if columns.usessl {
        names.push("usessl");
        values.push("?");
    }
    if columns.sslcertck {
        names.push("sslcertck");
        values.push("?");
    }
    if columns.sslcertpath {
        names.push("sslcertpath");
        values.push("?");
    }
    if columns.sslfingerprint {
        names.push("sslfingerprint");
        values.push("?");
    }
    names.extend(["extra_options", "returned_text", "mda", "date"]);
    values.extend(["?", "?", "?", "CURRENT_TIMESTAMP"]);
    if columns.created {
        names.push("created");
        values.push("CURRENT_TIMESTAMP");
    }
    if columns.modified {
        names.push("modified");
        values.push("CURRENT_TIMESTAMP");
    }
    if columns.active {
        names.push("active");
        values.push("?");
    }

    let sql = state.db.q(&format!(
        "INSERT INTO {table} ({}) VALUES ({})",
        names.join(","),
        values.join(",")
    ));
    let mut query = sqlx::query(&sql);
    if columns.domain {
        query = query.bind(domain);
    }
    query = query.bind(&mailbox).bind(&input.src_server);
    if columns.src_port {
        query = query.bind(input.src_port.unwrap_or(0));
    }
    query = query
        .bind(input.src_auth.as_deref().unwrap_or("password"))
        .bind(&input.src_user)
        .bind(encode_src_password(&input.src_password))
        .bind(&input.src_folder)
        .bind(input.poll_time)
        .bind(input.fetchall)
        .bind(input.keep)
        .bind(input.protocol.as_deref().unwrap_or("POP3"));
    if columns.usessl {
        query = query.bind(input.usessl);
    }
    if columns.sslcertck {
        query = query.bind(input.sslcertck);
    }
    if columns.sslcertpath {
        query = query.bind(&input.sslcertpath);
    }
    if columns.sslfingerprint {
        query = query.bind(&input.sslfingerprint);
    }
    query = query.bind(&input.extra_options).bind("").bind(&input.mda);
    if columns.active {
        query = query.bind(input.active);
    }
    query.execute(state.db.pool()).await?;

    state
        .db
        .log(
            &state.config,
            &session.username,
            domain,
            "create_fetchmail",
            &mailbox,
        )
        .await;
    Ok(Json(serde_json::json!({"ok": true})))
}

pub async fn update(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<FetchmailInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    let table = state.db.table(Table::Fetchmail);
    let get = state
        .db
        .q(&format!("SELECT mailbox FROM {table} WHERE id=?"));
    let row = sqlx::query(&get)
        .bind(id)
        .fetch_optional(state.db.pool())
        .await?
        .ok_or_else(|| AppError::not_found("Fetchmail record not found"))?;
    let old = row_string(&row, "mailbox");
    require(&state, &session, &old)?;
    let mailbox = validation::email(&input.mailbox)?;
    require(&state, &session, &mailbox)?;
    assert_mailbox(&state, &mailbox).await?;
    validate(&state, &input, false)?;
    let (_, domain) = mailbox.rsplit_once('@').expect("validated email");

    let columns = FetchmailColumns::detect(&state).await?;
    let mut sets = Vec::new();
    if columns.domain {
        sets.push("domain=?");
    }
    sets.extend(["mailbox=?", "src_server=?"]);
    if columns.src_port {
        sets.push("src_port=?");
    }
    sets.extend(["src_auth=?", "src_user=?"]);
    if !input.src_password.is_empty() {
        sets.push("src_password=?");
    }
    sets.extend([
        "src_folder=?",
        "poll_time=?",
        "fetchall=?",
        "keep=?",
        "protocol=?",
    ]);
    if columns.usessl {
        sets.push("usessl=?");
    }
    if columns.sslcertck {
        sets.push("sslcertck=?");
    }
    if columns.sslcertpath {
        sets.push("sslcertpath=?");
    }
    if columns.sslfingerprint {
        sets.push("sslfingerprint=?");
    }
    sets.extend(["extra_options=?", "mda=?"]);
    if columns.modified {
        sets.push("modified=CURRENT_TIMESTAMP");
    }
    if columns.active {
        sets.push("active=?");
    }

    let sql = state
        .db
        .q(&format!("UPDATE {table} SET {} WHERE id=?", sets.join(",")));
    let mut query = sqlx::query(&sql);
    if columns.domain {
        query = query.bind(domain);
    }
    query = query.bind(&mailbox).bind(&input.src_server);
    if columns.src_port {
        query = query.bind(input.src_port.unwrap_or(0));
    }
    query = query
        .bind(input.src_auth.as_deref().unwrap_or("password"))
        .bind(&input.src_user);
    if !input.src_password.is_empty() {
        query = query.bind(encode_src_password(&input.src_password));
    }
    query = query
        .bind(&input.src_folder)
        .bind(input.poll_time)
        .bind(input.fetchall)
        .bind(input.keep)
        .bind(input.protocol.as_deref().unwrap_or("POP3"));
    if columns.usessl {
        query = query.bind(input.usessl);
    }
    if columns.sslcertck {
        query = query.bind(input.sslcertck);
    }
    if columns.sslcertpath {
        query = query.bind(&input.sslcertpath);
    }
    if columns.sslfingerprint {
        query = query.bind(&input.sslfingerprint);
    }
    query = query.bind(&input.extra_options).bind(&input.mda);
    if columns.active {
        query = query.bind(input.active);
    }
    query.bind(id).execute(state.db.pool()).await?;
    Ok(Json(serde_json::json!({"ok": true})))
}

pub async fn remove(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    let table = state.db.table(Table::Fetchmail);
    let get = state
        .db
        .q(&format!("SELECT mailbox FROM {table} WHERE id=?"));
    let row = sqlx::query(&get)
        .bind(id)
        .fetch_optional(state.db.pool())
        .await?
        .ok_or_else(|| AppError::not_found("Fetchmail record not found"))?;
    require(&state, &session, &row_string(&row, "mailbox"))?;
    let sql = state.db.q(&format!("DELETE FROM {table} WHERE id=?"));
    sqlx::query(&sql).bind(id).execute(state.db.pool()).await?;
    Ok(Json(serde_json::json!({"ok": true})))
}

fn require(state: &AppState, session: &crate::auth::Session, mailbox: &str) -> AppResult<()> {
    if !state.config.features.fetchmail {
        return Err(AppError::forbidden("Fetchmail is disabled"));
    }
    let email = validation::email(mailbox)?;
    if session.role.is_admin() {
        let (_, domain) = email.rsplit_once('@').expect("validated email");
        session.require_domain(domain)
    } else if email == session.username {
        Ok(())
    } else {
        Err(AppError::forbidden("Mailbox is outside this account"))
    }
}

fn validate(state: &AppState, input: &FetchmailInput, creating: bool) -> AppResult<()> {
    if input.poll_time < 1 {
        return Err(AppError::bad_request("poll_time must be positive"));
    }
    if input.src_server.trim().is_empty() || input.src_user.trim().is_empty() {
        return Err(AppError::bad_request("Source server and user are required"));
    }
    if creating && input.src_password.is_empty() {
        return Err(AppError::bad_request("Source password is required"));
    }
    if !state.config.features.fetchmail_extra_options
        && (!input.extra_options.trim().is_empty() || !input.mda.trim().is_empty())
    {
        return Err(AppError::forbidden(
            "fetchmail extra options/MDA are disabled",
        ));
    }
    Ok(())
}

async fn assert_mailbox(state: &AppState, username: &str) -> AppResult<()> {
    let table = state.db.table(Table::Mailbox);
    let sql = state
        .db
        .q(&format!("SELECT 1 FROM {table} WHERE username=? LIMIT 1"));
    if sqlx::query(&sql)
        .bind(username)
        .fetch_optional(state.db.pool())
        .await?
        .is_none()
    {
        Err(AppError::bad_request("Target mailbox does not exist"))
    } else {
        Ok(())
    }
}

fn map(row: &sqlx::any::AnyRow) -> FetchmailSummary {
    FetchmailSummary {
        id: row_i64(row, "id"),
        domain: row_string(row, "domain"),
        mailbox: row_string(row, "mailbox"),
        src_server: row_string(row, "src_server"),
        src_port: row_opt_i64(row, "src_port"),
        src_auth: row_opt_string(row, "src_auth"),
        src_user: row_string(row, "src_user"),
        src_folder: row_string(row, "src_folder"),
        poll_time: row_i64(row, "poll_time"),
        fetchall: row_bool(row, "fetchall"),
        keep: row_bool(row, "keep"),
        protocol: row_opt_string(row, "protocol"),
        usessl: row_bool(row, "usessl"),
        sslcertck: row_bool(row, "sslcertck"),
        sslcertpath: row_string(row, "sslcertpath"),
        sslfingerprint: row_string(row, "sslfingerprint"),
        extra_options: row_string(row, "extra_options"),
        returned_text: row_string(row, "returned_text"),
        mda: row_string(row, "mda"),
        active: row_bool(row, "active"),
    }
}

/// PostfixAdmin stores `src_password` base64-encoded (field type `b64p`);
/// `ADDITIONS/fetchmail.pl` decodes it before calling fetchmail.
fn encode_src_password(password: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(password.as_bytes())
}

#[cfg(test)]
mod b64_tests {
    #[test]
    fn src_password_is_base64_like_postfixadmin() {
        assert_eq!(super::encode_src_password("secret"), "c2VjcmV0");
    }
}
