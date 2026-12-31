mod auth;
mod config;
mod db;
mod error;
mod hooks;
mod limits;
mod mailer;
mod models;
mod net;
mod passwords;
mod routes;
mod schema;
mod sieve;
mod state;
mod ui;
mod validation;

async fn create_superadmin(
    config: &AppConfig,
    db: &Db,
    username: &str,
    password: &str,
) -> AppResult<()> {
    use crate::db::Table;
    let hash = passwords::hash(config, password, username).await?;
    let admin = db.table(Table::Admin);
    let domain_admins = db.table(Table::DomainAdmins);
    let exists = sqlx::query(&db.q(&format!("SELECT 1 FROM {admin} WHERE username=?")))
        .bind(username)
        .fetch_optional(db.pool())
        .await?
        .is_some();
    let sql = if exists {
        db.q(&format!("UPDATE {admin} SET password=?,superadmin=?,active=?,modified=CURRENT_TIMESTAMP WHERE username=?"))
    } else {
        db.q(&format!("INSERT INTO {admin} (password,superadmin,active,username,created,modified) VALUES (?,?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)"))
    };
    sqlx::query(&sql)
        .bind(hash)
        .bind(true)
        .bind(true)
        .bind(username)
        .execute(db.pool())
        .await?;
    let has_all = sqlx::query(&db.q(&format!(
        "SELECT 1 FROM {domain_admins} WHERE username=? AND domain='ALL'"
    )))
    .bind(username)
    .fetch_optional(db.pool())
    .await?
    .is_some();
    if !has_all {
        sqlx::query(&db.q(&format!(
            "INSERT INTO {domain_admins} (username,domain,created,active) VALUES (?,'ALL',CURRENT_TIMESTAMP,?)"
        )))
        .bind(username)
        .bind(true)
        .execute(db.pool())
        .await?;
    }
    db.log(
        config,
        "CLI",
        "",
        if exists { "edit_admin" } else { "create_admin" },
        username,
    )
    .await;
    Ok(())
}

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Router,
    http::{HeaderName, HeaderValue, StatusCode, header},
    routing::get,
};
use tower_http::{set_header::SetResponseHeaderLayer, timeout::TimeoutLayer, trace::TraceLayer};
use tracing_subscriber::EnvFilter;

use crate::{
    auth::AuthStore,
    config::AppConfig,
    db::Db,
    error::{AppError, AppResult},
    state::AppState,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if let Err(error) = run().await {
        eprintln!("postfixadmin-rs: {error}");
        std::process::exit(1);
    }
    Ok(())
}

const HELP: &str = "postfixadmin-rs - PostfixAdmin compatible mail administration panel

Usage: postfixadmin-rs [COMMAND]

Without a command the web server is started.

Commands:
  --check-config                 validate configuration, database connection and schema
  --init-schema [--dry-run]      create/upgrade the PostfixAdmin database schema
                                 (replacement for setup.php / upgrade.php)
  --integrity-check              report orphaned rows (read-only)
  --refresh-dns                  re-check the DNS status of all domains (cron job,
                                 like PostfixAdmin's scripts/domain-dns-check.php)
  --create-superadmin EMAIL      create (or reset) a global administrator; the password
                                 is read from POSTFIXADMIN_RS_ADMIN_PASSWORD or stdin
  -V, --version                  print version
  -h, --help                     print this help

Configuration: POSTFIXADMIN_RS_CONFIG=/etc/postfixadmin-rs/config.toml,
overrides via POSTFIXADMIN_RS__SECTION__KEY environment variables.";

async fn run() -> AppResult<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |flag: &str| args.iter().any(|arg| arg == flag);
    if has("--version") || has("-V") {
        println!("postfixadmin-rs {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if has("--help") || has("-h") {
        println!("{HELP}");
        return Ok(());
    }

    tracing_subscriber::fmt()
        // Colour codes in the journal would break fail2ban patterns.
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("postfixadmin_rs=info,tower_http=info")),
        )
        .init();

    let config = Arc::new(AppConfig::load()?);
    let db = Db::connect(&config).await?;
    db.ping().await?;

    if has("--init-schema") {
        let dry_run = has("--dry-run");
        if config.database.read_only && !dry_run {
            return Err(AppError::config(
                "database.read_only is set; refusing to change the schema",
            ));
        }
        let report = schema::upgrade(&db, dry_run).await?;
        let verb = if dry_run { "would create" } else { "created" };
        for table in &report.created_tables {
            println!("{verb} table {table}");
        }
        for column in &report.added_columns {
            println!(
                "{} column {column}",
                if dry_run { "would add" } else { "added" }
            );
        }
        for index in &report.created_indexes {
            println!("{verb} index {index}");
        }
        for warning in &report.warnings {
            println!("warning: {warning}");
        }
        if !report.changed() {
            println!("schema is up to date");
        }
        if let Some(version) = report.version {
            println!("PostfixAdmin schema version: {version}");
        }
        return Ok(());
    }

    if let Some(position) = args.iter().position(|arg| arg == "--create-superadmin") {
        if config.database.read_only {
            return Err(AppError::config("database.read_only is set"));
        }
        let username = args
            .get(position + 1)
            .ok_or_else(|| AppError::config("--create-superadmin needs an e-mail address"))?;
        let username = validation::email(username)?.to_ascii_lowercase();
        let password = match std::env::var("POSTFIXADMIN_RS_ADMIN_PASSWORD") {
            Ok(value) if !value.is_empty() => value,
            _ => {
                eprintln!("Password for {username}: ");
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                line.trim_end_matches(['\r', '\n']).to_string()
            }
        };
        create_superadmin(&config, &db, &username, &password).await?;
        println!("global administrator {username} is ready");
        return Ok(());
    }

    if has("--refresh-dns") {
        let mode = config.features.domain_dns_status_check;
        if mode == 0 {
            return Err(AppError::config(
                "features.domain_dns_status_check is 0 (disabled)",
            ));
        }
        let table = db.table(crate::db::Table::Domain);
        let rows = sqlx::query(&format!(
            "SELECT domain FROM {table} WHERE domain <> 'ALL' ORDER BY domain"
        ))
        .fetch_all(db.pool())
        .await?;
        let update = db.q(&format!(
            "UPDATE {table} SET dns_active=?, dns_checked=CURRENT_TIMESTAMP WHERE domain=?"
        ));
        let mut failed = 0usize;
        for row in rows {
            let domain = crate::db::row_string(&row, "domain");
            let active = routes::domains::check_dns(&domain, mode).await;
            if !config.database.read_only {
                sqlx::query(&update)
                    .bind(active)
                    .bind(&domain)
                    .execute(db.pool())
                    .await?;
            }
            if !active {
                failed += 1;
            }
            println!("{domain}: {}", if active { "ok" } else { "FAILED" });
        }
        if failed > 0 {
            std::process::exit(2);
        }
        return Ok(());
    }

    if has("--integrity-check") {
        let issues = schema::integrity_check(&db).await?;
        if issues.is_empty() {
            println!("no orphaned rows found");
        }
        for (relation, count) in issues {
            println!("{count} orphaned row(s): {relation}");
        }
        return Ok(());
    }

    if config.database.dev_mock {
        db.initialize_dev_mock(&config).await?;
    }
    let warnings = db.check_schema(&config).await?;
    let missing_core = warnings
        .iter()
        .any(|w| w.starts_with("missing required table"));
    for warning in &warnings {
        tracing::warn!(%warning, "schema compatibility warning");
    }

    if has("--check-config") {
        println!("configuration: ok");
        println!("database: ok ({})", config.database.backend);
        match schema::current_version(&db).await {
            Ok(Some(version)) => println!("PostfixAdmin schema version: {version}"),
            _ => println!("PostfixAdmin schema version: unknown"),
        }
        if config.database.dev_mock {
            println!("database mode: development mock");
        }
        if config.database.read_only {
            println!("database access: read-only");
        }
        for warning in &warnings {
            println!("warning: {warning}");
        }
        if missing_core {
            println!("hint: run `postfixadmin-rs --init-schema` to create the database schema");
        }
        return Ok(());
    }
    if missing_core {
        return Err(AppError::config(
            "the PostfixAdmin database schema is missing; run `postfixadmin-rs --init-schema` first",
        ));
    }
    if config.environment == "production"
        && let Ok(issues) = schema::integrity_check(&db).await
    {
        for (relation, count) in issues {
            tracing::warn!(%relation, count, "orphaned rows in database");
        }
    }

    let state = Arc::new(AppState {
        auth: AuthStore::new(&config),
        config: config.clone(),
        db,
    });

    {
        let auth = state.auth.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(300));
            loop {
                tick.tick().await;
                auth.purge_expired();
            }
        });
    }

    let api = routes::router(&state).layer(SetResponseHeaderLayer::overriding(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    ));
    let inner = Router::<Arc<AppState>>::new()
        .nest("/api", api)
        .route("/assets/{*path}", get(ui::asset))
        .fallback(ui::index)
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(60),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("content-security-policy"),
            HeaderValue::from_static("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-frame-options"),
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("referrer-policy"),
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("permissions-policy"),
            HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
        ))
        .layer(TraceLayer::new_for_http());
    let inner = if config.security.hsts {
        inner.layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("strict-transport-security"),
            HeaderValue::from_static(if config.security.hsts_include_subdomains {
                "max-age=31536000; includeSubDomains"
            } else {
                "max-age=31536000"
            }),
        ))
    } else {
        inner
    };

    let base = config.normalized_base_path();
    let app: Router = if base == "/" {
        inner.with_state(state.clone())
    } else {
        Router::<Arc<AppState>>::new()
            .nest(&base, inner)
            .with_state(state.clone())
    };

    let addr: SocketAddr = format!("{}:{}", config.host, config.port)
        .parse()
        .map_err(|error| AppError::config(format!("invalid listen address: {error}")))?;
    tracing::info!(%addr, base_path = %base, "PostfixAdmin-RS listening");

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .map_err(|error| AppError::Io(std::io::Error::other(error)))?;
    Ok(())
}
