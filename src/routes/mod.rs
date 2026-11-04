use std::sync::Arc;

use axum::{
    Router,
    extract::DefaultBodyLimit,
    http::HeaderMap,
    routing::{delete, get, post, put},
};
use axum_extra::extract::cookie::CookieJar;

use crate::{
    auth::{Session, verify_csrf},
    error::{AppError, AppResult},
    models::{AccountKind, Role},
    state::AppState,
};

pub mod admins;
pub mod aliases;
pub mod auth;
pub mod backup;
pub mod dkim;
pub mod domains;
pub mod fetchmail;
pub mod logs;
pub mod mail;
pub mod mailboxes;
pub mod preferences;
pub mod rspamd_dkim;
pub mod security;
pub mod sieve;
pub mod system;
pub mod vacation;

pub fn router(state: &AppState) -> Router<Arc<AppState>> {
    let limit = state
        .config
        .security
        .request_body_limit_mb
        .saturating_mul(1024 * 1024);
    let router = Router::new()
        .route("/health", get(system::health))
        .route("/auth/login", post(auth::login))
        .route("/auth/mfa", post(auth::mfa))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/me", get(auth::me))
        .route("/auth/recovery/request", post(auth::recovery_request))
        .route("/auth/recovery/reset", post(auth::recovery_reset))
        .route("/overview", get(system::overview))
        .route("/admins", get(admins::list).post(admins::create))
        .route(
            "/admins/{username}",
            put(admins::update).delete(admins::remove),
        )
        .route("/admins/{username}/active", post(admins::set_active))
        .route("/domains", get(domains::list).post(domains::create))
        .route(
            "/domains/{domain}",
            get(domains::get)
                .put(domains::update)
                .delete(domains::remove),
        )
        .route("/domains/{domain}/active", post(domains::set_active))
        .route("/domains/{domain}/dns-refresh", post(domains::dns_refresh))
        .route("/mailboxes", get(mailboxes::list).post(mailboxes::create))
        .route("/mailboxes/quota-hint", get(mailboxes::quota_hint))
        .route(
            "/mailboxes/{username}",
            get(mailboxes::get)
                .put(mailboxes::update)
                .delete(mailboxes::remove),
        )
        .route("/mailboxes/{username}/active", post(mailboxes::set_active))
        .route(
            "/mailboxes/{username}/forwarding",
            put(mailboxes::set_forwarding),
        )
        .route("/account/name", put(mailboxes::set_own_name))
        .route("/aliases", get(aliases::list).post(aliases::create))
        .route(
            "/aliases/delete-inactive/{domain}",
            post(aliases::delete_inactive),
        )
        .route(
            "/aliases/{address}",
            put(aliases::update).delete(aliases::remove),
        )
        .route("/aliases/{address}/active", post(aliases::set_active))
        .route(
            "/alias-domains",
            get(aliases::list_domains).post(aliases::create_domain),
        )
        .route(
            "/alias-domains/{domain}",
            put(aliases::update_domain).delete(aliases::remove_domain),
        )
        .route(
            "/alias-domains/{domain}/active",
            post(aliases::set_domain_active),
        )
        .route("/fetchmail", get(fetchmail::list).post(fetchmail::create))
        .route(
            "/fetchmail/{id}",
            put(fetchmail::update).delete(fetchmail::remove),
        )
        .route(
            "/vacation/{username}",
            get(vacation::get)
                .put(vacation::set)
                .delete(vacation::remove),
        )
        .route("/logs", get(logs::list))
        .route("/dkim/records", get(dkim::dns_records))
        .route("/dkim/keys", get(dkim::list_keys).post(dkim::create_key))
        .route(
            "/dkim/keys/{id}",
            put(dkim::update_key).delete(dkim::remove_key),
        )
        .route(
            "/dkim/signing",
            get(dkim::list_signing).post(dkim::create_signing),
        )
        .route(
            "/dkim/signing/{id}",
            put(dkim::update_signing).delete(dkim::remove_signing),
        )
        .route("/rspamd-dkim", get(rspamd_dkim::list))
        .route("/rspamd-dkim/configure", post(rspamd_dkim::configure))
        .route("/rspamd-dkim/generate", post(rspamd_dkim::generate))
        .route("/rspamd-dkim/adopt", post(rspamd_dkim::adopt))
        .route(
            "/rspamd-dkim/import-legacy",
            post(rspamd_dkim::import_legacy_domain_blocks),
        )
        .route("/rspamd-dkim/test", get(rspamd_dkim::test_config))
        .route("/rspamd-dkim/reload", post(rspamd_dkim::reload))
        .route("/rspamd-dkim/{domain}", delete(rspamd_dkim::unmap))
        .route("/rspamd-dkim/{domain}/purge", post(rspamd_dkim::purge))
        .route("/security/password", post(security::change_password))
        .route("/security/totp/setup", post(security::totp_setup))
        .route("/security/totp/confirm", post(security::totp_confirm))
        .route("/security/totp", delete(security::totp_disable))
        .route(
            "/security/totp-exceptions",
            get(security::list_exceptions).post(security::add_exception),
        )
        .route(
            "/security/totp-exceptions/{id}",
            delete(security::remove_exception),
        )
        .route(
            "/security/app-passwords",
            get(security::list_app_passwords).post(security::add_app_password),
        )
        .route(
            "/security/app-passwords/{id}",
            delete(security::remove_app_password),
        )
        .route("/mail/send", post(mail::send))
        .route("/mail/broadcast", post(mail::broadcast))
        .route("/backup", get(backup::download))
        .route("/preferences", get(preferences::list))
        .route(
            "/preferences/{key}",
            put(preferences::set).delete(preferences::remove),
        )
        .route("/system/schema", get(system::schema))
        .route("/system/features", get(system::features));

    let router = if state.config.sieve.enabled {
        router
            .route("/sieve/status", get(sieve::status))
            .route("/sieve/scripts", get(sieve::list_scripts))
            .route(
                "/sieve/scripts/{name}",
                get(sieve::get_script)
                    .put(sieve::put_script)
                    .delete(sieve::delete_script),
            )
            .route(
                "/sieve/scripts/{name}/activate",
                post(sieve::activate_script),
            )
            .route("/sieve/scripts/{name}/rename", post(sieve::rename_script))
            .route("/sieve/deactivate", post(sieve::deactivate_script))
            .route("/sieve/check", post(sieve::check_script))
    } else {
        router
    };

    router.layer(DefaultBodyLimit::max(limit))
}

pub async fn session(state: &AppState, jar: &CookieJar) -> AppResult<Session> {
    let token = jar
        .get("pa_session")
        .map(|c| c.value().to_string())
        .ok_or_else(|| AppError::unauthorized("Login required"))?;
    let session = state
        .auth
        .get_session(&token)
        .ok_or_else(|| AppError::unauthorized("Session expired"))?;
    let interval = std::time::Duration::from_secs(state.config.security.session_revalidate_seconds);
    if session.validated_at.elapsed() < interval {
        return Ok(session);
    }
    revalidate(state, &token, session).await
}

/// Re-check a session against the database: the account must still exist and
/// be active, and admin role / domain assignments are refreshed so that
/// revoked permissions take effect without waiting for logout.
async fn revalidate(state: &AppState, token: &str, mut session: Session) -> AppResult<Session> {
    let record = state
        .db
        .login_record(session.kind, &session.username)
        .await?;
    let Some(record) = record.filter(|r| r.active) else {
        state.auth.revoke(token);
        return Err(AppError::unauthorized(
            "Account is disabled or no longer exists",
        ));
    };
    if session.kind == AccountKind::Admin {
        let domains = state.db.allowed_domains(&session.username).await?;
        let role = if record.superadmin || domains.iter().any(|d| d == "ALL") {
            Role::GlobalAdmin
        } else {
            Role::Admin
        };
        let domains: Arc<[String]> = domains.into();
        state.auth.refresh_session(token, role, domains.clone());
        session.role = role;
        session.allowed_domains = domains;
    } else {
        state
            .auth
            .refresh_session(token, session.role, session.allowed_domains.clone());
    }
    Ok(session)
}

/// Domains of a non-global administrator (without the `ALL` marker).
pub fn scoped_domains(session: &Session) -> Vec<String> {
    session
        .allowed_domains
        .iter()
        .filter(|d| d.as_str() != "ALL")
        .cloned()
        .collect()
}

pub fn require_writable(state: &AppState) -> AppResult<()> {
    if state.config.database.read_only {
        return Err(AppError::forbidden(
            "Database is read-only in this development session",
        ));
    }
    Ok(())
}

pub async fn mutation_session(
    state: &AppState,
    jar: &CookieJar,
    headers: &HeaderMap,
) -> AppResult<Session> {
    let session = session(state, jar).await?;
    verify_csrf(
        &session,
        headers.get("x-csrf-token").and_then(|v| v.to_str().ok()),
    )?;
    require_writable(state)?;
    Ok(session)
}
