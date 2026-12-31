use std::time::Duration;

use hickory_resolver::{TokioResolver, proto::rr::RecordType};
use once_cell::sync::Lazy;
use regex::Regex;
use tokio::time::timeout;

use crate::{
    config::AppConfig,
    error::{AppError, AppResult},
};

static LOCAL_PART: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+$").expect("valid regex"));
/// A local account such as `root`: no quotes, pipes or paths.
static LOCAL_ACCOUNT: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^[A-Za-z0-9_][A-Za-z0-9._+-]*$").expect("valid regex"));
static DOMAIN_LABEL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$").expect("valid regex")
});

pub fn domain(value: &str) -> AppResult<String> {
    let value = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if value.is_empty() || value.len() > 253 || !value.contains('.') {
        return Err(AppError::bad_request("Invalid domain"));
    }
    if !value
        .split('.')
        .all(|label| label.len() <= 63 && DOMAIN_LABEL.is_match(label))
    {
        return Err(AppError::bad_request("Invalid domain"));
    }
    Ok(value)
}

pub async fn resolvable_domain(config: &AppConfig, value: &str) -> AppResult<String> {
    let domain = domain(value)?;
    if !config.features.emailcheck_resolve_domain {
        return Ok(domain);
    }

    let resolver = TokioResolver::builder_tokio()
        .and_then(|builder| builder.build())
        .map_err(|error| AppError::config(format!("DNS resolver setup failed: {error}")))?;
    let name = domain.clone();
    let lookup = async {
        if resolver.lookup_ip(name.as_str()).await.is_ok() {
            return true;
        }
        if resolver.mx_lookup(name.as_str()).await.is_ok() {
            return true;
        }
        resolver.lookup(name.as_str(), RecordType::NS).await.is_ok()
    };
    match timeout(Duration::from_secs(5), lookup).await {
        Ok(true) => Ok(domain),
        Ok(false) => Err(AppError::bad_request(format!(
            "Domain has no A, AAAA, MX or NS record: {domain}"
        ))),
        Err(_) => Err(AppError::bad_request(format!(
            "DNS lookup timed out for domain: {domain}"
        ))),
    }
}

pub fn email(value: &str) -> AppResult<String> {
    let value = value.trim();
    let Some((local, host)) = value.rsplit_once('@') else {
        return Err(AppError::bad_request("Invalid email address"));
    };
    if local.is_empty() || local.len() > 64 || !LOCAL_PART.is_match(local) {
        return Err(AppError::bad_request("Invalid email local part"));
    }
    let host = domain(host)?;
    Ok(format!("{local}@{host}"))
}

/// Validate an alias source address. Catch-all aliases use PostfixAdmin's
/// canonical database form `@domain`; the UI may also submit `*@domain`.
pub fn alias_address(value: &str) -> AppResult<String> {
    let value = value.trim();
    if let Some(host) = value.strip_prefix("*@").or_else(|| value.strip_prefix('@')) {
        if host.is_empty() || host.contains('@') {
            return Err(AppError::bad_request("Invalid catch-all alias address"));
        }
        return Ok(format!("@{}", domain(host)?));
    }
    email(value)
}

pub async fn resolvable_email(config: &AppConfig, value: &str) -> AppResult<String> {
    let email = email(value)?;
    let (_, host) = email.rsplit_once('@').expect("validated email has domain");
    resolvable_domain(config, host).await?;
    Ok(email)
}

pub fn local_part(value: &str) -> AppResult<String> {
    let value = value.trim();
    if value.is_empty() || value.len() > 64 || !LOCAL_PART.is_match(value) {
        return Err(AppError::bad_request("Invalid mailbox/alias local part"));
    }
    Ok(value.to_string())
}

pub fn alias_destination(value: &str, allow_unsafe: bool) -> AppResult<String> {
    let value = value.trim();
    if value.is_empty() || value.contains(['\r', '\n', '\0']) || value.len() > 1000 {
        return Err(AppError::bad_request("Invalid alias destination"));
    }
    if !allow_unsafe && (value.starts_with('|') || value.starts_with('/') || value.starts_with(':'))
    {
        return Err(AppError::bad_request(
            "Pipe/file alias destinations are disabled by the Rust security profile",
        ));
    }
    if value.contains('@') {
        return email(value);
    }
    if !allow_unsafe && !LOCAL_ACCOUNT.is_match(value) {
        return Err(AppError::bad_request("Invalid alias destination"));
    }
    Ok(value.to_string())
}

pub async fn alias_destination_checked(
    config: &AppConfig,
    value: &str,
    allow_unsafe: bool,
) -> AppResult<String> {
    let destination = alias_destination(value, allow_unsafe)?;
    if let Some((_, domain)) = destination.rsplit_once('@') {
        resolvable_domain(config, domain).await?;
    }
    Ok(destination)
}

#[cfg(test)]
mod tests {
    use super::alias_destination;

    #[test]
    fn alias_destination_rejects_commands_and_files() {
        for bad in [
            "|/usr/bin/id",
            "\"|/usr/bin/id\"",
            "/etc/passwd",
            "\"/etc/passwd\"",
            ":include:/etc/x",
            "a b",
            "",
        ] {
            assert!(alias_destination(bad, false).is_err(), "{bad}");
        }
        for good in ["root", "www-data", "user@example.org"] {
            assert_eq!(alias_destination(good, false).unwrap(), good);
        }
    }
}
