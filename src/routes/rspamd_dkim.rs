use std::{
    collections::{BTreeMap, BTreeSet},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use axum::{
    Json,
    extract::{Path as AxumPath, State},
    http::HeaderMap,
};
use axum_extra::extract::cookie::CookieJar;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use tokio::{fs, io::AsyncWriteExt, process::Command, time::timeout};

use crate::{
    config::RspamdDkimConfig,
    error::{AppError, AppResult},
    routes::{self, dkim::DkimDnsRecord},
    state::AppState,
    validation,
};

const BEGIN_MARKER: &str = "# BEGIN PostfixAdmin-RS managed DKIM maps";
const END_MARKER: &str = "# END PostfixAdmin-RS managed DKIM maps";

fn rspamd_io(action: &str, path: &Path, error: std::io::Error) -> AppError {
    AppError::config(format!(
        "Rspamd DKIM {action} {} failed: {error}",
        path.display()
    ))
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub struct GenerateInput {
    pub domain: String,
    #[serde(default)]
    pub selector: String,
    pub bits: Option<u16>,
    #[serde(default)]
    pub replace: bool,
    #[serde(default = "default_true")]
    pub reload: bool,
}

#[derive(Debug, Deserialize)]
pub struct AdoptInput {
    pub domain: String,
    pub selector: String,
    pub private_path: String,
    #[serde(default = "default_true")]
    pub reload: bool,
}

#[derive(Debug, Deserialize)]
pub struct ActionInput {
    #[serde(default = "default_true")]
    pub reload: bool,
}

#[derive(Debug, Serialize)]
pub struct RspamdDkimEntry {
    domain: String,
    selector: String,
    private_path: String,
    private_exists: bool,
    dns_record: String,
}

#[derive(Debug, Serialize)]
pub struct RspamdDkimStatus {
    enabled: bool,
    configured: bool,
    signing_config: String,
    selector_map: String,
    path_map: String,
    key_dir: String,
    default_selector: String,
    key_bits: u16,
    reload_available: bool,
    development_mock: bool,
    can_manage: bool,
    legacy_domains: Vec<String>,
    entries: Vec<RspamdDkimEntry>,
}

/// Public DNS material only. This deliberately never returns private paths or keys.
pub(crate) async fn read_only_dns_records(
    cfg: &RspamdDkimConfig,
    domains: &[String],
) -> AppResult<Vec<DkimDnsRecord>> {
    if !cfg.enabled || domains.is_empty() {
        return Ok(Vec::new());
    }
    let selectors = read_map(Path::new(&cfg.selector_map)).await?;
    let paths = read_map(Path::new(&cfg.path_map)).await?;
    let legacy = match fs::read_to_string(&cfg.signing_config).await {
        Ok(text) => parse_legacy_domain_blocks(&text, &cfg.default_selector),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            return Err(rspamd_io(
                "read signing config",
                Path::new(&cfg.signing_config),
                error,
            ));
        }
    };
    let mut result = Vec::new();
    for requested in domains {
        let domain = requested.to_ascii_lowercase();
        let mapped_selector = selectors.get(&domain).cloned();
        let mapped_path = paths.get(&domain).cloned();
        let legacy_entry = legacy
            .iter()
            .find(|entry| entry.domain.eq_ignore_ascii_case(&domain));
        let selector = mapped_selector
            .or_else(|| legacy_entry.map(|entry| entry.selector.clone()))
            .unwrap_or_else(|| cfg.default_selector.clone());
        let raw_path = mapped_path.or_else(|| legacy_entry.map(|entry| entry.path.clone()));
        let Some(raw_path) = raw_path else {
            continue;
        };
        let private_path = raw_path
            .replace("$domain", &domain)
            .replace("$selector", &selector);
        let path = Path::new(&private_path);
        let sidecar = read_dns_sidecar(path).await?;
        let record = if !sidecar.trim().is_empty() {
            Some(sidecar)
        } else {
            dns_record_from_private_key(path, &domain, &selector).await?
        };
        if let Some(record) = record {
            result.push(DkimDnsRecord::from_complete(
                "rspamd", &domain, &selector, &record,
            ));
        }
    }
    Ok(result)
}

async fn dns_record_from_private_key(
    private_path: &Path,
    domain: &str,
    selector: &str,
) -> AppResult<Option<String>> {
    match fs::metadata(private_path).await {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(rspamd_io("stat private key", private_path, error)),
    }
    let path = private_path.to_string_lossy().into_owned();
    let output = match timeout(
        Duration::from_secs(10),
        Command::new("openssl")
            .args(["pkey", "-in", path.as_str(), "-pubout", "-outform", "DER"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output(),
    )
    .await
    {
        Ok(Ok(output)) if output.status.success() && !output.stdout.is_empty() => output,
        _ => return Ok(None),
    };
    let public = STANDARD.encode(output.stdout);
    let value = format!("v=DKIM1; k=rsa; p={public}");
    Ok(Some(format!(
        "{selector}._domainkey.{domain} IN TXT \"{value}\""
    )))
}

pub async fn list(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
) -> AppResult<Json<RspamdDkimStatus>> {
    let session = routes::session(&state, &jar).await?;
    session.require_admin()?;
    require_enabled(&state.config.rspamd_dkim)?;
    let cfg = &state.config.rspamd_dkim;
    let selectors = read_map(Path::new(&cfg.selector_map)).await?;
    let paths = read_map(Path::new(&cfg.path_map)).await?;
    let mut domains = BTreeSet::new();
    domains.extend(selectors.keys().cloned());
    domains.extend(paths.keys().cloned());
    let legacy_domains = match fs::read_to_string(&cfg.signing_config).await {
        Ok(text) => parse_legacy_domain_blocks(&text, &cfg.default_selector)
            .into_iter()
            .map(|block| block.domain)
            .filter(|domain| session.can_manage_domain(domain))
            .collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            return Err(rspamd_io(
                "read signing config",
                Path::new(&cfg.signing_config),
                error,
            ));
        }
    };
    let mut entries = Vec::new();
    for domain in domains {
        if !session.can_manage_domain(&domain) {
            continue;
        }
        let selector = selectors
            .get(&domain)
            .cloned()
            .unwrap_or_else(|| cfg.default_selector.clone());
        let raw_path = paths.get(&domain).cloned().unwrap_or_else(|| {
            default_private_path(cfg, &domain, &selector)
                .to_string_lossy()
                .into_owned()
        });
        let private_path = raw_path
            .replace("$domain", &domain)
            .replace("$selector", &selector);
        let private_exists = match fs::metadata(&private_path).await {
            Ok(metadata) => metadata.is_file(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => {
                return Err(rspamd_io(
                    "stat private key",
                    Path::new(&private_path),
                    error,
                ));
            }
        };
        let dns_record = read_dns_sidecar(Path::new(&private_path)).await?;
        entries.push(RspamdDkimEntry {
            domain,
            selector,
            private_path,
            private_exists,
            dns_record,
        });
    }
    Ok(Json(RspamdDkimStatus {
        enabled: cfg.enabled,
        configured: managed_config_present(cfg).await?,
        signing_config: cfg.signing_config.clone(),
        selector_map: cfg.selector_map.clone(),
        path_map: cfg.path_map.clone(),
        key_dir: cfg.key_dir.clone(),
        default_selector: cfg.default_selector.clone(),
        key_bits: cfg.key_bits,
        reload_available: !cfg.reload_command.is_empty(),
        development_mock: cfg.dev_mock,
        can_manage: can_manage(&state, &session),
        legacy_domains,
        entries,
    }))
}

pub async fn configure(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    session.require_global()?;
    require_enabled(&state.config.rspamd_dkim)?;
    ensure_managed_config(&state.config.rspamd_dkim).await?;
    let test = config_test(&state.config.rspamd_dkim).await?;
    let reload = reload_rspamd(&state.config.rspamd_dkim).await?;
    Ok(Json(
        serde_json::json!({"ok": true, "config_test": test, "reload": reload}),
    ))
}

pub async fn generate(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(mut input): Json<GenerateInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    require_manager(&state, &session)?;
    let cfg = &state.config.rspamd_dkim;
    require_enabled(cfg)?;
    input.domain = validation::domain(&input.domain)?;
    session.require_domain(&input.domain)?;
    if input.selector.trim().is_empty() {
        input.selector = cfg.default_selector.clone();
    }
    validate_selector(&input.selector)?;
    reject_legacy_domain(cfg, &input.domain).await?;
    let bits = input.bits.unwrap_or(cfg.key_bits);
    if !(1024..=4096).contains(&bits) {
        return Err(AppError::bad_request(
            "DKIM RSA bits must be between 1024 and 4096",
        ));
    }

    if !managed_config_present(cfg).await? {
        if session.role.is_global() {
            ensure_managed_config(cfg).await?;
        } else {
            return Err(AppError::conflict(
                "Rspamd DKIM maps are not initialized; a global admin must configure the integration first",
            ));
        }
    }

    let old_selectors = read_map(Path::new(&cfg.selector_map)).await?;
    let old_paths = read_map(Path::new(&cfg.path_map)).await?;
    if old_paths.contains_key(&input.domain) && !input.replace {
        return Err(AppError::conflict(
            "This domain already has a managed Rspamd DKIM key; use replace only when DNS is ready for the new key",
        ));
    }

    let final_path = default_private_path(cfg, &input.domain, &input.selector);
    let parent = final_path
        .parent()
        .ok_or_else(|| AppError::config("Invalid Rspamd DKIM key path"))?;
    fs::create_dir_all(parent)
        .await
        .map_err(|error| rspamd_io("create key directory", parent, error))?;
    set_mode(parent, 0o2750).await?;
    let tmp_path = parent.join(format!(
        ".{}.private.tmp-{}",
        input.selector,
        std::process::id()
    ));
    let dns_record = generate_key(cfg, &input.domain, &input.selector, bits, &tmp_path).await?;
    set_mode(&tmp_path, 0o640).await?;
    let dns_path = dns_sidecar(&final_path);
    let backup_private = parent.join(format!(
        ".{}.private.backup-{}",
        input.selector,
        std::process::id()
    ));
    let backup_dns = parent.join(format!(
        ".{}.txt.backup-{}",
        input.selector,
        std::process::id()
    ));
    let had_private = fs::metadata(&final_path).await.is_ok();
    let had_dns = fs::metadata(&dns_path).await.is_ok();
    if had_private && !input.replace {
        let _ = fs::remove_file(&tmp_path).await;
        return Err(AppError::conflict("Private key file already exists"));
    }
    if had_private {
        fs::rename(&final_path, &backup_private)
            .await
            .map_err(|error| rspamd_io("backup private key", &final_path, error))?;
    }
    if had_dns {
        fs::rename(&dns_path, &backup_dns)
            .await
            .map_err(|error| rspamd_io("backup DNS sidecar", &dns_path, error))?;
    }
    if let Err(error) = fs::rename(&tmp_path, &final_path).await {
        if had_private {
            let _ = fs::rename(&backup_private, &final_path).await;
        }
        if had_dns {
            let _ = fs::rename(&backup_dns, &dns_path).await;
        }
        return Err(rspamd_io(
            "activate generated private key",
            &final_path,
            error,
        ));
    }
    if let Err(error) = atomic_write(
        &dns_path,
        format!("{}\n", dns_record.trim()).as_bytes(),
        0o644,
    )
    .await
    {
        let _ = fs::remove_file(&final_path).await;
        if had_private {
            let _ = fs::rename(&backup_private, &final_path).await;
        }
        if had_dns {
            let _ = fs::rename(&backup_dns, &dns_path).await;
        }
        return Err(error);
    }

    let mut selectors = old_selectors.clone();
    let mut paths = old_paths.clone();
    selectors.insert(input.domain.clone(), input.selector.clone());
    paths.insert(
        input.domain.clone(),
        final_path.to_string_lossy().into_owned(),
    );
    if let Err(error) = write_maps_and_test(cfg, &selectors, &paths).await {
        let _ = write_map(Path::new(&cfg.selector_map), &old_selectors).await;
        let _ = write_map(Path::new(&cfg.path_map), &old_paths).await;
        let _ = fs::remove_file(&final_path).await;
        let _ = fs::remove_file(&dns_path).await;
        if had_private {
            let _ = fs::rename(&backup_private, &final_path).await;
        }
        if had_dns {
            let _ = fs::rename(&backup_dns, &dns_path).await;
        }
        return Err(error);
    }
    if had_private {
        let _ = fs::remove_file(&backup_private).await;
    }
    if had_dns {
        let _ = fs::remove_file(&backup_dns).await;
    }
    let reload = if input.reload {
        reload_rspamd(cfg).await?
    } else {
        "skipped".into()
    };
    state
        .db
        .log(
            &state.config,
            &session.username,
            &input.domain,
            "rspamd_dkim_generate",
            &input.selector,
        )
        .await;
    Ok(Json(serde_json::json!({
        "ok": true,
        "domain": input.domain,
        "selector": input.selector,
        "private_path": final_path.to_string_lossy().into_owned(),
        "dns_record": dns_record.trim(),
        "reload": reload
    })))
}

pub async fn adopt(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(mut input): Json<AdoptInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    // The path may point at any key under key_dir, also one of another domain.
    session.require_global()?;
    let cfg = &state.config.rspamd_dkim;
    require_enabled(cfg)?;
    input.domain = validation::domain(&input.domain)?;
    session.require_domain(&input.domain)?;
    validate_selector(&input.selector)?;
    reject_legacy_domain(cfg, &input.domain).await?;
    if !managed_config_present(cfg).await? {
        if session.role.is_global() {
            ensure_managed_config(cfg).await?;
        } else {
            return Err(AppError::conflict(
                "Rspamd DKIM maps are not initialized; a global admin must configure the integration first",
            ));
        }
    }
    let private_path = require_existing_key_under_dir(cfg, &input.private_path).await?;
    let mut selectors = read_map(Path::new(&cfg.selector_map)).await?;
    let mut paths = read_map(Path::new(&cfg.path_map)).await?;
    selectors.insert(input.domain.clone(), input.selector.clone());
    paths.insert(
        input.domain.clone(),
        private_path.to_string_lossy().into_owned(),
    );
    write_maps_and_test(cfg, &selectors, &paths).await?;
    let reload = if input.reload {
        reload_rspamd(cfg).await?
    } else {
        "skipped".into()
    };
    state
        .db
        .log(
            &state.config,
            &session.username,
            &input.domain,
            "rspamd_dkim_adopt",
            &input.selector,
        )
        .await;
    Ok(Json(serde_json::json!({"ok":true,"reload":reload})))
}

pub async fn unmap(
    State(state): State<Arc<AppState>>,
    AxumPath(domain): AxumPath<String>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    require_manager(&state, &session)?;
    let cfg = &state.config.rspamd_dkim;
    require_enabled(cfg)?;
    let domain = validation::domain(&domain)?;
    session.require_domain(&domain)?;
    reject_legacy_domain(cfg, &domain).await?;
    let mut selectors = read_map(Path::new(&cfg.selector_map)).await?;
    let mut paths = read_map(Path::new(&cfg.path_map)).await?;
    selectors.remove(&domain);
    paths.remove(&domain);
    write_maps_and_test(cfg, &selectors, &paths).await?;
    let reload = reload_rspamd(cfg).await?;
    state
        .db
        .log(
            &state.config,
            &session.username,
            &domain,
            "rspamd_dkim_unmap",
            "",
        )
        .await;
    Ok(Json(
        serde_json::json!({"ok":true,"reload":reload,"files_deleted":false}),
    ))
}

pub async fn purge(
    State(state): State<Arc<AppState>>,
    AxumPath(domain): AxumPath<String>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<ActionInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    require_manager(&state, &session)?;
    let cfg = &state.config.rspamd_dkim;
    require_enabled(cfg)?;
    let domain = validation::domain(&domain)?;
    session.require_domain(&domain)?;
    reject_legacy_domain(cfg, &domain).await?;
    let mut selectors = read_map(Path::new(&cfg.selector_map)).await?;
    let mut paths = read_map(Path::new(&cfg.path_map)).await?;
    let mapped = paths.remove(&domain);
    let selector = selectors
        .remove(&domain)
        .unwrap_or_else(|| cfg.default_selector.clone());
    write_maps_and_test(cfg, &selectors, &paths).await?;
    let mut files_deleted = false;
    if let Some(path) = mapped {
        let path = expand_path(&path, &domain, &selector);
        if key_belongs_only_to(
            cfg,
            &path,
            &domain,
            session.role.is_global(),
            &selectors,
            &paths,
        )
        .await
        {
            remove_managed_key_file(cfg, &path).await?;
            files_deleted = true;
        } else {
            tracing::warn!(%domain, path = %path.display(), "DKIM key file kept: it may belong to another domain");
        }
    }
    let reload = if input.reload {
        reload_rspamd(cfg).await?
    } else {
        "skipped".into()
    };
    state
        .db
        .log(
            &state.config,
            &session.username,
            &domain,
            "rspamd_dkim_purge",
            "",
        )
        .await;
    Ok(Json(
        serde_json::json!({"ok":true,"reload":reload,"files_deleted":files_deleted}),
    ))
}

pub async fn import_legacy_domain_blocks(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(input): Json<ActionInput>,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    session.require_global()?;
    let cfg = &state.config.rspamd_dkim;
    require_enabled(cfg)?;
    let config_path = Path::new(&cfg.signing_config);
    let text = fs::read_to_string(config_path).await.map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            AppError::not_found("Rspamd dkim_signing.conf does not exist")
        } else {
            rspamd_io("read signing config for legacy import", config_path, error)
        }
    })?;
    let candidates = parse_legacy_domain_blocks(&text, &cfg.default_selector);
    if candidates.is_empty() {
        return Ok(Json(
            serde_json::json!({"ok":true,"imported":[],"skipped":["No legacy domain blocks found"],"backup":null}),
        ));
    }

    let old_selectors = read_map(Path::new(&cfg.selector_map)).await?;
    let old_paths = read_map(Path::new(&cfg.path_map)).await?;
    let selector_existed = fs::metadata(&cfg.selector_map).await.is_ok();
    let path_existed = fs::metadata(&cfg.path_map).await.is_ok();
    let mut selectors = old_selectors.clone();
    let mut paths = old_paths.clone();
    let mut imported = Vec::new();
    let mut imported_blocks = Vec::new();
    let mut skipped = Vec::new();

    for block in candidates {
        let domain = match validation::domain(&block.domain) {
            Ok(value) => value,
            Err(_) => {
                skipped.push(format!("{}: invalid domain", block.domain));
                continue;
            }
        };
        if paths.contains_key(&domain) {
            skipped.push(format!("{domain}: already managed"));
            continue;
        }
        if let Err(error) = validate_selector(&block.selector) {
            skipped.push(format!("{domain}: {error}"));
            continue;
        }
        let private_path = match require_existing_key_under_dir(cfg, &block.path).await {
            Ok(value) => value,
            Err(error) => {
                skipped.push(format!("{domain}: {error}"));
                continue;
            }
        };
        selectors.insert(domain.clone(), block.selector.clone());
        paths.insert(domain.clone(), private_path.to_string_lossy().into_owned());
        imported.push(serde_json::json!({
            "domain": domain,
            "selector": block.selector,
            "private_path": private_path.to_string_lossy().into_owned()
        }));
        imported_blocks.push(block);
    }
    if imported.is_empty() {
        return Ok(Json(
            serde_json::json!({"ok":true,"imported":imported,"skipped":skipped,"backup":null,"reload":"skipped"}),
        ));
    }

    let clean = remove_legacy_domain_blocks(&text, &imported_blocks);
    let clean = strip_managed_block(&clean);
    if clean.lines().any(|line| {
        let line = line.trim_start();
        !line.starts_with('#') && (line.starts_with("selector_map") || line.starts_with("path_map"))
    }) {
        return Err(AppError::conflict(
            "dkim_signing.conf already defines selector_map/path_map outside the PostfixAdmin-RS managed block",
        ));
    }
    let mut next = clean.trim_end().to_string();
    if !next.is_empty() {
        next.push_str("\n\n");
    }
    next.push_str(&managed_block(cfg));
    next.push('\n');

    let metadata = fs::metadata(config_path)
        .await
        .map_err(|error| rspamd_io("stat signing config", config_path, error))?;
    let config_mode = metadata.permissions().mode() & 0o777;
    let backup_path = Path::new(&cfg.key_dir).join("dkim_signing.conf.pre-postfixadmin-rs");
    if fs::metadata(&backup_path).await.is_err() {
        atomic_write(&backup_path, text.as_bytes(), config_mode).await?;
    }

    write_map(Path::new(&cfg.selector_map), &selectors).await?;
    if let Err(error) = write_map(Path::new(&cfg.path_map), &paths).await {
        restore_map(
            Path::new(&cfg.selector_map),
            &old_selectors,
            selector_existed,
        )
        .await;
        return Err(error);
    }
    if let Err(error) = write_signing_config(config_path, next.as_bytes(), config_mode, true).await
    {
        restore_map(
            Path::new(&cfg.selector_map),
            &old_selectors,
            selector_existed,
        )
        .await;
        restore_map(Path::new(&cfg.path_map), &old_paths, path_existed).await;
        return Err(error);
    }
    if let Err(error) = config_test(cfg).await {
        let _ = write_signing_config(config_path, text.as_bytes(), config_mode, true).await;
        restore_map(
            Path::new(&cfg.selector_map),
            &old_selectors,
            selector_existed,
        )
        .await;
        restore_map(Path::new(&cfg.path_map), &old_paths, path_existed).await;
        return Err(error);
    }

    let reload = if input.reload {
        reload_rspamd(cfg).await?
    } else {
        "skipped".into()
    };
    state
        .db
        .log(
            &state.config,
            &session.username,
            "",
            "rspamd_dkim_import_legacy",
            &format!("{} imported", imported.len()),
        )
        .await;
    Ok(Json(serde_json::json!({
        "ok": true,
        "imported": imported,
        "skipped": skipped,
        "backup": backup_path.to_string_lossy().into_owned(),
        "reload": reload
    })))
}

pub async fn test_config(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::session(&state, &jar).await?;
    session.require_global()?;
    let cfg = &state.config.rspamd_dkim;
    require_enabled(cfg)?;
    let output = config_test(cfg).await?;
    Ok(Json(serde_json::json!({"ok":true,"output":output})))
}

pub async fn reload(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let session = routes::mutation_session(&state, &jar, &headers).await?;
    session.require_global()?;
    let cfg = &state.config.rspamd_dkim;
    require_enabled(cfg)?;
    let test = config_test(cfg).await?;
    let reload = reload_rspamd(cfg).await?;
    Ok(Json(
        serde_json::json!({"ok":true,"config_test":test,"reload":reload}),
    ))
}

/// Same rule as the PostfixAdmin DKIM tables: domain administrators may change
/// keys only with `dkim_all_admins`.
fn can_manage(state: &AppState, session: &crate::auth::Session) -> bool {
    session.role.is_global() || (session.role.is_admin() && state.config.features.dkim_all_admins)
}

fn require_manager(state: &AppState, session: &crate::auth::Session) -> AppResult<()> {
    if can_manage(state, session) {
        Ok(())
    } else {
        session.require_global()
    }
}

fn expand_path(raw: &str, domain: &str, selector: &str) -> PathBuf {
    PathBuf::from(
        raw.replace("$domain", domain)
            .replace("$selector", selector),
    )
}

/// `selectors` and `paths` are the maps without `domain`. A domain administrator
/// may delete only files in `key_dir/<domain>/`; nobody may delete a file that
/// another domain still signs with.
async fn key_belongs_only_to(
    cfg: &RspamdDkimConfig,
    path: &Path,
    domain: &str,
    global: bool,
    selectors: &BTreeMap<String, String>,
    paths: &BTreeMap<String, String>,
) -> bool {
    let key = fs::canonicalize(path)
        .await
        .unwrap_or_else(|_| path.to_path_buf());
    if !global {
        let own_dir = Path::new(&cfg.key_dir).join(domain);
        match fs::canonicalize(&own_dir).await {
            Ok(own_dir) if key.starts_with(&own_dir) => {}
            _ => return false,
        }
    }
    let others: BTreeSet<&String> = selectors.keys().chain(paths.keys()).collect();
    for other in others {
        let selector = selectors.get(other).unwrap_or(&cfg.default_selector);
        let used = match paths.get(other) {
            Some(raw) => expand_path(raw, other, selector),
            None => default_private_path(cfg, other, selector),
        };
        let used = fs::canonicalize(&used).await.unwrap_or(used);
        if used == key {
            return false;
        }
    }
    true
}

fn require_enabled(cfg: &RspamdDkimConfig) -> AppResult<()> {
    if cfg.enabled {
        Ok(())
    } else {
        Err(AppError::forbidden("Rspamd DKIM integration is disabled"))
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

fn default_private_path(cfg: &RspamdDkimConfig, domain: &str, selector: &str) -> PathBuf {
    Path::new(&cfg.key_dir)
        .join(domain)
        .join(format!("{selector}.private"))
}

fn dns_sidecar(private_path: &Path) -> PathBuf {
    private_path.with_extension("txt")
}

async fn read_dns_sidecar(private_path: &Path) -> AppResult<String> {
    let path = dns_sidecar(private_path);
    match fs::read_to_string(&path).await {
        Ok(value) => Ok(value.trim().to_string()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(error) => Err(rspamd_io("read DNS sidecar", &path, error)),
    }
}

fn parse_assignment(line: &str, key: &str) -> Option<String> {
    let line = line.trim().trim_end_matches(',');
    let rest = line.strip_prefix(key)?.trim_start();
    let rest = rest.strip_prefix('=')?.trim_start();
    let rest = rest.strip_suffix(';')?.trim();
    if rest.len() >= 2 && rest.starts_with('"') && rest.ends_with('"') {
        Some(
            rest[1..rest.len() - 1]
                .replace("\\\"", "\"")
                .replace("\\\\", "\\"),
        )
    } else {
        None
    }
}

#[derive(Debug, Clone)]
struct LegacyDomainBlock {
    domain: String,
    selector: String,
    path: String,
    start_line: usize,
    end_line: usize,
}

fn parse_legacy_domain_blocks(text: &str, default_selector: &str) -> Vec<LegacyDomainBlock> {
    let mut in_domain = false;
    let mut depth = 0i32;
    let mut current_domain: Option<(String, usize)> = None;
    let mut current_selector = String::new();
    let mut current_path = String::new();
    let mut found = Vec::new();
    for (line_index, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if !in_domain {
            if line.starts_with("domain") && line.contains('{') {
                in_domain = true;
                depth = 1;
            }
            continue;
        }
        if depth == 1 && current_domain.is_none() && line.contains('{') {
            let name = line
                .split('{')
                .next()
                .unwrap_or("")
                .trim()
                .trim_end_matches(',')
                .trim_matches('"');
            if !name.is_empty() && !name.contains('=') {
                current_domain = Some((name.to_string(), line_index));
                current_selector.clear();
                current_path.clear();
            }
        }
        if current_domain.is_some() && depth >= 2 {
            if let Some(value) = parse_assignment(line, "selector") {
                current_selector = value;
            }
            if let Some(value) = parse_assignment(line, "path") {
                current_path = value;
            }
        }
        let opens = line.chars().filter(|c| *c == '{').count() as i32;
        let closes = line.chars().filter(|c| *c == '}').count() as i32;
        depth += opens - closes;
        if current_domain.is_some() && depth == 1 && closes > 0 {
            let (domain, start_line) = current_domain.take().unwrap_or_default();
            if !current_path.is_empty() {
                let selector = if current_selector.is_empty() {
                    default_selector.to_string()
                } else {
                    current_selector.clone()
                };
                found.push(LegacyDomainBlock {
                    domain,
                    selector,
                    path: current_path.clone(),
                    start_line,
                    end_line: line_index,
                });
            }
            current_selector.clear();
            current_path.clear();
        }
        if depth <= 0 {
            break;
        }
    }
    found
}

fn remove_legacy_domain_blocks(text: &str, blocks: &[LegacyDomainBlock]) -> String {
    let ranges: Vec<(usize, usize)> = blocks
        .iter()
        .map(|block| (block.start_line, block.end_line))
        .collect();
    let mut output = Vec::new();
    for (line_index, line) in text.lines().enumerate() {
        if ranges
            .iter()
            .any(|(start, end)| (*start..=*end).contains(&line_index))
        {
            continue;
        }
        output.push(line);
    }
    let mut result = output.join("\n");
    if text.ends_with('\n') {
        result.push('\n');
    }
    result
}

async fn reject_legacy_domain(cfg: &RspamdDkimConfig, domain: &str) -> AppResult<()> {
    let text = match fs::read_to_string(&cfg.signing_config).await {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(rspamd_io(
                "read signing config",
                Path::new(&cfg.signing_config),
                error,
            ));
        }
    };
    if parse_legacy_domain_blocks(&text, &cfg.default_selector)
        .iter()
        .any(|block| block.domain.eq_ignore_ascii_case(domain))
    {
        return Err(AppError::conflict(
            "This domain still has a legacy Rspamd domain{} block. Run the global-admin legacy import first so selector_map/path_map can control it safely.",
        ));
    }
    Ok(())
}

async fn read_map(path: &Path) -> AppResult<BTreeMap<String, String>> {
    let text = match fs::read_to_string(path).await {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(rspamd_io("read map", path, error)),
    };
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(value) = parts.next() else {
            continue;
        };
        map.insert(key.to_ascii_lowercase(), value.to_string());
    }
    Ok(map)
}

async fn write_map(path: &Path, map: &BTreeMap<String, String>) -> AppResult<()> {
    let mut text =
        String::from("# Managed by PostfixAdmin-RS. Manual changes may be overwritten.\n");
    for (key, value) in map {
        text.push_str(&format!("{key} {value}\n"));
    }
    atomic_write(path, text.as_bytes(), 0o644).await
}

async fn restore_map(path: &Path, map: &BTreeMap<String, String>, existed: bool) {
    if existed {
        let _ = write_map(path, map).await;
    } else {
        let _ = fs::remove_file(path).await;
    }
}

async fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> AppResult<()> {
    let parent = path
        .parent()
        .ok_or_else(|| AppError::config(format!("Invalid path: {}", path.display())))?;
    fs::create_dir_all(parent)
        .await
        .map_err(|error| rspamd_io("create parent directory", parent, error))?;
    let name = path
        .file_name()
        .and_then(|v| v.to_str())
        .unwrap_or("managed");
    let tmp = parent.join(format!(".{name}.tmp-{}", std::process::id()));
    fs::write(&tmp, bytes)
        .await
        .map_err(|error| rspamd_io("write temporary file", &tmp, error))?;
    set_mode(&tmp, mode).await?;
    fs::rename(&tmp, path)
        .await
        .map_err(|error| rspamd_io("replace managed file", path, error))?;
    Ok(())
}

async fn set_mode(path: &Path, mode: u32) -> AppResult<()> {
    let mut permissions = fs::metadata(path)
        .await
        .map_err(|error| rspamd_io("stat path for chmod", path, error))?
        .permissions();
    permissions.set_mode(mode);
    fs::set_permissions(path, permissions)
        .await
        .map_err(|error| rspamd_io("chmod", path, error))?;
    Ok(())
}

fn managed_block(cfg: &RspamdDkimConfig) -> String {
    format!(
        "{BEGIN_MARKER}\nselector_map = \"{}\";\npath_map = \"{}\";\n{END_MARKER}",
        escape_ucl(&cfg.selector_map),
        escape_ucl(&cfg.path_map)
    )
}

fn escape_ucl(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn strip_managed_block(text: &str) -> String {
    if let Some(start) = text.find(BEGIN_MARKER)
        && let Some(relative_end) = text[start..].find(END_MARKER)
    {
        let end = start + relative_end + END_MARKER.len();
        let mut result = String::new();
        result.push_str(text[..start].trim_end());
        if !result.is_empty() {
            result.push('\n');
        }
        result.push_str(text[end..].trim_start_matches(['\r', '\n']));
        return result;
    }
    text.to_string()
}

async fn managed_config_present(cfg: &RspamdDkimConfig) -> AppResult<bool> {
    let path = Path::new(&cfg.signing_config);
    match fs::read_to_string(path).await {
        Ok(text) => Ok(text.contains(BEGIN_MARKER) && text.contains(END_MARKER)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(rspamd_io("read signing config", path, error)),
    }
}

async fn write_signing_config(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    existed: bool,
) -> AppResult<()> {
    if !existed {
        return atomic_write(path, bytes, mode).await;
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
        .await
        .map_err(|error| rspamd_io("open signing config for writing", path, error))?;
    file.write_all(bytes)
        .await
        .map_err(|error| rspamd_io("write signing config", path, error))?;
    file.flush()
        .await
        .map_err(|error| rspamd_io("flush signing config", path, error))?;
    file.sync_all()
        .await
        .map_err(|error| rspamd_io("sync signing config", path, error))?;
    Ok(())
}

async fn ensure_managed_config(cfg: &RspamdDkimConfig) -> AppResult<()> {
    let path = Path::new(&cfg.signing_config);
    let old = match fs::read_to_string(path).await {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(rspamd_io("read signing config", path, error)),
    };
    let (config_mode, existed) = match fs::metadata(path).await {
        Ok(metadata) => (metadata.permissions().mode() & 0o777, true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (0o644, false),
        Err(error) => return Err(rspamd_io("stat signing config", path, error)),
    };
    let clean = strip_managed_block(&old);
    if clean.lines().any(|line| {
        let line = line.trim_start();
        !line.starts_with('#') && (line.starts_with("selector_map") || line.starts_with("path_map"))
    }) {
        return Err(AppError::conflict(
            "dkim_signing.conf already defines selector_map/path_map outside the PostfixAdmin-RS managed block",
        ));
    }
    let mut next = clean.trim_end().to_string();
    if !next.is_empty() {
        next.push_str("\n\n");
    }
    next.push_str(&managed_block(cfg));
    next.push('\n');
    write_signing_config(path, next.as_bytes(), config_mode, existed).await?;
    if let Err(error) = config_test(cfg).await {
        if old.is_empty() {
            let _ = fs::remove_file(path).await;
        } else {
            let _ = write_signing_config(path, old.as_bytes(), config_mode, true).await;
        }
        return Err(error);
    }
    Ok(())
}

async fn write_maps_and_test(
    cfg: &RspamdDkimConfig,
    selectors: &BTreeMap<String, String>,
    paths: &BTreeMap<String, String>,
) -> AppResult<()> {
    let selector_path = Path::new(&cfg.selector_map);
    let path_path = Path::new(&cfg.path_map);
    let old_selectors = read_map(selector_path).await?;
    let old_paths = read_map(path_path).await?;
    write_map(selector_path, selectors).await?;
    if let Err(error) = write_map(path_path, paths).await {
        let _ = write_map(selector_path, &old_selectors).await;
        return Err(error);
    }
    if let Err(error) = config_test(cfg).await {
        let _ = write_map(selector_path, &old_selectors).await;
        let _ = write_map(path_path, &old_paths).await;
        return Err(error);
    }
    Ok(())
}

async fn generate_key(
    cfg: &RspamdDkimConfig,
    domain: &str,
    selector: &str,
    bits: u16,
    private_path: &Path,
) -> AppResult<String> {
    if cfg.dev_mock {
        let fake = format!(
            "-----BEGIN PRIVATE KEY-----\nPOSTFIXADMIN-RS-DEV-MOCK-{domain}-{selector}\n-----END PRIVATE KEY-----\n"
        );
        fs::write(private_path, fake).await.map_err(|error| {
            rspamd_io("write development mock private key", private_path, error)
        })?;
        return Ok(format!(
            "{selector}._domainkey.{domain}. IN TXT \"v=DKIM1; k=rsa; p=DEV-MOCK-NOT-FOR-PRODUCTION\""
        ));
    }
    let bits_string = bits.to_string();
    let private_string = private_path.to_string_lossy().into_owned();
    let args = [
        "dkim_keygen",
        "-s",
        selector,
        "-b",
        bits_string.as_str(),
        "-d",
        domain,
        "-k",
        private_string.as_str(),
    ];
    let output = timeout(
        Duration::from_secs(30),
        Command::new(&cfg.rspamadm)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output(),
    )
    .await
    .map_err(|_| AppError::config("rspamadm dkim_keygen timed out"))?
    .map_err(|error| {
        AppError::config(format!(
            "Failed to execute {} dkim_keygen: {error}",
            cfg.rspamadm
        ))
    })?;
    if !output.status.success() {
        return Err(AppError::config(format!(
            "rspamadm dkim_keygen failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let dns = String::from_utf8(output.stdout)
        .map_err(|_| AppError::config("rspamadm returned non-UTF8 DKIM record"))?;
    let metadata = match fs::metadata(private_path).await {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(AppError::config(
                "rspamadm did not create the private key file",
            ));
        }
        Err(error) => return Err(rspamd_io("stat generated private key", private_path, error)),
    };
    if metadata.len() == 0 {
        return Err(AppError::config("rspamadm created an empty private key"));
    }
    Ok(dns.trim().to_string())
}

async fn config_test(cfg: &RspamdDkimConfig) -> AppResult<String> {
    if cfg.dev_mock {
        return Ok("development mock: config test skipped".into());
    }
    let output = timeout(
        Duration::from_secs(30),
        Command::new(&cfg.rspamadm)
            .arg("configtest")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output(),
    )
    .await
    .map_err(|_| AppError::config("rspamadm configtest timed out"))?
    .map_err(|error| {
        AppError::config(format!(
            "Failed to execute {} configtest: {error}",
            cfg.rspamadm
        ))
    })?;
    if !output.status.success() {
        return Err(AppError::config(format!(
            "rspamadm configtest failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    Ok(if stdout.is_empty() { stderr } else { stdout })
}

async fn reload_rspamd(cfg: &RspamdDkimConfig) -> AppResult<String> {
    if cfg.dev_mock {
        return Ok("development mock: reload skipped".into());
    }
    if cfg.reload_command.is_empty() {
        return Ok("reload command not configured".into());
    }
    let program = &cfg.reload_command[0];
    let output = timeout(
        Duration::from_secs(30),
        Command::new(program)
            .args(&cfg.reload_command[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output(),
    )
    .await
    .map_err(|_| AppError::config("Rspamd reload command timed out"))?
    .map_err(|error| {
        AppError::config(format!("Failed to execute Rspamd reload command: {error}"))
    })?;
    if !output.status.success() {
        return Err(AppError::config(format!(
            "Rspamd reload failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

async fn require_existing_key_under_dir(cfg: &RspamdDkimConfig, input: &str) -> AppResult<PathBuf> {
    let key_dir = fs::canonicalize(&cfg.key_dir)
        .await
        .map_err(|_| AppError::bad_request("Rspamd key_dir does not exist"))?;
    let key = fs::canonicalize(input)
        .await
        .map_err(|_| AppError::bad_request("Private key file does not exist"))?;
    if !key.starts_with(&key_dir) {
        return Err(AppError::forbidden(
            "Private key must be inside rspamd_dkim.key_dir",
        ));
    }
    if !fs::metadata(&key)
        .await
        .map_err(|error| rspamd_io("stat private key", &key, error))?
        .is_file()
    {
        return Err(AppError::bad_request("Private key path is not a file"));
    }
    Ok(key)
}

async fn remove_managed_key_file(cfg: &RspamdDkimConfig, path: &Path) -> AppResult<()> {
    let key_dir = match fs::canonicalize(&cfg.key_dir).await {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(rspamd_io(
                "canonicalize key directory",
                Path::new(&cfg.key_dir),
                error,
            ));
        }
    };
    let key = match fs::canonicalize(path).await {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(rspamd_io("canonicalize private key", path, error)),
    };
    if !key.starts_with(&key_dir) {
        return Err(AppError::forbidden(
            "Refusing to delete a DKIM key outside rspamd_dkim.key_dir",
        ));
    }
    let sidecar = dns_sidecar(&key);
    fs::remove_file(&key)
        .await
        .map_err(|error| rspamd_io("delete private key", &key, error))?;
    if let Err(error) = fs::remove_file(&sidecar).await
        && error.kind() != std::io::ErrorKind::NotFound
    {
        return Err(rspamd_io("delete DNS sidecar", &sidecar, error));
    }
    if let Some(parent) = key.parent() {
        let _ = fs::remove_dir(parent).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn purge_keeps_keys_of_other_domains() {
        let root = std::env::temp_dir().join(format!("pa-rs-dkim-{}", std::process::id()));
        for domain in ["own.test", "victim.test"] {
            std::fs::create_dir_all(root.join(domain)).expect("key directory");
            std::fs::write(root.join(domain).join("mail.private"), "key").expect("key file");
        }
        let cfg = RspamdDkimConfig {
            key_dir: root.to_string_lossy().into_owned(),
            ..RspamdDkimConfig::default()
        };
        let own = root.join("own.test/mail.private");
        let victim = root.join("victim.test/mail.private");
        let none = BTreeMap::new();
        let mapped = BTreeMap::from([(
            "victim.test".to_string(),
            victim.to_string_lossy().into_owned(),
        )]);
        let selector = BTreeMap::from([("victim.test".to_string(), "mail".to_string())]);
        let template = BTreeMap::from([(
            "victim.test".to_string(),
            format!("{}/$domain/$selector.private", root.display()),
        )]);

        let own_ok = key_belongs_only_to(&cfg, &own, "own.test", false, &selector, &mapped).await;
        let foreign = key_belongs_only_to(&cfg, &victim, "own.test", false, &none, &none).await;
        let shared = key_belongs_only_to(&cfg, &victim, "own.test", true, &selector, &mapped).await;
        let by_template =
            key_belongs_only_to(&cfg, &victim, "own.test", true, &selector, &template).await;
        let unused = key_belongs_only_to(&cfg, &victim, "own.test", true, &none, &none).await;
        std::fs::remove_dir_all(&root).expect("cleanup");

        assert!(own_ok);
        assert!(!foreign, "domain admin must not delete a foreign key");
        assert!(!shared, "a key another domain uses must stay");
        assert!(!by_template, "templates in the path map must be expanded");
        assert!(unused);
    }
}
