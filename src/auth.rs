use std::{
    collections::VecDeque,
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use dashmap::DashMap;
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha1::Sha1;
use subtle::ConstantTimeEq;

use crate::{
    config::AppConfig,
    error::{AppError, AppResult},
    models::{AccountKind, Role},
};

#[derive(Clone)]
pub struct Session {
    pub username: String,
    pub kind: AccountKind,
    pub role: Role,
    pub allowed_domains: Arc<[String]>,
    pub csrf: String,
    mail_password: Option<Arc<str>>,
    expires_at: Instant,
    pub validated_at: Instant,
}

impl Session {
    pub fn can_manage_domain(&self, domain: &str) -> bool {
        self.role.is_global()
            || self
                .allowed_domains
                .iter()
                .any(|d| d == domain || d == "ALL")
    }

    pub fn require_admin(&self) -> AppResult<()> {
        if self.role.is_admin() {
            Ok(())
        } else {
            Err(AppError::forbidden("Administrator role required"))
        }
    }

    pub fn require_global(&self) -> AppResult<()> {
        if self.role.is_global() {
            Ok(())
        } else {
            Err(AppError::forbidden("Global administrator role required"))
        }
    }

    pub fn require_domain(&self, domain: &str) -> AppResult<()> {
        self.require_admin()?;
        if self.can_manage_domain(domain) {
            Ok(())
        } else {
            Err(AppError::forbidden(
                "Domain is outside this administrator's scope",
            ))
        }
    }

    pub fn mail_password(&self) -> Option<&str> {
        self.mail_password.as_deref()
    }
}

#[derive(Clone)]
pub struct PendingLogin {
    pub username: String,
    pub kind: AccountKind,
    pub role: Role,
    pub allowed_domains: Arc<[String]>,
    pub ip: IpAddr,
    pub mail_password: Option<Arc<str>>,
    pub expires_at: Instant,
}

#[derive(Clone)]
pub struct AuthStore {
    sessions: Arc<DashMap<String, Session>>,
    pending: Arc<DashMap<String, PendingLogin>>,
    attempts: Arc<DashMap<String, VecDeque<Instant>>>,
    /// Wrong TOTP codes per account, regardless of the client address.
    mfa_failures: Arc<DashMap<String, VecDeque<Instant>>>,
    /// Last accepted TOTP time step per account (replay protection).
    used_totp: Arc<DashMap<String, u64>>,
    timeout: Duration,
    login_window: Duration,
    max_attempts: usize,
}

impl AuthStore {
    pub fn new(config: &AppConfig) -> Self {
        let security = &config.security;
        Self::with_limits(
            Duration::from_secs(security.session_timeout_minutes.saturating_mul(60)),
            Duration::from_secs(security.login_window_seconds),
            security.login_attempts,
        )
    }

    fn with_limits(timeout: Duration, login_window: Duration, max_attempts: usize) -> Self {
        Self {
            sessions: Arc::new(DashMap::new()),
            pending: Arc::new(DashMap::new()),
            attempts: Arc::new(DashMap::new()),
            mfa_failures: Arc::new(DashMap::new()),
            used_totp: Arc::new(DashMap::new()),
            timeout,
            login_window,
            max_attempts,
        }
    }

    pub fn create_session(
        &self,
        username: String,
        kind: AccountKind,
        role: Role,
        allowed_domains: Arc<[String]>,
        mail_password: Option<Arc<str>>,
    ) -> (String, Session) {
        let token = random_token(32);
        let session = Session {
            username,
            kind,
            role,
            allowed_domains,
            csrf: random_token(32),
            mail_password,
            expires_at: Instant::now() + self.timeout,
            validated_at: Instant::now(),
        };
        self.sessions.insert(token.clone(), session.clone());
        (token, session)
    }

    /// Store refreshed authorization data (role, domain scope) for a session
    /// after it was re-validated against the database.
    pub fn refresh_session(&self, token: &str, role: Role, allowed_domains: Arc<[String]>) {
        if let Some(mut session) = self.sessions.get_mut(token) {
            session.role = role;
            session.allowed_domains = allowed_domains;
            session.validated_at = Instant::now();
        }
    }

    /// Revoke every session of an account (password change by admin,
    /// account deletion). The current session can be kept with `keep`.
    pub fn revoke_user(&self, kind: AccountKind, username: &str, keep: Option<&str>) {
        self.sessions.retain(|token, session| {
            Some(token.as_str()) == keep
                || session.kind != kind
                || !session.username.eq_ignore_ascii_case(username)
        });
        self.pending.retain(|_, pending| {
            pending.kind != kind || !pending.username.eq_ignore_ascii_case(username)
        });
    }

    /// Drop expired sessions, MFA challenges and stale rate-limit buckets.
    pub fn purge_expired(&self) {
        let now = Instant::now();
        self.sessions.retain(|_, session| session.expires_at > now);
        self.pending.retain(|_, pending| pending.expires_at > now);
        self.attempts
            .retain(|_, attempts| !drop_old(attempts, now, self.login_window).is_empty());
        self.mfa_failures
            .retain(|_, attempts| !drop_old(attempts, now, MFA_WINDOW).is_empty());
        let oldest = current_totp_step().saturating_sub(2);
        self.used_totp.retain(|_, step| *step >= oldest);
    }

    pub fn get_session(&self, token: &str) -> Option<Session> {
        let item = self.sessions.get(token)?;
        if Instant::now() >= item.expires_at {
            drop(item);
            self.sessions.remove(token);
            return None;
        }
        Some(item.clone())
    }

    pub fn revoke(&self, token: &str) {
        self.sessions.remove(token);
    }

    pub fn update_mail_password(&self, token: &str, password: String) {
        if let Some(mut session) = self.sessions.get_mut(token)
            && session.kind == AccountKind::User
        {
            session.mail_password = Some(Arc::<str>::from(password));
        }
    }

    pub fn create_pending(
        &self,
        username: String,
        kind: AccountKind,
        role: Role,
        allowed_domains: Arc<[String]>,
        ip: IpAddr,
        mail_password: Option<Arc<str>>,
    ) -> String {
        let token = random_token(32);
        self.pending.insert(
            token.clone(),
            PendingLogin {
                username,
                kind,
                role,
                allowed_domains,
                ip,
                mail_password,
                expires_at: Instant::now() + Duration::from_secs(300),
            },
        );
        token
    }

    pub fn take_pending(&self, token: &str, ip: IpAddr) -> Option<PendingLogin> {
        let (_, pending) = self.pending.remove(token)?;
        if pending.ip != ip || Instant::now() >= pending.expires_at {
            return None;
        }
        Some(pending)
    }

    pub fn login_allowed(&self, ip: IpAddr, username: &str) -> bool {
        let now = Instant::now();
        let mut entry = self.attempts.entry(attempt_key(ip, username)).or_default();
        if drop_old(&mut entry, now, self.login_window).len() >= self.max_attempts {
            return false;
        }
        entry.push_back(now);
        true
    }

    /// Whether this client network may still try any login at all. Counts only
    /// failures, over all account names. Loopback is exempt: it means a reverse
    /// proxy missing from `trusted_proxies`, where one client would lock out all.
    pub fn client_allowed(&self, ip: IpAddr) -> bool {
        if ip.is_loopback() {
            return true;
        }
        self.attempts
            .get_mut(&client_network(ip))
            .is_none_or(|mut entry| {
                drop_old(&mut entry, Instant::now(), self.login_window).len()
                    < self.max_attempts.saturating_mul(CLIENT_LIMIT_FACTOR)
            })
    }

    pub fn record_client_failure(&self, ip: IpAddr) {
        if !ip.is_loopback() {
            self.attempts
                .entry(client_network(ip))
                .or_default()
                .push_back(Instant::now());
        }
    }

    /// Check a TOTP code with a per-account failure limit; every code works once.
    pub fn check_totp(
        &self,
        kind: AccountKind,
        username: &str,
        secret: &str,
        code: &str,
    ) -> AppResult<()> {
        let key = account_key(kind, username);
        let now = Instant::now();
        let mut failures = self.mfa_failures.entry(key.clone()).or_default();
        if drop_old(&mut failures, now, MFA_WINDOW).len() >= self.max_attempts {
            return Err(AppError::too_many("Too many wrong two-factor codes"));
        }
        if let Some(step) = totp_step(secret, code) {
            let mut last = self.used_totp.entry(key).or_insert(0);
            if step > *last {
                *last = step;
                failures.clear();
                return Ok(());
            }
        }
        failures.push_back(now);
        Err(AppError::unauthorized("Invalid TOTP code"))
    }

    pub fn clear_attempts(&self, ip: IpAddr, username: &str) {
        self.attempts.remove(&attempt_key(ip, username));
    }
}

const MFA_WINDOW: Duration = Duration::from_secs(1800);
/// Failed logins allowed per client network, as a multiple of `login_attempts`.
const CLIENT_LIMIT_FACTOR: usize = 5;

fn drop_old(
    attempts: &mut VecDeque<Instant>,
    now: Instant,
    window: Duration,
) -> &VecDeque<Instant> {
    while attempts
        .front()
        .is_some_and(|t| now.duration_since(*t) > window)
    {
        attempts.pop_front();
    }
    attempts
}

/// One IPv6 client usually owns a whole /64, so it is limited as one network.
fn client_network(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(_) => ip.to_string(),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

fn attempt_key(ip: IpAddr, username: &str) -> String {
    format!("{}|{}", client_network(ip), username.to_ascii_lowercase())
}

fn account_key(kind: AccountKind, username: &str) -> String {
    format!("{kind:?}|{}", username.to_ascii_lowercase())
}

pub fn verify_csrf(session: &Session, provided: Option<&str>) -> AppResult<()> {
    let Some(provided) = provided else {
        return Err(AppError::forbidden("Missing CSRF token"));
    };
    let a = session.csrf.as_bytes();
    let b = provided.as_bytes();
    if a.len() == b.len() && bool::from(a.ct_eq(b)) {
        Ok(())
    } else {
        Err(AppError::forbidden("Invalid CSRF token"))
    }
}

pub fn verify_totp(secret: &str, code: &str) -> bool {
    totp_step(secret, code).is_some()
}

fn current_totp_step() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |v| v.as_secs() / 30)
}

/// The time step a valid code belongs to.
fn totp_step(secret: &str, code: &str) -> Option<u64> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let normalized = secret.trim().replace([' ', '-'], "").to_ascii_uppercase();
    let key = BASE32_NOPAD.decode(normalized.as_bytes()).ok()?;
    let target = code.parse::<u32>().ok()?;
    let now = current_totp_step();
    (now.saturating_sub(1)..=now + 1).find(|step| totp_code(&key, *step) == target)
}

fn totp_code(key: &[u8], counter: u64) -> u32 {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC accepts arbitrary key size");
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let binary = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    binary % 1_000_000
}

pub fn random_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc6238_sha1_vector_internal() {
        let key = b"12345678901234567890";
        assert_eq!(totp_code(key, 59 / 30), 287082);
    }

    fn store() -> AuthStore {
        AuthStore::with_limits(Duration::from_secs(60), Duration::from_secs(300), 8)
    }

    #[test]
    fn totp_codes_are_limited_and_single_use() {
        let auth = store();
        let key = b"12345678901234567890";
        let secret = BASE32_NOPAD.encode(key);
        let code = format!("{:06}", totp_code(key, current_totp_step()));
        let check = |code: &str| auth.check_totp(AccountKind::User, "a@b.test", &secret, code);
        assert!(check(&code).is_ok());
        assert!(check(&code).is_err(), "a code must not be accepted twice");
        for _ in 0..auth.max_attempts {
            let _ = check("abcdef");
        }
        assert!(matches!(
            check("abcdef"),
            Err(AppError::Http { status, .. }) if status == 429
        ));
        assert!(
            auth.check_totp(AccountKind::Admin, "a@b.test", &secret, &code)
                .is_ok()
        );
    }

    #[test]
    fn client_limit_covers_all_accounts_and_ipv6_network() {
        let auth = store();
        let limit = auth.max_attempts * CLIENT_LIMIT_FACTOR;
        for i in 0..limit {
            let ip = format!("2001:db8:1:2::{i:x}").parse().unwrap();
            assert!(auth.client_allowed(ip));
            auth.record_client_failure(ip);
        }
        assert!(!auth.client_allowed("2001:db8:1:2:ffff::1".parse().unwrap()));
        assert!(auth.client_allowed("2001:db8:1:3::1".parse().unwrap()));
        let loopback = "127.0.0.1".parse().unwrap();
        for _ in 0..=limit {
            auth.record_client_failure(loopback);
        }
        assert!(auth.client_allowed(loopback));
    }

    #[test]
    fn revoke_user_drops_sessions_and_mfa_challenges() {
        let auth = store();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let domains: Arc<[String]> = Vec::new().into();
        let (token, _) = auth.create_session(
            "a@b.test".into(),
            AccountKind::User,
            Role::User,
            domains.clone(),
            None,
        );
        let challenge = auth.create_pending(
            "a@b.test".into(),
            AccountKind::User,
            Role::User,
            domains,
            ip,
            None,
        );
        auth.revoke_user(AccountKind::User, "A@b.test", None);
        assert!(auth.get_session(&token).is_none());
        assert!(auth.take_pending(&challenge, ip).is_none());
    }
}
