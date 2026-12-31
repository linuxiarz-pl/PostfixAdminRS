use std::{collections::BTreeMap, path::PathBuf};

use figment::{
    Figment,
    providers::{Env, Format, Toml},
};
use serde::{Deserialize, Serialize};

use crate::error::{AppError, AppResult};

fn default_host() -> String {
    "127.0.0.1".into()
}
fn default_port() -> u16 {
    8080
}
fn default_environment() -> String {
    "production".into()
}
fn default_language() -> String {
    "en".into()
}
fn default_base_path() -> String {
    "/".into()
}
fn default_db_backend() -> String {
    "mysql".into()
}
fn default_db_host() -> String {
    "localhost".into()
}
fn default_db_port() -> u16 {
    3306
}
fn default_db_user() -> String {
    "postfix".into()
}
fn default_db_name() -> String {
    "postfix".into()
}
fn default_db_connections() -> u32 {
    10
}
fn default_true() -> bool {
    true
}
fn default_password_scheme() -> String {
    "php_crypt:MD5".into()
}
fn default_doveadm() -> String {
    "/usr/bin/doveadm".into()
}
fn default_authlib_flavor() -> String {
    "md5raw".into()
}
fn default_min_length() -> usize {
    5
}
fn default_min_letters() -> usize {
    3
}
fn default_min_digits() -> usize {
    2
}
fn default_smtp_host() -> String {
    "localhost".into()
}
fn default_smtp_port() -> u16 {
    25
}
fn default_smtp_kind() -> String {
    "plain".into()
}
fn default_admin_name() -> String {
    "Postmaster".into()
}
fn default_session_timeout() -> u64 {
    1440
}
fn default_login_attempts() -> usize {
    8
}
fn default_login_window() -> u64 {
    300
}
fn default_body_limit() -> usize {
    2
}
fn default_quota_multiplier() -> i64 {
    1_024_000
}
fn default_page_size() -> usize {
    10
}
fn default_aliases() -> i64 {
    10
}
fn default_mailboxes() -> i64 {
    10
}
fn default_maxquota() -> i64 {
    10
}
fn default_domain_quota() -> i64 {
    2048
}
fn default_quota_level_med_pct() -> u8 {
    55
}
fn default_quota_level_high_pct() -> u8 {
    90
}
fn default_transport() -> String {
    "virtual".into()
}
fn default_vacation_domain() -> String {
    "autoreply.change-this-to-your.domain.tld".into()
}
fn default_welcome() -> String {
    "Hi,\n\nWelcome to your new account.\n".into()
}
fn default_dns_mode() -> u8 {
    1
}
fn default_mysql_dump() -> String {
    "/usr/bin/mysqldump".into()
}
fn default_pg_dump() -> String {
    "/usr/bin/pg_dump".into()
}
fn default_rspamadm() -> String {
    "/usr/bin/rspamadm".into()
}
fn default_rspamd_key_dir() -> String {
    "/var/lib/rspamd/dkim".into()
}
fn default_rspamd_signing_config() -> String {
    "/etc/rspamd/local.d/dkim_signing.conf".into()
}
fn default_rspamd_selector_map() -> String {
    "/var/lib/rspamd/dkim/postfixadmin-rs-selectors.map".into()
}
fn default_rspamd_path_map() -> String {
    "/var/lib/rspamd/dkim/postfixadmin-rs-paths.map".into()
}
fn default_rspamd_selector() -> String {
    "mail".into()
}
fn default_rspamd_key_bits() -> u16 {
    2048
}
fn default_dkim_backend() -> String {
    "postfixadmin".into()
}
fn default_sieve_host() -> String {
    "127.0.0.1".into()
}
fn default_sieve_port() -> u16 {
    4190
}
fn default_sieve_tls_mode() -> String {
    "starttls".into()
}
fn default_sieve_timeout_secs() -> u64 {
    10
}

#[derive(Debug, Deserialize, Clone)]
pub struct AppConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_environment")]
    pub environment: String,
    #[serde(default = "default_language")]
    pub default_language: String,
    #[serde(default = "default_base_path")]
    pub base_path: String,
    #[serde(default)]
    pub database: DatabaseConfig,
    #[serde(default)]
    pub password: PasswordConfig,
    #[serde(default)]
    pub smtp: SmtpConfig,
    #[serde(default)]
    pub features: FeatureConfig,
    #[serde(default)]
    pub defaults: DefaultsConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub hooks: HookConfig,
    #[serde(default)]
    pub backup: BackupConfig,
    #[serde(default)]
    pub dkim: DkimConfig,
    #[serde(default)]
    pub rspamd_dkim: RspamdDkimConfig,
    #[serde(default)]
    pub sieve: SieveConfig,
}

#[derive(Debug, Deserialize, Clone)]
pub struct DatabaseConfig {
    #[serde(default = "default_db_backend")]
    pub backend: String,
    #[serde(default = "default_db_host")]
    pub host: String,
    #[serde(default = "default_db_port")]
    pub port: u16,
    #[serde(default = "default_db_user")]
    pub user: String,
    #[serde(default)]
    pub password: String,
    #[serde(default = "default_db_name")]
    pub name: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub use_ssl: bool,
    #[serde(default = "default_true")]
    pub verify_server_cert: bool,
    #[serde(default)]
    pub prefix: String,
    #[serde(default)]
    pub dev_mock: bool,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default = "default_db_connections")]
    pub max_connections: u32,
    #[serde(default)]
    pub tables: TableNames,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            backend: default_db_backend(),
            host: default_db_host(),
            port: default_db_port(),
            user: default_db_user(),
            password: String::new(),
            name: default_db_name(),
            path: None,
            use_ssl: false,
            verify_server_cert: true,
            prefix: String::new(),
            dev_mock: false,
            read_only: false,
            max_connections: default_db_connections(),
            tables: TableNames::default(),
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct TableNames {
    #[serde(default = "t_admin")]
    pub admin: String,
    #[serde(default = "t_alias")]
    pub alias: String,
    #[serde(default = "t_alias_domain")]
    pub alias_domain: String,
    #[serde(default = "t_config")]
    pub config: String,
    #[serde(default = "t_domain")]
    pub domain: String,
    #[serde(default = "t_domain_admins")]
    pub domain_admins: String,
    #[serde(default = "t_fetchmail")]
    pub fetchmail: String,
    #[serde(default = "t_log")]
    pub log: String,
    #[serde(default = "t_mailbox")]
    pub mailbox: String,
    #[serde(default = "t_vacation")]
    pub vacation: String,
    #[serde(default = "t_vacation_notification")]
    pub vacation_notification: String,
    #[serde(default = "t_quota")]
    pub quota: String,
    #[serde(default = "t_quota2")]
    pub quota2: String,
    #[serde(default = "t_dkim")]
    pub dkim: String,
    #[serde(default = "t_dkim_signing")]
    pub dkim_signing: String,
    #[serde(default = "t_totp_exception")]
    pub totp_exception_address: String,
    #[serde(default = "t_app_password")]
    pub mailbox_app_password: String,
    #[serde(default = "t_admin_preferences")]
    pub admin_preferences: String,
}

macro_rules! table_defaults {
    ($($name:ident => $value:literal),* $(,)?) => {
        $(fn $name() -> String { $value.into() })*
    }
}
table_defaults! {
    t_admin => "admin", t_alias => "alias", t_alias_domain => "alias_domain", t_config => "config",
    t_domain => "domain", t_domain_admins => "domain_admins", t_fetchmail => "fetchmail", t_log => "log",
    t_mailbox => "mailbox", t_vacation => "vacation", t_vacation_notification => "vacation_notification",
    t_quota => "quota", t_quota2 => "quota2", t_dkim => "dkim", t_dkim_signing => "dkim_signing",
    t_totp_exception => "totp_exception_address", t_app_password => "mailbox_app_password",
    t_admin_preferences => "admin_preferences"
}

impl Default for TableNames {
    fn default() -> Self {
        Self {
            admin: t_admin(),
            alias: t_alias(),
            alias_domain: t_alias_domain(),
            config: t_config(),
            domain: t_domain(),
            domain_admins: t_domain_admins(),
            fetchmail: t_fetchmail(),
            log: t_log(),
            mailbox: t_mailbox(),
            vacation: t_vacation(),
            vacation_notification: t_vacation_notification(),
            quota: t_quota(),
            quota2: t_quota2(),
            dkim: t_dkim(),
            dkim_signing: t_dkim_signing(),
            totp_exception_address: t_totp_exception(),
            mailbox_app_password: t_app_password(),
            admin_preferences: t_admin_preferences(),
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct PasswordConfig {
    #[serde(default = "default_password_scheme")]
    pub scheme: String,
    #[serde(default = "default_doveadm")]
    pub doveadm: String,
    #[serde(default = "default_authlib_flavor", alias = "authlib_default_flavour")]
    pub authlib_default_flavor: String,
    #[serde(default = "default_min_length")]
    pub min_length: usize,
    #[serde(default = "default_min_letters")]
    pub min_letters: usize,
    #[serde(default = "default_min_digits")]
    pub min_digits: usize,
}
impl Default for PasswordConfig {
    fn default() -> Self {
        Self {
            scheme: default_password_scheme(),
            doveadm: default_doveadm(),
            authlib_default_flavor: default_authlib_flavor(),
            min_length: 5,
            min_letters: 3,
            min_digits: 2,
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct SmtpConfig {
    #[serde(default = "default_smtp_host")]
    pub host: String,
    #[serde(default = "default_smtp_port")]
    pub port: u16,
    #[serde(default = "default_smtp_kind")]
    pub kind: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub client_name: String,
    #[serde(default)]
    pub admin_email: String,
    #[serde(default = "default_admin_name")]
    pub admin_name: String,
}
impl Default for SmtpConfig {
    fn default() -> Self {
        Self {
            host: default_smtp_host(),
            port: 25,
            kind: default_smtp_kind(),
            username: String::new(),
            password: String::new(),
            client_name: String::new(),
            admin_email: String::new(),
            admin_name: default_admin_name(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct FeatureConfig {
    #[serde(default)]
    pub quota: bool,
    #[serde(default = "default_true")]
    pub domain_quota: bool,
    #[serde(default)]
    pub transport: bool,
    #[serde(default)]
    pub vacation: bool,
    #[serde(default = "default_true")]
    pub vacation_control: bool,
    #[serde(default = "default_true")]
    pub vacation_control_admin: bool,
    #[serde(default = "default_true")]
    pub edit_alias: bool,
    #[serde(default = "default_true")]
    pub alias_control: bool,
    #[serde(default = "default_true")]
    pub alias_control_admin: bool,
    #[serde(default)]
    pub special_alias_control: bool,
    #[serde(default = "default_true")]
    pub alias_domain: bool,
    #[serde(default)]
    pub backup: bool,
    #[serde(default = "default_true")]
    pub sendmail: bool,
    #[serde(default)]
    pub sendmail_all_admins: bool,
    #[serde(default = "default_true")]
    pub logging: bool,
    #[serde(default = "default_true")]
    pub fetchmail: bool,
    #[serde(default)]
    pub fetchmail_extra_options: bool,
    #[serde(default = "default_true")]
    pub emailcheck_resolve_domain: bool,
    #[serde(default)]
    pub emailcheck_localaliasonly: bool,
    #[serde(default = "default_true")]
    pub show_status: bool,
    #[serde(default = "default_true")]
    pub show_undeliverable: bool,
    #[serde(default = "default_true")]
    pub show_popimap: bool,
    #[serde(default)]
    pub show_vacation: bool,
    #[serde(default)]
    pub show_disabled: bool,
    #[serde(default)]
    pub show_expired: bool,
    #[serde(default)]
    pub totp: bool,
    #[serde(default)]
    pub app_passwords: bool,
    #[serde(default)]
    pub dkim: bool,
    #[serde(default)]
    pub dkim_all_admins: bool,
    #[serde(default = "default_true")]
    pub forgotten_user_password_reset: bool,
    #[serde(default)]
    pub forgotten_admin_password_reset: bool,
    #[serde(default)]
    pub used_quotas: bool,
    #[serde(default = "default_true")]
    pub new_quota_table: bool,
    #[serde(default)]
    pub xmlrpc: bool,
    #[serde(default)]
    pub password_expiration: bool,
    #[serde(default = "default_dns_mode")]
    pub domain_dns_status_check: u8,
    #[serde(default)]
    pub smtp_active_flag: bool,
    #[serde(default)]
    pub generate_password: bool,
    #[serde(default)]
    pub show_password: bool,
    #[serde(default)]
    pub edit_mailbox_name: NamePolicy,
    #[serde(default)]
    pub domain_list_hide_maxquota: bool,
    #[serde(default)]
    pub domain_list_hide_password_expiry: bool,
}
impl Default for FeatureConfig {
    fn default() -> Self {
        Self {
            quota: false,
            domain_quota: true,
            transport: false,
            vacation: false,
            vacation_control: true,
            vacation_control_admin: true,
            edit_alias: true,
            alias_control: true,
            alias_control_admin: true,
            special_alias_control: false,
            alias_domain: true,
            backup: false,
            sendmail: true,
            sendmail_all_admins: false,
            logging: true,
            fetchmail: true,
            fetchmail_extra_options: false,
            emailcheck_resolve_domain: true,
            emailcheck_localaliasonly: false,
            show_status: true,
            show_undeliverable: true,
            show_popimap: true,
            show_vacation: false,
            show_disabled: false,
            show_expired: false,
            totp: false,
            app_passwords: false,
            dkim: false,
            dkim_all_admins: false,
            forgotten_user_password_reset: true,
            forgotten_admin_password_reset: false,
            used_quotas: false,
            new_quota_table: true,
            xmlrpc: false,
            password_expiration: false,
            domain_dns_status_check: 1,
            smtp_active_flag: false,
            generate_password: false,
            show_password: false,
            edit_mailbox_name: NamePolicy::Enabled(false),
            domain_list_hide_maxquota: false,
            domain_list_hide_password_expiry: false,
        }
    }
}

/// `edit_mailbox_name`: `false` (default), `true` (all domains) or a list of
/// domains whose mailbox users may change their own display name.
#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(untagged)]
pub enum NamePolicy {
    Enabled(bool),
    Domains(Vec<String>),
}

impl NamePolicy {
    pub fn allows(&self, domain: &str) -> bool {
        match self {
            Self::Enabled(value) => *value,
            Self::Domains(list) => list.iter().any(|d| d.eq_ignore_ascii_case(domain)),
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct DefaultsConfig {
    #[serde(default = "default_aliases")]
    pub aliases: i64,
    #[serde(default = "default_mailboxes")]
    pub mailboxes: i64,
    #[serde(default = "default_maxquota")]
    pub maxquota_mb: i64,
    #[serde(default = "default_domain_quota")]
    pub domain_quota_mb: i64,
    #[serde(default = "default_quota_multiplier")]
    pub quota_multiplier: i64,
    #[serde(default = "default_quota_level_med_pct")]
    pub quota_level_med_pct: u8,
    #[serde(default = "default_quota_level_high_pct")]
    pub quota_level_high_pct: u8,
    #[serde(default = "default_page_size")]
    pub page_size: usize,
    #[serde(default = "default_true")]
    pub domain_path: bool,
    #[serde(default)]
    pub domain_in_mailbox: bool,
    /// Safe Rust replacement for PostfixAdmin's PHP maildir_name_hook.
    /// Supported placeholders: {domain}, {local_part}, {username}.
    #[serde(default)]
    pub maildir_template: String,
    /// Optional Dovecot mailbox folders created and subscribed after account creation.
    #[serde(default)]
    pub create_mailbox_subdirs: Vec<String>,
    #[serde(default)]
    pub create_mailbox_subdirs_prefix: String,
    #[serde(default = "default_transport")]
    pub transport_default: String,
    #[serde(default = "default_transport_options")]
    pub transport_options: Vec<String>,
    #[serde(default = "default_vacation_domain")]
    pub vacation_domain: String,
    /// Allowed reply intervals in seconds (`vacation_choice_of_reply`):
    /// 0 = reply once, 1 = every mail, 604800 = once per week.
    #[serde(default = "default_vacation_choices")]
    pub vacation_choice_of_reply: Vec<i64>,
    #[serde(default = "default_alias_map")]
    pub default_aliases: BTreeMap<String, String>,
    #[serde(default = "default_welcome")]
    pub welcome_text: String,
    #[serde(default)]
    pub recipient_delimiter: String,
    #[serde(default)]
    pub show_undeliverable_exceptions: Vec<String>,
    #[serde(default)]
    pub show_custom_domains: Vec<String>,
    #[serde(default)]
    pub motd_user: String,
    #[serde(default)]
    pub motd_admin: String,
    #[serde(default)]
    pub motd_superadmin: String,
}
fn default_vacation_choices() -> Vec<i64> {
    vec![0, 604_800]
}
fn default_transport_options() -> Vec<String> {
    vec!["virtual".into(), "local".into(), "relay".into()]
}
fn default_alias_map() -> BTreeMap<String, String> {
    BTreeMap::from([
        (
            "abuse".into(),
            "abuse@change-this-to-your.domain.tld".into(),
        ),
        (
            "hostmaster".into(),
            "hostmaster@change-this-to-your.domain.tld".into(),
        ),
        (
            "postmaster".into(),
            "postmaster@change-this-to-your.domain.tld".into(),
        ),
        (
            "webmaster".into(),
            "webmaster@change-this-to-your.domain.tld".into(),
        ),
    ])
}
impl Default for DefaultsConfig {
    fn default() -> Self {
        Self {
            aliases: 10,
            mailboxes: 10,
            maxquota_mb: 10,
            domain_quota_mb: 2048,
            quota_multiplier: 1_024_000,
            quota_level_med_pct: 55,
            quota_level_high_pct: 90,
            page_size: 10,
            domain_path: true,
            domain_in_mailbox: false,
            maildir_template: String::new(),
            create_mailbox_subdirs: Vec::new(),
            create_mailbox_subdirs_prefix: String::new(),
            transport_default: default_transport(),
            transport_options: default_transport_options(),
            vacation_domain: default_vacation_domain(),
            vacation_choice_of_reply: default_vacation_choices(),
            default_aliases: default_alias_map(),
            welcome_text: default_welcome(),
            recipient_delimiter: String::new(),
            show_undeliverable_exceptions: Vec::new(),
            show_custom_domains: Vec::new(),
            motd_user: String::new(),
            motd_admin: String::new(),
            motd_superadmin: String::new(),
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct SecurityConfig {
    #[serde(default = "default_session_timeout")]
    pub session_timeout_minutes: u64,
    #[serde(default = "default_true")]
    pub cookie_secure: bool,
    #[serde(default = "default_login_attempts")]
    pub login_attempts: usize,
    #[serde(default = "default_login_window")]
    pub login_window_seconds: u64,
    #[serde(default = "default_body_limit")]
    pub request_body_limit_mb: usize,
    #[serde(default)]
    pub allow_legacy_shell_hooks: bool,
    #[serde(default)]
    pub allow_unsafe_alias_destinations: bool,
    /// Reverse proxies (IP addresses or CIDR ranges) whose `X-Forwarded-For` /
    /// `X-Real-IP` headers are trusted to carry the real client address. Without
    /// this, every request behind nginx appears to come from 127.0.0.1 and the
    /// login rate limit / TOTP exceptions cannot work per client.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Send `Strict-Transport-Security` (only enable when served over HTTPS).
    #[serde(default)]
    pub hsts: bool,
    /// Extend HSTS to every subdomain of the panel's host name.
    #[serde(default = "default_true")]
    pub hsts_include_subdomains: bool,
    /// How often (seconds) an active session is re-checked against the database
    /// (account still active, admin role and domain assignments unchanged).
    #[serde(default = "default_revalidate")]
    pub session_revalidate_seconds: u64,
}
fn default_revalidate() -> u64 {
    30
}
impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            session_timeout_minutes: 1440,
            cookie_secure: true,
            login_attempts: 8,
            login_window_seconds: 300,
            request_body_limit_mb: 2,
            allow_legacy_shell_hooks: false,
            allow_unsafe_alias_destinations: false,
            trusted_proxies: Vec::new(),
            hsts: false,
            hsts_include_subdomains: true,
            session_revalidate_seconds: default_revalidate(),
        }
    }
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct HookConfig {
    #[serde(default)]
    pub mailbox_postcreation: Vec<String>,
    #[serde(default)]
    pub mailbox_postedit: Vec<String>,
    #[serde(default)]
    pub mailbox_postdeletion: Vec<String>,
    #[serde(default)]
    pub mailbox_postpassword: Vec<String>,
    #[serde(default)]
    pub mailbox_post_totp_change: Vec<String>,
    #[serde(default)]
    pub mailbox_post_totp_exception_add: Vec<String>,
    #[serde(default)]
    pub mailbox_post_totp_exception_delete: Vec<String>,
    #[serde(default)]
    pub mailbox_post_app_password: Vec<String>,
    #[serde(default)]
    pub domain_postcreation: Vec<String>,
    #[serde(default)]
    pub domain_postedit: Vec<String>,
    #[serde(default)]
    pub domain_postdeletion: Vec<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct BackupConfig {
    #[serde(default = "default_mysql_dump")]
    pub mysql_dump: String,
    #[serde(default = "default_pg_dump")]
    pub pg_dump: String,
}
impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            mysql_dump: default_mysql_dump(),
            pg_dump: default_pg_dump(),
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct DkimConfig {
    /// Which DKIM UI should open first when both implementations are enabled.
    /// Supported values: "postfixadmin" and "rspamd".
    /// This selects the UI backend only; DKIM keys are always scoped per domain.
    #[serde(default = "default_dkim_backend")]
    pub default_backend: String,
    /// Allow mailbox users to view public DNS records for their own domain without DKIM write access.
    #[serde(default = "default_true")]
    pub user_read_only: bool,
}
impl Default for DkimConfig {
    fn default() -> Self {
        Self {
            default_backend: default_dkim_backend(),
            user_read_only: true,
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct RspamdDkimConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_rspamadm")]
    pub rspamadm: String,
    #[serde(default = "default_rspamd_key_dir")]
    pub key_dir: String,
    #[serde(default = "default_rspamd_signing_config")]
    pub signing_config: String,
    #[serde(default = "default_rspamd_selector_map")]
    pub selector_map: String,
    #[serde(default = "default_rspamd_path_map")]
    pub path_map: String,
    #[serde(default = "default_rspamd_selector")]
    pub default_selector: String,
    #[serde(default = "default_rspamd_key_bits")]
    pub key_bits: u16,
    /// Optional argv-safe reload command, e.g. ["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "reload", "rspamd"].
    #[serde(default)]
    pub reload_command: Vec<String>,
    /// Development-only fake key generation; never accepted in production.
    #[serde(default)]
    pub dev_mock: bool,
}
impl Default for RspamdDkimConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            rspamadm: default_rspamadm(),
            key_dir: default_rspamd_key_dir(),
            signing_config: default_rspamd_signing_config(),
            selector_map: default_rspamd_selector_map(),
            path_map: default_rspamd_path_map(),
            default_selector: default_rspamd_selector(),
            key_bits: default_rspamd_key_bits(),
            reload_command: Vec::new(),
            dev_mock: false,
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct SieveConfig {
    /// Optional ManageSieve integration for mailbox users.
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_sieve_host")]
    pub host: String,
    #[serde(default = "default_sieve_port")]
    pub port: u16,
    /// starttls | implicit | none
    #[serde(default = "default_sieve_tls_mode")]
    pub tls_mode: String,
    /// Plaintext SASL PLAIN is blocked unless this is explicitly enabled.
    #[serde(default)]
    pub allow_insecure_auth: bool,
    #[serde(default = "default_sieve_timeout_secs")]
    pub timeout_secs: u64,
    /// Blocks PUT/DELETE/activate operations while still allowing status/list/get/check.
    #[serde(default)]
    pub read_only: bool,
}
impl Default for SieveConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            host: default_sieve_host(),
            port: default_sieve_port(),
            tls_mode: default_sieve_tls_mode(),
            allow_insecure_auth: false,
            timeout_secs: default_sieve_timeout_secs(),
            read_only: false,
        }
    }
}

impl AppConfig {
    pub fn load() -> AppResult<Self> {
        let path = std::env::var_os("POSTFIXADMIN_RS_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("config.toml"));
        let figment = Figment::new()
            .merge(Toml::file(&path))
            .merge(Env::prefixed("POSTFIXADMIN_RS__").split("__"));
        let config: Self = figment
            .extract()
            .map_err(|e| AppError::config(format!("{}: {e}", path.display())))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> AppResult<()> {
        if !matches!(
            self.database.backend.as_str(),
            "mysql" | "mysqli" | "pgsql" | "postgres" | "sqlite"
        ) {
            return Err(AppError::config(
                "database.backend must be mysql, pgsql or sqlite",
            ));
        }
        if self.password.min_letters + self.password.min_digits
            > self.password.min_length.saturating_mul(4)
        {
            return Err(AppError::config("password validation limits look invalid"));
        }
        if self.default_language.is_empty()
            || self.default_language.len() > 16
            || !self
                .default_language
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(AppError::config(
                "default_language must be a short language tag such as en or pl-PL",
            ));
        }
        if self.security.allow_legacy_shell_hooks {
            return Err(AppError::config(
                "security.allow_legacy_shell_hooks is intentionally unsupported; configure argv-safe hooks instead",
            ));
        }
        if self.database.dev_mock {
            if self.environment != "development" {
                return Err(AppError::config(
                    "database.dev_mock is allowed only with environment = development",
                ));
            }
            if self.database.backend != "sqlite" {
                return Err(AppError::config(
                    "database.dev_mock requires database.backend = sqlite",
                ));
            }
        }
        for proxy in &self.security.trusted_proxies {
            if crate::net::parse_cidr(proxy).is_none() {
                return Err(AppError::config(format!(
                    "security.trusted_proxies contains an invalid IP/CIDR: {proxy}"
                )));
            }
        }
        if self.environment == "production" && !self.security.cookie_secure {
            tracing::warn!(
                "security.cookie_secure=false in production: session cookies will be sent over plain HTTP"
            );
        }
        if self.security.session_timeout_minutes == 0 || self.security.login_attempts == 0 {
            return Err(AppError::config(
                "session timeout and login attempts must be non-zero",
            ));
        }
        if self.features.domain_dns_status_check > 2 {
            return Err(AppError::config(
                "domain_dns_status_check must be 0, 1 or 2",
            ));
        }
        if self.defaults.quota_level_med_pct > 100
            || self.defaults.quota_level_high_pct > 100
            || self.defaults.quota_level_med_pct >= self.defaults.quota_level_high_pct
        {
            return Err(AppError::config(
                "quota level thresholds must satisfy 0 <= medium < high <= 100",
            ));
        }
        if !matches!(
            self.dkim.default_backend.as_str(),
            "postfixadmin" | "rspamd"
        ) {
            return Err(AppError::config(
                "dkim.default_backend must be postfixadmin or rspamd",
            ));
        }
        if self.sieve.enabled {
            if self.sieve.host.trim().is_empty() || self.sieve.host.contains('\0') {
                return Err(AppError::config(
                    "sieve.host must be non-empty and must not contain NUL",
                ));
            }
            if self.sieve.port == 0 || self.sieve.timeout_secs == 0 {
                return Err(AppError::config(
                    "sieve.port and sieve.timeout_secs must be non-zero",
                ));
            }
            if !matches!(
                self.sieve.tls_mode.as_str(),
                "starttls" | "implicit" | "none"
            ) {
                return Err(AppError::config(
                    "sieve.tls_mode must be starttls, implicit or none",
                ));
            }
            if self.sieve.tls_mode == "none"
                && !self.sieve.allow_insecure_auth
                && self.sieve.host != "127.0.0.1"
                && self.sieve.host != "localhost"
                && self.sieve.host != "::1"
            {
                return Err(AppError::config(
                    "sieve plaintext authentication is blocked for non-local hosts unless sieve.allow_insecure_auth = true",
                ));
            }
        }
        if !self.defaults.maildir_template.is_empty() {
            let template = &self.defaults.maildir_template;
            if template.starts_with('/') || template.contains("..") || template.contains('\0') {
                return Err(AppError::config(
                    "defaults.maildir_template must be a relative path without '..' or NUL",
                ));
            }
            let mut stripped = template
                .replace("{domain}", "")
                .replace("{local_part}", "")
                .replace("{username}", "");
            stripped = stripped.replace("{{", "").replace("}}", "");
            if stripped.contains('{') || stripped.contains('}') {
                return Err(AppError::config(
                    "defaults.maildir_template contains an unknown placeholder",
                ));
            }
        }
        if self.defaults.create_mailbox_subdirs.iter().any(|name| {
            let name = name.trim();
            name.is_empty() || name.contains('\0') || name.contains("..") || name.starts_with('/')
        }) {
            return Err(AppError::config(
                "defaults.create_mailbox_subdirs contains an unsafe mailbox name",
            ));
        }
        if self.rspamd_dkim.enabled {
            if self.rspamd_dkim.default_selector.is_empty()
                || self.rspamd_dkim.default_selector.len() > 63
                || !self
                    .rspamd_dkim
                    .default_selector
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(AppError::config("rspamd_dkim.default_selector is invalid"));
            }
            if !(1024..=4096).contains(&self.rspamd_dkim.key_bits) {
                return Err(AppError::config(
                    "rspamd_dkim.key_bits must be between 1024 and 4096",
                ));
            }
            if self.rspamd_dkim.dev_mock && self.environment != "development" {
                return Err(AppError::config(
                    "rspamd_dkim.dev_mock is allowed only with environment = development",
                ));
            }
            for value in [
                &self.rspamd_dkim.key_dir,
                &self.rspamd_dkim.signing_config,
                &self.rspamd_dkim.selector_map,
                &self.rspamd_dkim.path_map,
            ] {
                if value.is_empty() || value.contains('\0') {
                    return Err(AppError::config(
                        "rspamd_dkim paths must be non-empty and must not contain NUL",
                    ));
                }
                if !self.rspamd_dkim.dev_mock && !std::path::Path::new(value).is_absolute() {
                    return Err(AppError::config(
                        "rspamd_dkim production paths must be absolute",
                    ));
                }
            }
            if self
                .rspamd_dkim
                .reload_command
                .iter()
                .any(|arg| arg.contains('\0'))
            {
                return Err(AppError::config("rspamd_dkim.reload_command contains NUL"));
            }
            if !self.rspamd_dkim.dev_mock
                && !self.rspamd_dkim.reload_command.is_empty()
                && !std::path::Path::new(&self.rspamd_dkim.reload_command[0]).is_absolute()
            {
                return Err(AppError::config(
                    "rspamd_dkim.reload_command[0] must be an absolute executable path",
                ));
            }
        }
        self.validate_table_names()?;
        Ok(())
    }

    fn validate_table_names(&self) -> AppResult<()> {
        let names = [
            &self.database.prefix,
            &self.database.tables.admin,
            &self.database.tables.alias,
            &self.database.tables.alias_domain,
            &self.database.tables.config,
            &self.database.tables.domain,
            &self.database.tables.domain_admins,
            &self.database.tables.fetchmail,
            &self.database.tables.log,
            &self.database.tables.mailbox,
            &self.database.tables.vacation,
            &self.database.tables.vacation_notification,
            &self.database.tables.quota,
            &self.database.tables.quota2,
            &self.database.tables.dkim,
            &self.database.tables.dkim_signing,
            &self.database.tables.totp_exception_address,
            &self.database.tables.mailbox_app_password,
            &self.database.tables.admin_preferences,
        ];
        for name in names {
            if !name.is_empty() && !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                return Err(AppError::config(format!(
                    "unsafe database identifier: {name:?}"
                )));
            }
        }
        Ok(())
    }

    pub fn normalized_base_path(&self) -> String {
        let mut p = self.base_path.trim().to_string();
        if p.is_empty() || p == "/" {
            return "/".into();
        }
        if !p.starts_with('/') {
            p.insert(0, '/');
        }
        while p.ends_with('/') {
            p.pop();
        }
        p
    }

    pub fn database_url(&self) -> AppResult<String> {
        match self.database.backend.as_str() {
            "sqlite" => {
                let path = self.database.path.as_deref().unwrap_or(&self.database.name);
                if path.is_empty() {
                    return Err(AppError::config(
                        "sqlite requires database.path or database.name",
                    ));
                }
                if path.starts_with("sqlite:") {
                    Ok(path.to_string())
                } else if self.database.dev_mock {
                    Ok(format!("sqlite://{path}?mode=rwc"))
                } else {
                    Ok(format!("sqlite://{path}"))
                }
            }
            "pgsql" | "postgres" => {
                let user = urlencoding::encode(&self.database.user);
                let pass = urlencoding::encode(&self.database.password);
                let tls = match (self.database.use_ssl, self.database.verify_server_cert) {
                    (false, _) => "?sslmode=disable",
                    (true, true) => "?sslmode=verify-full",
                    (true, false) => "?sslmode=require",
                };
                Ok(format!(
                    "postgres://{user}:{pass}@{}:{}/{}{}",
                    self.database.host, self.database.port, self.database.name, tls
                ))
            }
            _ => {
                let user = urlencoding::encode(&self.database.user);
                let pass = urlencoding::encode(&self.database.password);
                let tls = match (self.database.use_ssl, self.database.verify_server_cert) {
                    (false, _) => "",
                    (true, true) => "?ssl-mode=VERIFY_IDENTITY",
                    (true, false) => "?ssl-mode=REQUIRED",
                };
                Ok(format!(
                    "mysql://{user}:{pass}@{}:{}/{}{}",
                    self.database.host, self.database.port, self.database.name, tls
                ))
            }
        }
    }
}

impl Default for NamePolicy {
    fn default() -> Self {
        Self::Enabled(false)
    }
}
