use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountKind {
    Admin,
    User,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    GlobalAdmin,
    Admin,
    User,
}

impl Role {
    pub fn is_admin(self) -> bool {
        matches!(self, Self::GlobalAdmin | Self::Admin)
    }
    pub fn is_global(self) -> bool {
        self == Self::GlobalAdmin
    }
}

#[derive(Debug, Clone)]
pub struct LoginRecord {
    pub password: String,
    pub active: bool,
    pub superadmin: bool,
    pub totp_secret: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DomainSummary {
    pub domain: String,
    pub description: String,
    pub aliases: i64,
    pub mailboxes: i64,
    pub maxquota: i64,
    pub quota: i64,
    pub transport: String,
    pub backupmx: bool,
    pub active: bool,
    pub password_expiry: Option<i64>,
    pub dns_active: Option<bool>,
    pub dns_checked: Option<String>,
    pub alias_count: i64,
    pub mailbox_count: i64,
    /// Sum of the mailbox quotas (MB).
    pub quota_allocated_mb: i64,
    /// Used storage reported by Dovecot (MB), if quota tracking is enabled.
    pub quota_used_mb: Option<i64>,
    pub can_edit: bool,
}

#[derive(Debug, Deserialize)]
pub struct DomainInput {
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub description: String,
    pub aliases: Option<i64>,
    pub mailboxes: Option<i64>,
    pub maxquota: Option<i64>,
    pub quota: Option<i64>,
    pub transport: Option<String>,
    #[serde(default)]
    pub backupmx: bool,
    #[serde(default = "default_true")]
    pub active: bool,
    pub password_expiry: Option<i64>,
    #[serde(default = "default_true")]
    pub default_aliases: bool,
}

/// One page of a list result.
#[derive(Debug, Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub total: i64,
    pub page: usize,
    pub page_size: usize,
}

/// Common list query parameters (`list-virtual.php` style).
#[derive(Debug, Default, Deserialize)]
pub struct ListQuery {
    pub domain: Option<String>,
    /// Free-text search.
    pub q: Option<String>,
    /// 1-based page number.
    pub page: Option<usize>,
    /// Page size; `0` returns everything.
    pub page_size: Option<usize>,
    /// Optional status filter (aliases): active | inactive | forward | catchall
    pub status: Option<String>,
}

impl ListQuery {
    /// Returns `(limit, offset, page, page_size)`; `limit == None` = unlimited.
    pub fn paging(&self, default_size: usize) -> (Option<i64>, i64, usize, usize) {
        let size = self.page_size.unwrap_or(default_size).min(500);
        let page = self.page.unwrap_or(1).max(1);
        if size == 0 {
            return (None, 0, 1, 0);
        }
        (Some(size as i64), ((page - 1) * size) as i64, page, size)
    }

    pub fn search(&self) -> Option<String> {
        self.q
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(|q| q.chars().take(128).collect())
    }
}

#[derive(Debug, Serialize)]
pub struct MailboxSummary {
    pub username: String,
    pub name: String,
    pub maildir: String,
    pub quota: i64,
    pub local_part: String,
    pub domain: String,
    pub active: bool,
    pub smtp_active: Option<bool>,
    pub password_expiry: Option<String>,
    pub phone: String,
    pub email_other: String,
    pub used_quota_bytes: Option<i64>,
    pub vacation_active: bool,
    pub created: Option<String>,
    pub modified: Option<String>,
    /// Quota in MB (`-1` = disabled, `0` = unlimited).
    pub quota_mb: i64,
    /// Forwarding targets of the mailbox alias (without the mailbox itself and
    /// without the internal vacation address).
    pub forward_to: Vec<String>,
    /// Mail is delivered to the mailbox (alias contains the mailbox itself).
    pub deliver_to_mailbox: bool,
    pub totp_enabled: bool,
    pub password_expired: bool,
}

#[derive(Debug, Deserialize)]
pub struct MailboxInput {
    pub username: Option<String>,
    pub local_part: Option<String>,
    #[serde(default)]
    pub domain: String,
    pub name: Option<String>,
    pub password: Option<String>,
    /// Quota in MB.
    pub quota: Option<i64>,
    pub active: Option<bool>,
    pub smtp_active: Option<bool>,
    pub phone: Option<String>,
    pub email_other: Option<String>,
    #[serde(default)]
    pub send_welcome: bool,
}

#[derive(Debug, Serialize)]
pub struct AliasSummary {
    pub address: String,
    pub goto: Vec<String>,
    pub domain: String,
    pub description: String,
    pub active: bool,
    pub is_mailbox: bool,
    pub technical: bool,
    pub status: Vec<String>,
    pub catch_all: bool,
    pub can_edit: bool,
    pub can_delete: bool,
    pub modified: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AliasInput {
    pub address: Option<String>,
    pub local_part: Option<String>,
    #[serde(default)]
    pub domain: String,
    pub goto: Option<Vec<String>>,
    pub description: Option<String>,
    pub active: Option<bool>,
    #[serde(default)]
    pub save_goto_default: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AliasDomainInput {
    pub alias_domain: String,
    pub target_domain: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub active: bool,
}

#[derive(Debug, Serialize)]
pub struct AliasDomainSummary {
    pub alias_domain: String,
    pub target_domain: String,
    pub description: String,
    pub active: bool,
    pub modified: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AdminSummary {
    pub username: String,
    pub superadmin: bool,
    pub active: bool,
    pub phone: String,
    pub email_other: String,
    pub domains: Vec<String>,
    pub totp_enabled: bool,
}

#[derive(Debug, Deserialize)]
pub struct AdminInput {
    pub username: String,
    pub password: Option<String>,
    #[serde(default)]
    pub superadmin: bool,
    #[serde(default = "default_true")]
    pub active: bool,
    #[serde(default)]
    pub phone: String,
    #[serde(default)]
    pub email_other: String,
    #[serde(default)]
    pub domains: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FetchmailInput {
    pub id: Option<i64>,
    pub mailbox: String,
    pub src_server: String,
    pub src_port: Option<i64>,
    pub src_auth: Option<String>,
    pub src_user: String,
    pub src_password: String,
    #[serde(default)]
    pub src_folder: String,
    #[serde(default = "default_poll_time")]
    pub poll_time: i64,
    #[serde(default)]
    pub fetchall: bool,
    #[serde(default)]
    pub keep: bool,
    pub protocol: Option<String>,
    #[serde(default)]
    pub usessl: bool,
    #[serde(default)]
    pub sslcertck: bool,
    #[serde(default)]
    pub sslcertpath: String,
    #[serde(default)]
    pub sslfingerprint: String,
    #[serde(default)]
    pub extra_options: String,
    #[serde(default)]
    pub mda: String,
    #[serde(default = "default_true")]
    pub active: bool,
}
fn default_poll_time() -> i64 {
    10
}

#[derive(Debug, Serialize)]
pub struct FetchmailSummary {
    pub id: i64,
    pub domain: String,
    pub mailbox: String,
    pub src_server: String,
    pub src_port: Option<i64>,
    pub src_auth: Option<String>,
    pub src_user: String,
    pub src_folder: String,
    pub poll_time: i64,
    pub fetchall: bool,
    pub keep: bool,
    pub protocol: Option<String>,
    pub usessl: bool,
    pub sslcertck: bool,
    pub sslcertpath: String,
    pub sslfingerprint: String,
    pub extra_options: String,
    pub returned_text: String,
    pub mda: String,
    pub active: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VacationInput {
    pub email: String,
    pub subject: String,
    pub body: String,
    #[serde(default)]
    pub interval_time: i64,
    pub active_from: String,
    pub active_until: String,
    #[serde(default = "default_true")]
    pub active: bool,
}

#[derive(Debug, Serialize)]
pub struct VacationSummary {
    pub email: String,
    pub subject: String,
    pub body: String,
    pub interval_time: i64,
    pub active_from: String,
    pub active_until: String,
    pub active: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DkimKeyInput {
    pub id: Option<i64>,
    pub domain_name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_selector")]
    pub selector: String,
    pub private_key: Option<String>,
    pub public_key: Option<String>,
}
fn default_selector() -> String {
    "default".into()
}

#[derive(Debug, Serialize)]
pub struct DkimKeySummary {
    pub id: i64,
    pub domain_name: String,
    pub description: String,
    pub selector: String,
    pub public_key: String,
    pub has_private_key: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DkimSigningInput {
    pub id: Option<i64>,
    pub author: String,
    pub dkim_id: i64,
}

#[derive(Debug, Serialize)]
pub struct LogEntry {
    pub timestamp: String,
    pub username: String,
    pub domain: String,
    pub action: String,
    pub data: String,
}

#[derive(Debug, Serialize)]
pub struct AppPasswordSummary {
    pub id: i64,
    pub username: String,
    pub description: String,
}
#[derive(Debug, Deserialize)]
pub struct AppPasswordInput {
    pub description: String,
    pub password: String,
    pub current_password: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TotpExceptionInput {
    pub id: Option<i64>,
    pub ip: String,
    pub username: Option<String>,
    pub description: String,
    pub current_password: Option<String>,
}
#[derive(Debug, Serialize)]
pub struct TotpExceptionSummary {
    pub id: i64,
    pub ip: String,
    pub username: Option<String>,
    pub description: String,
}

#[derive(Debug, Deserialize)]
pub struct PasswordChangeInput {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Debug, Deserialize)]
pub struct SendMailInput {
    pub to: String,
    pub subject: String,
    pub body: String,
}
#[derive(Debug, Deserialize)]
pub struct BroadcastInput {
    pub name: String,
    pub subject: String,
    pub message: String,
    pub domains: Vec<String>,
    #[serde(default)]
    pub mailboxes_only: bool,
}

fn default_true() -> bool {
    true
}
