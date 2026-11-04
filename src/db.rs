use std::sync::Arc;

use dashmap::DashMap;

use sqlx::{
    AnyPool, Row,
    any::{AnyPoolOptions, AnyRow},
};

use crate::{
    config::{AppConfig, TableNames},
    error::AppResult,
    models::{AccountKind, LoginRecord},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    MySql,
    Postgres,
    Sqlite,
}

#[derive(Debug, Clone, Copy)]
pub enum Table {
    Admin,
    Alias,
    AliasDomain,
    Config,
    Domain,
    DomainAdmins,
    Fetchmail,
    Log,
    Mailbox,
    Vacation,
    VacationNotification,
    Quota,
    Quota2,
    Dkim,
    DkimSigning,
    TotpException,
    MailboxAppPassword,
    AdminPreferences,
}

#[derive(Clone)]
pub struct Db {
    pool: AnyPool,
    dialect: Dialect,
    prefix: Arc<str>,
    tables: Arc<TableNames>,
    column_cache: Arc<DashMap<String, bool>>,
}

impl Db {
    pub async fn connect(config: &AppConfig) -> AppResult<Self> {
        sqlx::any::install_default_drivers();
        let dialect = match config.database.backend.as_str() {
            "pgsql" | "postgres" => Dialect::Postgres,
            "sqlite" => Dialect::Sqlite,
            _ => Dialect::MySql,
        };
        let url = config.database_url()?;
        let pool = AnyPoolOptions::new()
            .max_connections(config.database.max_connections)
            .connect(&url)
            .await?;
        Ok(Self {
            pool,
            dialect,
            prefix: Arc::from(config.database.prefix.clone()),
            tables: Arc::new(config.database.tables.clone()),
            column_cache: Arc::new(DashMap::new()),
        })
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    pub fn forget_column_cache(&self) {
        self.column_cache.clear();
    }

    pub fn pool(&self) -> &AnyPool {
        &self.pool
    }
    pub fn dialect(&self) -> Dialect {
        self.dialect
    }

    pub fn table(&self, key: Table) -> String {
        let raw = match key {
            Table::Admin => &self.tables.admin,
            Table::Alias => &self.tables.alias,
            Table::AliasDomain => &self.tables.alias_domain,
            Table::Config => &self.tables.config,
            Table::Domain => &self.tables.domain,
            Table::DomainAdmins => &self.tables.domain_admins,
            Table::Fetchmail => &self.tables.fetchmail,
            Table::Log => &self.tables.log,
            Table::Mailbox => &self.tables.mailbox,
            Table::Vacation => &self.tables.vacation,
            Table::VacationNotification => &self.tables.vacation_notification,
            Table::Quota => &self.tables.quota,
            Table::Quota2 => &self.tables.quota2,
            Table::Dkim => &self.tables.dkim,
            Table::DkimSigning => &self.tables.dkim_signing,
            Table::TotpException => &self.tables.totp_exception_address,
            Table::MailboxAppPassword => &self.tables.mailbox_app_password,
            Table::AdminPreferences => &self.tables.admin_preferences,
        };
        self.quote_ident(&format!("{}{}", self.prefix, raw))
    }

    pub fn quote_ident(&self, ident: &str) -> String {
        match self.dialect {
            Dialect::MySql => format!("`{ident}`"),
            Dialect::Postgres | Dialect::Sqlite => format!("\"{ident}\""),
        }
    }

    pub fn q(&self, template: &str) -> String {
        if self.dialect != Dialect::Postgres {
            return template.to_string();
        }
        let mut n = 0usize;
        let mut out = String::with_capacity(template.len() + 16);
        for ch in template.chars() {
            if ch == '?' {
                n += 1;
                out.push('$');
                out.push_str(&n.to_string());
            } else {
                out.push(ch);
            }
        }
        out
    }

    pub fn cast_text(&self, expr: &str) -> String {
        match self.dialect {
            Dialect::MySql => format!("CAST({expr} AS CHAR)"),
            Dialect::Postgres | Dialect::Sqlite => format!("CAST({expr} AS TEXT)"),
        }
    }

    /// Normalize integer-like flag columns before they enter sqlx::Any.
    ///
    /// MySQL represents PostfixAdmin boolean flags as TINYINT(1). sqlx::Any
    /// intentionally supports only a common subset of backend type metadata and
    /// cannot map MySQL's TINY type directly. Casting at the SQL boundary keeps
    /// the API portable across MySQL/MariaDB, PostgreSQL and SQLite.
    pub fn cast_i64(&self, expr: &str) -> String {
        match self.dialect {
            Dialect::MySql => format!("CAST({expr} AS SIGNED)"),
            // PostgreSQL has no boolean -> bigint cast; boolean -> integer exists.
            Dialect::Postgres => format!("CAST(CAST({expr} AS INTEGER) AS BIGINT)"),
            Dialect::Sqlite => format!("CAST({expr} AS INTEGER)"),
        }
    }

    /// Placeholder for a timestamp value bound as text. PostgreSQL does not
    /// coerce a text parameter into a timestamp column implicitly.
    pub fn ts_param(&self) -> &'static str {
        match self.dialect {
            Dialect::Postgres => "CAST(? AS TIMESTAMP)",
            Dialect::MySql | Dialect::Sqlite => "?",
        }
    }

    pub fn flag(&self, expr: &str, alias: &str) -> String {
        format!("{} AS {alias}", self.cast_i64(expr))
    }

    pub async fn has_column(&self, table: Table, column: &str) -> AppResult<bool> {
        let physical = match table {
            Table::Admin => &self.tables.admin,
            Table::Alias => &self.tables.alias,
            Table::AliasDomain => &self.tables.alias_domain,
            Table::Config => &self.tables.config,
            Table::Domain => &self.tables.domain,
            Table::DomainAdmins => &self.tables.domain_admins,
            Table::Fetchmail => &self.tables.fetchmail,
            Table::Log => &self.tables.log,
            Table::Mailbox => &self.tables.mailbox,
            Table::Vacation => &self.tables.vacation,
            Table::VacationNotification => &self.tables.vacation_notification,
            Table::Quota => &self.tables.quota,
            Table::Quota2 => &self.tables.quota2,
            Table::Dkim => &self.tables.dkim,
            Table::DkimSigning => &self.tables.dkim_signing,
            Table::TotpException => &self.tables.totp_exception_address,
            Table::MailboxAppPassword => &self.tables.mailbox_app_password,
            Table::AdminPreferences => &self.tables.admin_preferences,
        };
        let table_name = format!("{}{}", self.prefix, physical);
        let cache_key = format!("{table_name}.{column}");
        if let Some(value) = self.column_cache.get(&cache_key) {
            return Ok(*value);
        }
        let exists = match self.dialect {
            Dialect::MySql => {
                let sql = self.q("SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ? LIMIT 1");
                sqlx::query(&sql)
                    .bind(&table_name)
                    .bind(column)
                    .fetch_optional(&self.pool)
                    .await?
                    .is_some()
            }
            Dialect::Postgres => {
                let sql = self.q("SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ? AND column_name = ? LIMIT 1");
                sqlx::query(&sql)
                    .bind(&table_name)
                    .bind(column)
                    .fetch_optional(&self.pool)
                    .await?
                    .is_some()
            }
            Dialect::Sqlite => {
                let pragma = format!("PRAGMA table_info({})", self.quote_ident(&table_name));
                let rows = sqlx::query(&pragma).fetch_all(&self.pool).await?;
                rows.iter().any(|r| row_string(r, "name") == column)
            }
        };
        self.column_cache.insert(cache_key, exists);
        Ok(exists)
    }

    pub async fn has_table(&self, table: Table) -> bool {
        let name = self.table(table);
        sqlx::query(&format!("SELECT 1 FROM {name} LIMIT 1"))
            .fetch_optional(&self.pool)
            .await
            .is_ok()
    }

    pub async fn ping(&self) -> AppResult<()> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }

    /// Creates an isolated SQLite database used only by `dev.sh`: the regular
    /// PostfixAdmin schema (same code path as `--init-schema`) plus test data.
    pub async fn initialize_dev_mock(&self, config: &AppConfig) -> AppResult<()> {
        if !config.database.dev_mock || self.dialect != Dialect::Sqlite {
            return Ok(());
        }
        crate::schema::upgrade(self, false).await?;
        let admin = self.table(Table::Admin);
        let existing = sqlx::query(&format!("SELECT COUNT(*) AS n FROM {admin}"))
            .fetch_one(&self.pool)
            .await?;
        if row_i64(&existing, "n") > 0 {
            tracing::info!("development PostfixAdmin mock database is ready");
            return Ok(());
        }
        let domain = self.table(Table::Domain);
        let domain_admins = self.table(Table::DomainAdmins);
        let mailbox = self.table(Table::Mailbox);
        let alias = self.table(Table::Alias);
        let alias_domain = self.table(Table::AliasDomain);
        let admin_preferences = self.table(Table::AdminPreferences);
        let quota2 = self.table(Table::Quota2);
        let now = "CURRENT_TIMESTAMP";
        let seeds = [
            format!(
                "INSERT INTO {domain} (domain,description,aliases,mailboxes,maxquota,quota,transport,backupmx,created,modified,active,password_expiry,dns_active,dns_checked) VALUES ('example.test','Development mock domain',100,100,1024,10240,'virtual',0,{now},{now},1,90,1,{now})"
            ),
            format!(
                "INSERT INTO {domain} (domain,description,aliases,mailboxes,maxquota,quota,transport,backupmx,created,modified,active,password_expiry) VALUES ('second.test','Second development domain',10,5,512,2048,'virtual',0,{now},{now},1,0)"
            ),
            format!(
                "INSERT INTO {domain} (domain,description,aliases,mailboxes,maxquota,quota,transport,backupmx,created,modified,active,password_expiry) VALUES ('alias.example.test','Alias domain for example.test',0,0,0,0,'virtual',0,{now},{now},1,0)"
            ),
            format!(
                "INSERT INTO {admin} (username,password,superadmin,created,modified,active,email_other) VALUES ('admin@example.test','{{PLAIN}}admin123',1,{now},{now},1,'admin@example.test')"
            ),
            format!(
                "INSERT INTO {domain_admins} (username,domain,created,active) VALUES ('admin@example.test','ALL',{now},1)"
            ),
            format!(
                "INSERT INTO {admin} (username,password,superadmin,created,modified,active,email_other) VALUES ('domain-admin@example.test','{{PLAIN}}domain123',0,{now},{now},1,'domain-admin@example.test')"
            ),
            format!(
                "INSERT INTO {domain_admins} (username,domain,created,active) VALUES ('domain-admin@example.test','example.test',{now},1)"
            ),
            format!(
                "INSERT INTO {mailbox} (username,password,name,maildir,quota,local_part,domain,created,modified,active,smtp_active,email_other,password_expiry) VALUES ('user@example.test','{{PLAIN}}user123','Development User','example.test/user/',104857600,'user','example.test',{now},{now},1,1,'user@example.test','9999-12-31 23:59:59')"
            ),
            format!(
                "INSERT INTO {alias} (address,goto,domain,description,created,modified,active) VALUES ('user@example.test','user@example.test','example.test','',{now},{now},1)"
            ),
            format!(
                "INSERT INTO {alias} (address,goto,domain,description,created,modified,active) VALUES ('support@example.test','user@example.test','example.test','Development alias',{now},{now},1)"
            ),
            format!(
                "INSERT INTO {alias} (address,goto,domain,description,created,modified,active) VALUES ('old-forward@example.test','user@example.test','example.test','Inactive alias for bulk-delete testing',{now},{now},0)"
            ),
            format!(
                "INSERT INTO {alias} (address,goto,domain,description,created,modified,active) VALUES ('postmaster@example.test','admin@example.test','example.test','',{now},{now},1)"
            ),
            format!(
                "INSERT INTO {alias_domain} (alias_domain,target_domain,description,created,modified,active) VALUES ('alias.example.test','example.test','Development alias domain',{now},{now},1)"
            ),
            format!(
                "INSERT INTO {admin_preferences} (username,pref_key,pref_value) VALUES ('admin@example.test','alias_goto_default','user@example.test')"
            ),
            format!(
                "INSERT INTO {quota2} (username,bytes,messages) VALUES ('user@example.test',12582912,42)"
            ),
        ];
        for statement in seeds {
            sqlx::query(&statement).execute(&self.pool).await?;
        }
        tracing::info!("development PostfixAdmin mock database is ready");
        Ok(())
    }

    pub async fn check_schema(&self, config: &AppConfig) -> AppResult<Vec<String>> {
        let required = [
            Table::Admin,
            Table::Domain,
            Table::DomainAdmins,
            Table::Alias,
            Table::Mailbox,
        ];
        let mut warnings = Vec::new();
        for table in required {
            if !self.has_table(table).await {
                warnings.push(format!("missing required table {}", self.table(table)));
            }
        }
        let optional = [
            (config.features.logging, Table::Log, "logging"),
            (
                config.features.alias_domain,
                Table::AliasDomain,
                "alias_domain",
            ),
            (config.features.fetchmail, Table::Fetchmail, "fetchmail"),
            (config.features.vacation, Table::Vacation, "vacation"),
            (
                config.features.vacation,
                Table::VacationNotification,
                "vacation_notification",
            ),
            (config.features.dkim, Table::Dkim, "dkim"),
            (config.features.dkim, Table::DkimSigning, "dkim_signing"),
            (
                config.features.totp,
                Table::TotpException,
                "totp_exception_address",
            ),
            (
                config.features.app_passwords,
                Table::MailboxAppPassword,
                "mailbox_app_password",
            ),
        ];
        for (enabled, table, feature) in optional {
            if enabled && !self.has_table(table).await {
                warnings.push(format!(
                    "feature {feature} is enabled but table {} is missing",
                    self.table(table)
                ));
            }
        }
        if config.features.totp {
            for (table, label) in [(Table::Admin, "admin"), (Table::Mailbox, "mailbox")] {
                if self.has_table(table).await && !self.has_column(table, "totp_secret").await? {
                    warnings.push(format!("TOTP enabled but {label}.totp_secret is missing"));
                }
            }
        }
        if config.features.smtp_active_flag
            && self.has_table(Table::Mailbox).await
            && !self.has_column(Table::Mailbox, "smtp_active").await?
        {
            warnings.push("smtp_active_flag enabled but mailbox.smtp_active is missing".into());
        }
        if config.features.password_expiration {
            if self.has_table(Table::Mailbox).await
                && !self.has_column(Table::Mailbox, "password_expiry").await?
            {
                warnings.push(
                    "password_expiration enabled but mailbox.password_expiry is missing".into(),
                );
            }
            if self.has_table(Table::Domain).await
                && !self.has_column(Table::Domain, "password_expiry").await?
            {
                warnings.push(
                    "password_expiration enabled but domain.password_expiry is missing".into(),
                );
            }
        }
        for (enabled, table, label) in [
            (
                config.features.forgotten_user_password_reset,
                Table::Mailbox,
                "user password recovery",
            ),
            (
                config.features.forgotten_admin_password_reset,
                Table::Admin,
                "admin password recovery",
            ),
        ] {
            if enabled && self.has_table(table).await {
                for column in ["token", "token_validity", "email_other"] {
                    if !self.has_column(table, column).await? {
                        warnings.push(format!(
                            "{label} enabled but {}.{column} is missing",
                            self.table(table)
                        ));
                    }
                }
            }
        }
        Ok(warnings)
    }

    pub async fn login_record(
        &self,
        kind: AccountKind,
        username: &str,
    ) -> AppResult<Option<LoginRecord>> {
        let table_key = match kind {
            AccountKind::Admin => Table::Admin,
            AccountKind::User => Table::Mailbox,
        };
        let table = self.table(table_key);
        let active_expr = self.flag("active", "active");
        let super_expr = if kind == AccountKind::Admin
            && self
                .has_column(Table::Admin, "superadmin")
                .await
                .unwrap_or(false)
        {
            self.flag("superadmin", "superadmin")
        } else {
            "0 AS superadmin".to_string()
        };
        let totp_expr = if self
            .has_column(table_key, "totp_secret")
            .await
            .unwrap_or(false)
        {
            "totp_secret"
        } else {
            "NULL AS totp_secret"
        };
        let sql = self.q(&format!("SELECT password, {active_expr}, {super_expr}, {totp_expr} FROM {table} WHERE username = ? LIMIT 1"));
        let row = sqlx::query(&sql)
            .bind(username)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|row| LoginRecord {
            password: row_string(&row, "password"),
            active: row_bool(&row, "active"),
            superadmin: row_bool(&row, "superadmin"),
            totp_secret: row_opt_string(&row, "totp_secret"),
        }))
    }

    /// Domains a (non-global) administrator may manage. Mirrors PostfixAdmin's
    /// `list_domains_for_admin()`: only assigned domains that are active and
    /// not backup MX. Global administrators get the raw assignment list (which
    /// contains `ALL`).
    pub async fn allowed_domains(&self, username: &str) -> AppResult<Vec<String>> {
        let table = self.table(Table::DomainAdmins);
        let sql = self.q(&format!(
            "SELECT domain FROM {table} WHERE username = ? AND active = ? ORDER BY domain"
        ));
        let rows = sqlx::query(&sql)
            .bind(username)
            .bind(true)
            .fetch_all(&self.pool)
            .await?;
        let assigned: Vec<String> = rows.iter().map(|r| row_string(r, "domain")).collect();
        if assigned.iter().any(|d| d == "ALL") {
            return Ok(assigned);
        }
        let domain = self.table(Table::Domain);
        let sql = self.q(&format!(
            "SELECT d.domain FROM {domain} d INNER JOIN {table} da ON da.domain = d.domain \
             WHERE da.username = ? AND da.active = ? AND d.active = ? AND d.backupmx = ? \
             AND d.domain <> 'ALL' ORDER BY d.domain"
        ));
        let rows = sqlx::query(&sql)
            .bind(username)
            .bind(true)
            .bind(true)
            .bind(false)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(|r| row_string(r, "domain")).collect())
    }

    pub async fn totp_exception(&self, ip: &str, username: &str) -> AppResult<bool> {
        let table = self.table(Table::TotpException);
        let domain = username.split_once('@').map(|(_, d)| d).unwrap_or("");
        let sql = self.q(&format!(
            "SELECT id FROM {table} WHERE ip = ? AND (username = ? OR username = ? OR username IS NULL) LIMIT 1"
        ));
        let row = sqlx::query(&sql)
            .bind(ip)
            .bind(username)
            .bind(domain)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.is_some())
    }

    pub async fn log(
        &self,
        config: &AppConfig,
        username: &str,
        domain: &str,
        action: &str,
        data: &str,
    ) {
        if !config.features.logging {
            return;
        }
        let table = self.table(Table::Log);
        let sql = self.q(&format!("INSERT INTO {table} (timestamp, username, domain, action, data) VALUES (CURRENT_TIMESTAMP, ?, ?, ?, ?)"));
        if let Err(error) = sqlx::query(&sql)
            .bind(username)
            .bind(domain)
            .bind(action)
            .bind(data)
            .execute(&self.pool)
            .await
        {
            tracing::warn!(%error, %username, %domain, %action, "failed to write PostfixAdmin log");
        }
    }

    pub async fn set_admin_pref(&self, username: &str, key: &str, value: &str) -> AppResult<()> {
        self.delete_admin_pref(username, key).await?;
        let table = self.table(Table::AdminPreferences);
        let sql = self.q(&format!(
            "INSERT INTO {table} (username,pref_key,pref_value) VALUES (?,?,?)"
        ));
        sqlx::query(&sql)
            .bind(username)
            .bind(key)
            .bind(value)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn delete_admin_pref(&self, username: &str, key: &str) -> AppResult<()> {
        let table = self.table(Table::AdminPreferences);
        let sql = self.q(&format!(
            "DELETE FROM {table} WHERE username=? AND pref_key=?"
        ));
        sqlx::query(&sql)
            .bind(username)
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

/// Build a portable `LIKE` pattern (escape character `!`) for a free-text
/// search term. Use together with `ESCAPE '!'`.
pub fn like_pattern(term: &str) -> String {
    let mut out = String::with_capacity(term.len() + 2);
    out.push('%');
    for ch in term.trim().to_lowercase().chars() {
        if matches!(ch, '%' | '_' | '!') {
            out.push('!');
        }
        out.push(ch);
    }
    out.push('%');
    out
}

pub fn row_string(row: &AnyRow, name: &str) -> String {
    if let Ok(value) = row.try_get::<String, _>(name) {
        return value;
    }
    // sqlx::Any maps MySQL/MariaDB TEXT/LONGTEXT to its generic Blob kind.
    // Decode the bytes as UTF-8 as a fallback so PostfixAdmin text columns
    // (notably alias.goto) do not silently become empty strings.
    row.try_get::<Vec<u8>, _>(name)
        .ok()
        .and_then(|value| String::from_utf8(value).ok())
        .unwrap_or_default()
}
pub fn row_opt_string(row: &AnyRow, name: &str) -> Option<String> {
    row.try_get::<Option<String>, _>(name).unwrap_or_else(|_| {
        let s = row_string(row, name);
        if s.is_empty() { None } else { Some(s) }
    })
}
pub fn row_i64(row: &AnyRow, name: &str) -> i64 {
    row.try_get::<i64, _>(name)
        .or_else(|_| row.try_get::<i32, _>(name).map(i64::from))
        .unwrap_or_default()
}
pub fn row_opt_i64(row: &AnyRow, name: &str) -> Option<i64> {
    if let Ok(v) = row.try_get::<Option<i64>, _>(name) {
        return v;
    }
    if let Ok(v) = row.try_get::<Option<i32>, _>(name) {
        return v.map(i64::from);
    }
    None
}
pub fn row_bool(row: &AnyRow, name: &str) -> bool {
    row.try_get::<bool, _>(name)
        .or_else(|_| row.try_get::<i64, _>(name).map(|v| v != 0))
        .or_else(|_| row.try_get::<i32, _>(name).map(|v| v != 0))
        .unwrap_or(false)
}
pub fn row_opt_bool(row: &AnyRow, name: &str) -> Option<bool> {
    if let Ok(v) = row.try_get::<Option<bool>, _>(name) {
        return v;
    }
    if let Ok(v) = row.try_get::<Option<i64>, _>(name) {
        return v.map(|x| x != 0);
    }
    None
}
