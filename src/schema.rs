//! PostfixAdmin-compatible schema installer / upgrader (replacement for
//! `setup.php` + `upgrade.php`).
//!
//! The target is the schema of PostfixAdmin 4.x (database version 1857).
//! The upgrader is additive and idempotent: it creates missing tables, adds
//! missing columns and indexes, and never drops or rewrites existing data.
//! After a successful run the PostfixAdmin `config.version` row is set to
//! [`PFA_SCHEMA_VERSION`] so that a PHP PostfixAdmin pointed at the same
//! database does not try to replay old migrations.

use crate::{
    db::{Db, Dialect, Table, row_string},
    error::{AppError, AppResult},
};

/// Last PostfixAdmin `upgrade_NNNN` covered by this schema.
pub const PFA_SCHEMA_VERSION: i64 = 1857;

#[derive(Clone, Copy)]
enum Ty {
    /// varchar(n) NOT NULL DEFAULT ''
    Str(u16),
    /// varchar(n) NULL DEFAULT NULL
    StrNull(u16),
    /// varchar(n) NOT NULL DEFAULT '<value>'
    StrDefault(u16, &'static str),
    /// text NOT NULL (no default – MySQL TEXT cannot have one)
    Text,
    TextNull,
    Int(i64),
    BigInt(i64),
    Bool(bool),
    BoolNull,
    /// datetime NOT NULL DEFAULT '2000-01-01 00:00:00'
    Date,
    /// datetime NOT NULL DEFAULT '2038-01-18 00:00:00'
    DateFuture,
    /// timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP
    DateCurrent,
    /// timestamp NULL DEFAULT NULL
    DateNull,
    /// auto-increment integer primary key
    AutoId,
}

struct Col {
    name: &'static str,
    ty: Ty,
}

struct TableDef {
    key: Table,
    columns: Vec<Col>,
    primary: &'static [&'static str],
    unique: &'static [(&'static str, &'static [&'static str])],
    indexes: &'static [(&'static str, &'static [&'static str])],
    /// (column, parent table, parent column) – ON DELETE CASCADE
    foreign: Option<(&'static str, Table, &'static str)>,
}

fn c(name: &'static str, ty: Ty) -> Col {
    Col { name, ty }
}

fn definitions() -> Vec<TableDef> {
    use Ty::*;
    vec![
        TableDef {
            key: Table::Config,
            columns: vec![c("id", AutoId), c("name", Str(20)), c("value", Str(20))],
            primary: &[],
            unique: &[("name", &["name"])],
            indexes: &[],
            foreign: None,
        },
        TableDef {
            key: Table::Admin,
            columns: vec![
                c("username", Str(255)),
                c("password", Str(255)),
                c("superadmin", Bool(false)),
                c("created", Date),
                c("modified", Date),
                c("active", Bool(true)),
                c("phone", Str(30)),
                c("email_other", Str(255)),
                c("token", Str(255)),
                c("token_validity", Date),
                c("totp_secret", StrNull(255)),
            ],
            primary: &["username"],
            unique: &[],
            indexes: &[],
            foreign: None,
        },
        TableDef {
            key: Table::Domain,
            columns: vec![
                c("domain", Str(255)),
                c("description", Str(255)),
                c("aliases", Int(0)),
                c("mailboxes", Int(0)),
                c("maxquota", BigInt(0)),
                c("quota", BigInt(0)),
                c("transport", Str(255)),
                c("backupmx", Bool(false)),
                c("created", Date),
                c("modified", Date),
                c("active", Bool(true)),
                c("password_expiry", Int(0)),
                c("dns_active", BoolNull),
                c("dns_checked", DateNull),
            ],
            primary: &["domain"],
            unique: &[],
            indexes: &[],
            foreign: None,
        },
        TableDef {
            key: Table::DomainAdmins,
            columns: vec![
                c("id", AutoId),
                c("username", Str(255)),
                c("domain", Str(255)),
                c("created", Date),
                c("active", Bool(true)),
            ],
            primary: &[],
            unique: &[],
            indexes: &[(
                "idx_domadm_user_domain_active",
                &["username", "domain", "active"],
            )],
            foreign: None,
        },
        TableDef {
            key: Table::Mailbox,
            columns: vec![
                c("username", Str(255)),
                c("password", Str(255)),
                c("name", Str(255)),
                c("maildir", Str(255)),
                c("quota", BigInt(0)),
                c("local_part", Str(255)),
                c("domain", Str(255)),
                c("created", Date),
                c("modified", Date),
                c("active", Bool(true)),
                c("phone", Str(30)),
                c("email_other", Str(255)),
                c("token", Str(255)),
                c("token_validity", Date),
                c("password_expiry", Date),
                c("totp_secret", StrNull(255)),
                c("smtp_active", Bool(true)),
            ],
            primary: &["username"],
            unique: &[],
            indexes: &[("idx_mailbox_domain", &["domain"])],
            foreign: None,
        },
        TableDef {
            key: Table::Alias,
            columns: vec![
                c("address", Str(255)),
                c("goto", Text),
                c("domain", Str(255)),
                c("description", Str(255)),
                c("created", Date),
                c("modified", Date),
                c("active", Bool(true)),
            ],
            primary: &["address"],
            unique: &[],
            indexes: &[("idx_alias_domain", &["domain"])],
            foreign: None,
        },
        TableDef {
            key: Table::AliasDomain,
            columns: vec![
                c("alias_domain", Str(255)),
                c("target_domain", Str(255)),
                c("description", Str(255)),
                c("created", Date),
                c("modified", Date),
                c("active", Bool(true)),
            ],
            primary: &["alias_domain"],
            unique: &[],
            indexes: &[
                ("idx_alias_domain_active", &["active"]),
                ("idx_alias_domain_target", &["target_domain"]),
            ],
            foreign: None,
        },
        TableDef {
            key: Table::Fetchmail,
            columns: vec![
                c("id", AutoId),
                c("domain", Str(255)),
                c("mailbox", Str(255)),
                c("src_server", Str(255)),
                c("src_port", Int(0)),
                c("src_auth", StrNull(255)),
                c("src_user", Str(255)),
                c("src_password", Str(255)),
                c("src_folder", Str(255)),
                c("poll_time", Int(10)),
                c("fetchall", Bool(false)),
                c("keep", Bool(false)),
                c("protocol", StrNull(255)),
                c("usessl", Bool(false)),
                c("sslcertck", Bool(false)),
                c("sslcertpath", Str(255)),
                c("sslfingerprint", Str(255)),
                c("extra_options", TextNull),
                c("returned_text", TextNull),
                c("mda", Str(255)),
                c("date", Date),
                c("created", Date),
                c("modified", DateCurrent),
                c("active", Bool(false)),
            ],
            primary: &[],
            unique: &[],
            indexes: &[("idx_fetchmail_domain", &["domain"])],
            foreign: None,
        },
        TableDef {
            key: Table::Log,
            columns: vec![
                c("id", AutoId),
                c("timestamp", Date),
                c("username", Str(255)),
                c("domain", Str(255)),
                c("action", Str(255)),
                c("data", Text),
            ],
            primary: &[],
            unique: &[],
            indexes: &[
                ("idx_log_timestamp", &["timestamp"]),
                ("idx_log_domain_timestamp", &["domain", "timestamp"]),
            ],
            foreign: None,
        },
        TableDef {
            key: Table::Vacation,
            columns: vec![
                c("email", Str(255)),
                c("subject", Str(255)),
                c("body", Text),
                c("activefrom", Date),
                c("activeuntil", DateFuture),
                c("cache", Text),
                c("domain", Str(255)),
                c("interval_time", Int(0)),
                c("created", Date),
                c("modified", DateCurrent),
                c("active", Bool(true)),
            ],
            primary: &["email"],
            unique: &[],
            indexes: &[],
            foreign: None,
        },
        TableDef {
            key: Table::VacationNotification,
            columns: vec![
                c("on_vacation", Str(255)),
                c("notified", Str(255)),
                c("notified_at", DateCurrent),
            ],
            primary: &["on_vacation", "notified"],
            unique: &[],
            indexes: &[],
            foreign: Some(("on_vacation", Table::Vacation, "email")),
        },
        TableDef {
            key: Table::Quota,
            columns: vec![
                c("username", Str(255)),
                c("path", Str(100)),
                c("current", BigInt(0)),
            ],
            primary: &["username", "path"],
            unique: &[],
            indexes: &[],
            foreign: None,
        },
        TableDef {
            key: Table::Quota2,
            columns: vec![
                c("username", Str(255)),
                c("bytes", BigInt(0)),
                c("messages", Int(0)),
            ],
            primary: &["username"],
            unique: &[],
            indexes: &[],
            foreign: None,
        },
        TableDef {
            key: Table::Dkim,
            columns: vec![
                c("id", AutoId),
                c("domain_name", Str(255)),
                c("description", Str(255)),
                c("selector", StrDefault(63, "default")),
                c("private_key", TextNull),
                c("public_key", TextNull),
                c("created", Date),
                c("modified", Date),
            ],
            primary: &[],
            unique: &[],
            indexes: &[],
            foreign: Some(("domain_name", Table::Domain, "domain")),
        },
        TableDef {
            key: Table::DkimSigning,
            columns: vec![
                c("id", AutoId),
                c("author", Str(255)),
                c("dkim_id", Int(0)),
                c("created", Date),
                c("modified", Date),
            ],
            primary: &[],
            unique: &[],
            indexes: &[],
            foreign: Some(("dkim_id", Table::Dkim, "id")),
        },
        TableDef {
            key: Table::TotpException,
            columns: vec![
                c("id", AutoId),
                c("ip", Str(46)),
                c("username", StrNull(255)),
                c("description", StrNull(255)),
                c("created", DateCurrent),
                c("modified", Date),
            ],
            primary: &[],
            unique: &[("ip_user", &["ip", "username"])],
            indexes: &[],
            foreign: None,
        },
        TableDef {
            key: Table::MailboxAppPassword,
            columns: vec![
                c("id", AutoId),
                c("username", StrNull(255)),
                c("description", StrNull(255)),
                c("password_hash", StrNull(255)),
            ],
            primary: &[],
            unique: &[],
            indexes: &[],
            foreign: None,
        },
        TableDef {
            key: Table::AdminPreferences,
            columns: vec![
                c("username", Str(255)),
                c("pref_key", Str(64)),
                c("pref_value", Str(2048)),
            ],
            primary: &["username", "pref_key"],
            unique: &[],
            indexes: &[],
            foreign: None,
        },
    ]
}

fn column_ddl(dialect: Dialect, col: &Col, quote: &dyn Fn(&str) -> String) -> String {
    let name = quote(col.name);
    let ty = match (dialect, col.ty) {
        (Dialect::MySql, Ty::Str(n)) => {
            format!("varchar({n}) CHARACTER SET utf8mb4 NOT NULL DEFAULT ''")
        }
        (_, Ty::Str(n)) => format!("varchar({n}) NOT NULL DEFAULT ''"),
        (Dialect::MySql, Ty::StrNull(n)) => {
            format!("varchar({n}) CHARACTER SET utf8mb4 DEFAULT NULL")
        }
        (_, Ty::StrNull(n)) => format!("varchar({n}) DEFAULT NULL"),
        (Dialect::MySql, Ty::StrDefault(n, v)) => {
            format!("varchar({n}) CHARACTER SET utf8mb4 NOT NULL DEFAULT '{v}'")
        }
        (_, Ty::StrDefault(n, v)) => format!("varchar({n}) NOT NULL DEFAULT '{v}'"),
        (Dialect::MySql, Ty::Text) => "text CHARACTER SET utf8mb4 NOT NULL".into(),
        (Dialect::Sqlite, Ty::Text) => "text NOT NULL DEFAULT ''".into(),
        (Dialect::Postgres, Ty::Text) => "text NOT NULL DEFAULT ''".into(),
        (Dialect::MySql, Ty::TextNull) => "text CHARACTER SET utf8mb4".into(),
        (_, Ty::TextNull) => "text".into(),
        (Dialect::Sqlite, Ty::Int(d)) => format!("int(11) NOT NULL DEFAULT {d}"),
        (_, Ty::Int(d)) => format!("integer NOT NULL DEFAULT {d}"),
        (_, Ty::BigInt(d)) => format!("bigint NOT NULL DEFAULT {d}"),
        (Dialect::Postgres, Ty::Bool(d)) => format!("boolean NOT NULL DEFAULT {d}"),
        (_, Ty::Bool(d)) => format!("tinyint(1) NOT NULL DEFAULT {}", i32::from(d)),
        (Dialect::Postgres, Ty::BoolNull) => "boolean DEFAULT NULL".into(),
        (_, Ty::BoolNull) => "tinyint(1) DEFAULT NULL".into(),
        (Dialect::Postgres, Ty::Date) => {
            "timestamp with time zone NOT NULL DEFAULT '2000-01-01'".into()
        }
        (_, Ty::Date) => "datetime NOT NULL DEFAULT '2000-01-01 00:00:00'".into(),
        (Dialect::Postgres, Ty::DateFuture) => {
            "timestamp with time zone NOT NULL DEFAULT '2038-01-18'".into()
        }
        (_, Ty::DateFuture) => "datetime NOT NULL DEFAULT '2038-01-18 00:00:00'".into(),
        (Dialect::Postgres, Ty::DateCurrent) => {
            "timestamp with time zone NOT NULL DEFAULT now()".into()
        }
        (Dialect::MySql, Ty::DateCurrent) => "timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP".into(),
        (Dialect::Sqlite, Ty::DateCurrent) => "datetime NOT NULL DEFAULT CURRENT_TIMESTAMP".into(),
        (Dialect::Postgres, Ty::DateNull) => "timestamp with time zone NULL DEFAULT NULL".into(),
        (Dialect::MySql, Ty::DateNull) => "timestamp NULL DEFAULT NULL".into(),
        (Dialect::Sqlite, Ty::DateNull) => "datetime NULL DEFAULT NULL".into(),
        (Dialect::MySql, Ty::AutoId) => "int(11) NOT NULL AUTO_INCREMENT PRIMARY KEY".into(),
        (Dialect::Postgres, Ty::AutoId) => "SERIAL PRIMARY KEY".into(),
        (Dialect::Sqlite, Ty::AutoId) => "integer PRIMARY KEY AUTOINCREMENT NOT NULL".into(),
    };
    format!("{name} {ty}")
}

#[derive(Debug, Default)]
pub struct SchemaReport {
    pub created_tables: Vec<String>,
    pub added_columns: Vec<String>,
    pub created_indexes: Vec<String>,
    pub warnings: Vec<String>,
    pub version: Option<i64>,
}

impl SchemaReport {
    pub fn changed(&self) -> bool {
        !self.created_tables.is_empty()
            || !self.added_columns.is_empty()
            || !self.created_indexes.is_empty()
    }
}

/// Raw (unquoted, prefixed) table name.
fn raw_name(db: &Db, key: Table) -> String {
    let quoted = db.table(key);
    quoted.trim_matches(|c| c == '`' || c == '"').to_string()
}

/// Create missing tables/columns/indexes. With `dry_run` nothing is changed
/// and the report lists what would be done.
pub async fn upgrade(db: &Db, dry_run: bool) -> AppResult<SchemaReport> {
    let dialect = db.dialect();
    let quote = |ident: &str| db.quote_ident(ident);
    let mut report = SchemaReport::default();
    if dialect == Dialect::Sqlite && !dry_run {
        sqlx::query("PRAGMA foreign_keys = ON")
            .execute(db.pool())
            .await?;
    }
    for def in definitions() {
        let table = db.table(def.key);
        let raw = raw_name(db, def.key);
        if !db.has_table(def.key).await {
            let mut parts: Vec<String> = def
                .columns
                .iter()
                .map(|col| column_ddl(dialect, col, &quote))
                .collect();
            if !def.primary.is_empty() {
                parts.push(format!(
                    "PRIMARY KEY ({})",
                    def.primary
                        .iter()
                        .map(|c| quote(c))
                        .collect::<Vec<_>>()
                        .join(",")
                ));
            }
            for (name, cols) in def.unique {
                let cols = cols.iter().map(|c| quote(c)).collect::<Vec<_>>().join(",");
                match dialect {
                    Dialect::MySql => parts.push(format!("UNIQUE KEY {} ({cols})", quote(name))),
                    _ => parts.push(format!("UNIQUE ({cols})")),
                }
            }
            let suffix = match dialect {
                Dialect::MySql => " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
                _ => "",
            };
            let foreign = def.foreign.map(|(col, parent, parent_col)| {
                format!(
                    "FOREIGN KEY ({}) REFERENCES {}({}) ON DELETE CASCADE",
                    quote(col),
                    db.table(parent),
                    quote(parent_col)
                )
            });
            let build = |with_fk: bool| {
                let mut all = parts.clone();
                if with_fk && let Some(fk) = &foreign {
                    all.push(fk.clone());
                }
                format!("CREATE TABLE {table} (\n  {}\n){suffix}", all.join(",\n  "))
            };
            if !dry_run && let Err(error) = sqlx::query(&build(true)).execute(db.pool()).await {
                if foreign.is_none() {
                    return Err(AppError::config(format!(
                        "creating table {raw} failed: {error}"
                    )));
                }
                // Existing PostfixAdmin databases may use other charsets for
                // the parent table (e.g. latin1) – create without the FK.
                sqlx::query(&build(false))
                    .execute(db.pool())
                    .await
                    .map_err(|e| AppError::config(format!("creating table {raw} failed: {e}")))?;
                report
                    .warnings
                    .push(format!("table {raw} created without foreign key ({error})"));
            }
            report.created_tables.push(raw.clone());
        } else {
            for col in &def.columns {
                if db.has_column(def.key, col.name).await? {
                    continue;
                }
                if matches!(col.ty, Ty::AutoId) && dialect == Dialect::Sqlite {
                    // SQLite cannot add a primary key column; PostfixAdmin skips it too.
                    continue;
                }
                let sql = format!(
                    "ALTER TABLE {table} ADD COLUMN {}",
                    column_ddl(dialect, col, &quote)
                );
                if !dry_run {
                    sqlx::query(&sql).execute(db.pool()).await.map_err(|e| {
                        AppError::config(format!("adding column {raw}.{} failed: {e}", col.name))
                    })?;
                    db.forget_column_cache();
                }
                report.added_columns.push(format!("{raw}.{}", col.name));
            }
        }
        for (name, cols) in def.indexes {
            let index = format!("{}{}", db.prefix(), name);
            if index_exists(db, &raw, &index).await? {
                continue;
            }
            let cols = cols.iter().map(|c| quote(c)).collect::<Vec<_>>().join(",");
            let sql = format!("CREATE INDEX {} ON {table} ({cols})", quote(&index));
            if !dry_run && let Err(error) = sqlx::query(&sql).execute(db.pool()).await {
                report
                    .warnings
                    .push(format!("index {index} on {raw} not created: {error}"));
                continue;
            }
            report.created_indexes.push(format!("{raw}.{index}"));
        }
    }
    if !dry_run {
        db.forget_column_cache();
        report.version = Some(set_version(db).await?);
    } else {
        report.version = current_version(db).await.ok().flatten();
    }
    Ok(report)
}

async fn index_exists(db: &Db, table: &str, index: &str) -> AppResult<bool> {
    let row = match db.dialect() {
        Dialect::MySql => {
            let sql = "SELECT 1 FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND INDEX_NAME = ? LIMIT 1";
            sqlx::query(sql)
                .bind(table)
                .bind(index)
                .fetch_optional(db.pool())
                .await?
        }
        Dialect::Postgres => {
            sqlx::query("SELECT 1 FROM pg_indexes WHERE schemaname = current_schema() AND indexname = $1 LIMIT 1")
                .bind(index)
                .fetch_optional(db.pool())
                .await?
        }
        Dialect::Sqlite => {
            sqlx::query("SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = ? LIMIT 1")
                .bind(index)
                .fetch_optional(db.pool())
                .await?
        }
    };
    Ok(row.is_some())
}

pub async fn current_version(db: &Db) -> AppResult<Option<i64>> {
    if !db.has_table(Table::Config).await {
        return Ok(None);
    }
    let table = db.table(Table::Config);
    let sql = db.q(&format!("SELECT value FROM {table} WHERE name = ?"));
    let row = sqlx::query(&sql)
        .bind("version")
        .fetch_optional(db.pool())
        .await?;
    Ok(row.and_then(|r| row_string(&r, "value").trim().parse::<i64>().ok()))
}

async fn set_version(db: &Db) -> AppResult<i64> {
    let table = db.table(Table::Config);
    let current = current_version(db).await?;
    match current {
        Some(v) if v >= PFA_SCHEMA_VERSION => Ok(v),
        Some(_) => {
            let sql = db.q(&format!("UPDATE {table} SET value = ? WHERE name = ?"));
            sqlx::query(&sql)
                .bind(PFA_SCHEMA_VERSION.to_string())
                .bind("version")
                .execute(db.pool())
                .await?;
            Ok(PFA_SCHEMA_VERSION)
        }
        None => {
            let sql = db.q(&format!("INSERT INTO {table} (name, value) VALUES (?, ?)"));
            sqlx::query(&sql)
                .bind("version")
                .bind(PFA_SCHEMA_VERSION.to_string())
                .execute(db.pool())
                .await?;
            Ok(PFA_SCHEMA_VERSION)
        }
    }
}

/// Orphan checks from PostfixAdmin's `DatabaseIntegrityChecker` (read-only).
pub async fn integrity_check(db: &Db) -> AppResult<Vec<(String, i64)>> {
    let relations = [
        (Table::Fetchmail, "mailbox", Table::Mailbox, "username"),
        (Table::Quota, "username", Table::Mailbox, "username"),
        (Table::Quota2, "username", Table::Mailbox, "username"),
        (Table::Vacation, "email", Table::Mailbox, "username"),
        (Table::DomainAdmins, "domain", Table::Domain, "domain"),
        (Table::DomainAdmins, "username", Table::Admin, "username"),
        (Table::Mailbox, "domain", Table::Domain, "domain"),
        (Table::Alias, "domain", Table::Domain, "domain"),
        (Table::AliasDomain, "alias_domain", Table::Domain, "domain"),
        (Table::AliasDomain, "target_domain", Table::Domain, "domain"),
    ];
    let mut out = Vec::new();
    for (child, child_col, parent, parent_col) in relations {
        if !db.has_table(child).await || !db.has_table(parent).await {
            continue;
        }
        let child_table = db.table(child);
        let parent_table = db.table(parent);
        let mut sql = format!(
            "SELECT COUNT(*) AS n FROM {child_table} c LEFT JOIN {parent_table} p ON c.{child_col} = p.{parent_col} WHERE p.{parent_col} IS NULL"
        );
        if matches!(child, Table::DomainAdmins) && child_col == "domain" {
            sql.push_str(" AND c.domain <> 'ALL'");
        }
        let row = sqlx::query(&sql).fetch_one(db.pool()).await?;
        let n = crate::db::row_i64(&row, "n");
        if n > 0 {
            out.push((
                format!(
                    "{}.{child_col} -> {}.{parent_col}",
                    raw_name(db, child),
                    raw_name(db, parent)
                ),
                n,
            ));
        }
    }
    Ok(out)
}
