use super::{ClientGroup, LocalProxyProfile, PasswordEntry, RoutingRule, Settings};

use super::TrafficCounters;
use anyhow::{Context, Result, bail};
use redb::{ReadableTable, TableDefinition};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    borrow::Cow,
    fmt::Debug,
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};

type RowTable<'a, T> = TableDefinition<'a, &'static str, Row<'static, T>>;

pub const DATABASE_FILE: &str = "csqtt.redb";
pub const FORMAT_VERSION: u32 = 1;
pub const COMPACT_THRESHOLD_BYTES: u64 = 8 * 1024 * 1024;

pub const MAIN_TRAFFIC_KEY: &str = "main";
pub const SETTINGS_KEY: &str = "main";
pub const FORMAT_VERSION_KEY: &str = "version";

pub const FORMAT_TABLE: TableDefinition<'_, &str, u32> = TableDefinition::new("format");
pub const SETTINGS_TABLE: RowTable<'_, Settings> = TableDefinition::new("settings");
pub const COUNTERS_TABLE: TableDefinition<'_, &str, TrafficCounters> =
    TableDefinition::new("counters");
pub const PASSWORDS_TABLE: RowTable<'_, PasswordEntry> = TableDefinition::new("passwords");
pub const CLIENT_GROUPS_TABLE: RowTable<'_, ClientGroup> = TableDefinition::new("client_groups");
pub const ROUTING_RULES_TABLE: RowTable<'_, RoutingRule> = TableDefinition::new("routing_rules");
pub const LOCAL_PROXY_PROFILES_TABLE: TableDefinition<
    '_,
    u64,
    (&str, Row<'static, LocalProxyProfile>),
> = TableDefinition::new("local_proxy_profiles");

pub fn open_database(config_dir: &Path) -> Result<redb::Database> {
    let path = config_dir.join(DATABASE_FILE);
    let mut db =
        redb::Database::create(&path).with_context(|| format!("open {}", path.display()))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("chmod {}", path.display()))?;

    let allocated = fs::metadata(&path)
        .with_context(|| format!("stat {}", path.display()))?
        .blocks()
        .saturating_mul(512);
    if allocated > COMPACT_THRESHOLD_BYTES {
        let compacted = db
            .compact(redb::CompactionMode::Balanced)
            .context("compact database")?;
        if compacted {
            eprintln!("[DB] compacted {}", path.display());
        }
    }

    let write_txn = db.begin_write().context("initialize database tables")?;

    let mut format = write_txn
        .open_table(FORMAT_TABLE)
        .context("open format table")?;
    let version = format
        .get(FORMAT_VERSION_KEY)
        .context("read format version")?
        .map(|v| v.value());
    match version {
        Some(FORMAT_VERSION) => {}
        Some(other) => bail!("unsupported database format version {other}"),
        None => {
            format
                .insert(FORMAT_VERSION_KEY, FORMAT_VERSION)
                .context("write format version")?;
            drop(format);
            write_txn
                .open_table(SETTINGS_TABLE)
                .context("create settings table")?;
            write_txn
                .open_table(COUNTERS_TABLE)
                .context("create counters table")?;
            write_txn
                .open_table(PASSWORDS_TABLE)
                .context("create passwords table")?;
            write_txn
                .open_table(CLIENT_GROUPS_TABLE)
                .context("create client_groups table")?;
            write_txn
                .open_table(ROUTING_RULES_TABLE)
                .context("create routing_rules table")?;
            write_txn
                .open_table(LOCAL_PROXY_PROFILES_TABLE)
                .context("create local_proxy_profiles table")?;
            write_txn
                .commit()
                .context("commit database initialization")?;
        }
    }

    Ok(db)
}

pub trait RowInner: Debug + Clone + Serialize + DeserializeOwned + 'static {
    const TYPE_NAME: &str;
    const WHAT: &str;
}

impl RowInner for Settings {
    const TYPE_NAME: &str = "csqtt::Settings";
    const WHAT: &str = "settings";
}

impl RowInner for PasswordEntry {
    const TYPE_NAME: &str = "csqtt::PasswordEntry";
    const WHAT: &str = "password entry";
}

impl RowInner for ClientGroup {
    const TYPE_NAME: &str = "csqtt::ClientGroup";
    const WHAT: &str = "client group";
}

impl RowInner for RoutingRule {
    const TYPE_NAME: &str = "csqtt::RoutingRule";
    const WHAT: &str = "routing rule";
}

impl RowInner for LocalProxyProfile {
    const TYPE_NAME: &str = "csqtt::LocalProxyProfile";
    const WHAT: &str = "local proxy profile";
}

#[derive(Debug)]
pub enum Row<'a, T: RowInner> {
    Ok(Cow<'a, T>),
    Corrupt(rmp_serde::decode::Error),
}

impl<T: RowInner> Row<'_, T> {
    pub fn into_result(self) -> Result<T> {
        match self {
            Self::Ok(v) => Ok(v.into_owned()),
            Self::Corrupt(e) => Err(e).with_context(|| format!("deserialize {}", T::WHAT)),
        }
    }
}

impl<'a, T: RowInner> From<&'a T> for Row<'a, T> {
    fn from(value: &'a T) -> Self {
        Self::Ok(Cow::Borrowed(value))
    }
}

impl<T: RowInner> redb::Value for Row<'_, T> {
    type SelfType<'a>
        = Row<'a, T>
    where
        Self: 'a;

    type AsBytes<'a>
        = Vec<u8>
    where
        Self: 'a;

    fn fixed_width() -> Option<usize> {
        None
    }

    fn from_bytes<'a>(data: &'a [u8]) -> Self::SelfType<'a>
    where
        Self: 'a,
    {
        match rmp_serde::from_slice(data) {
            Ok(v) => Row::Ok(Cow::Owned(v)),
            Err(e) => Row::Corrupt(e),
        }
    }

    fn as_bytes<'a, 'b: 'a>(value: &'a Self::SelfType<'b>) -> Self::AsBytes<'a>
    where
        Self: 'b,
    {
        match value {
            Row::Ok(v) => rmp_serde::to_vec_named(v).expect("failed to serialize row"),
            Row::Corrupt(_) => panic!("attempt to write corrupted {} row", T::TYPE_NAME),
        }
    }

    fn type_name() -> redb::TypeName {
        redb::TypeName::new(T::TYPE_NAME)
    }
}

impl redb::Value for TrafficCounters {
    type SelfType<'a>
        = Self
    where
        Self: 'a;

    type AsBytes<'a>
        = [u8; 16]
    where
        Self: 'a;

    fn fixed_width() -> Option<usize> {
        Some(16)
    }

    fn from_bytes<'a>(data: &'a [u8]) -> Self::SelfType<'a>
    where
        Self: 'a,
    {
        let (up, down) = data.split_at(8);
        Self {
            up_bytes: u64::from_le_bytes(up.try_into().unwrap()),
            down_bytes: u64::from_le_bytes(down.try_into().unwrap()),
        }
    }

    fn as_bytes<'a, 'b: 'a>(value: &'a Self::SelfType<'b>) -> Self::AsBytes<'a>
    where
        Self: 'b,
    {
        let mut buf = [0; 16];
        buf[0..8].copy_from_slice(&value.up_bytes.to_le_bytes());
        buf[8..16].copy_from_slice(&value.down_bytes.to_le_bytes());
        buf
    }

    fn type_name() -> redb::TypeName {
        redb::TypeName::new("csqtt::TrafficCounters")
    }
}
