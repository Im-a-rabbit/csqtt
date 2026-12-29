use anyhow::{Context, Result, bail};
use base64::Engine;
use hkdf::Hkdf;
use rand::{TryRng, rngs::SysRng};
use redb::{ReadableDatabase, ReadableTable};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, VecDeque},
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    sync::{Arc, Condvar, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;

const PASSWORD_LEN: usize = 16;
const PASS_CHARS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
pub const DEFAULT_AUTO_RESTART_INTERVAL_HOURS: u8 = 0;

const DATABASE_FILE: &str = "csqtt.redb";
const FORMAT_VERSION: &str = "1";
const COMPACT_THRESHOLD_BYTES: u64 = 8 * 1024 * 1024;

const MAIN_TRAFFIC_KEY: &str = "main";
const ACTIVE_PROFILE_KEY: &str = "active_profile_id";
const FORMAT_VERSION_KEY: &str = "format_version";

const META_TABLE: redb::TableDefinition<'_, &str, &str> = redb::TableDefinition::new("meta");
const COUNTERS_TABLE: redb::TableDefinition<'_, &str, TrafficCounters> =
    redb::TableDefinition::new("counters");
const PASSWORDS_TABLE: redb::TableDefinition<'_, &str, &[u8]> =
    redb::TableDefinition::new("passwords");
const CLIENT_GROUPS_TABLE: redb::TableDefinition<'_, &str, &[u8]> =
    redb::TableDefinition::new("client_groups");
const ROUTING_RULES_TABLE: redb::TableDefinition<'_, &str, &[u8]> =
    redb::TableDefinition::new("routing_rules");
const LOCAL_PROXY_PROFILES_TABLE: redb::TableDefinition<'_, &str, &[u8]> =
    redb::TableDefinition::new("local_proxy_profiles");
const LOCAL_PROXY_STATE_TABLE: redb::TableDefinition<'_, &str, &str> =
    redb::TableDefinition::new("local_proxy_state");

pub fn open_database(config_dir: &Path) -> Result<redb::Database> {
    // fs::create_dir_all(config_dir)?;
    // fs::set_permissions(config_dir, fs::Permissions::from_mode(0o700))?;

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
    write_txn
        .open_table(META_TABLE)
        .context("create meta table")?;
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
        .open_table(LOCAL_PROXY_STATE_TABLE)
        .context("create local_proxy_state table")?;
    write_txn
        .commit()
        .context("commit database initialization")?;

    Ok(db)
}

pub fn load_database(database: &redb::Database) -> Result<Database> {
    let mut db = Database::read_from(database)?;
    repair_loaded_database(database, &mut db)?;
    Ok(db)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Database {
    pub main_password: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub main_sub_uuid: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub main_vk_hashes: String,
    pub main_vk_token_enabled: bool,
    pub dns: String,
    pub dns_provider: String,
    pub auto_restart_interval_hours: Option<u8>,
    pub admin_id: String,
    pub bot_token: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub vk_access_token: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub vk_hashes: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub main_routing_rule_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub main_workers: Option<u32>,
    pub logging_active: Option<bool>,
    pub main_traffic_counters: TrafficCounters,
    #[serde(alias = "slots")]
    pub passwords: BTreeMap<String, PasswordEntry>,
    pub web_sessions: BTreeMap<String, i64>,
    pub local_proxy: LocalProxyState,
    pub groups: BTreeMap<String, ClientGroup>,
    pub routing_rules: BTreeMap<String, RoutingRule>,
}

impl Database {
    fn read_from(database: &redb::Database) -> Result<Self> {
        let read_txn = database.begin_read().context("begin read transaction")?;
        let mut db = Self::default();

        let meta = read_txn.open_table(META_TABLE).context("open meta table")?;
        for item in meta.iter().context("iterate meta")? {
            let (key, value) = item.context("read meta row")?;
            match key.value() {
                FORMAT_VERSION_KEY => {
                    let value = value.value();
                    anyhow::ensure!(
                        value == FORMAT_VERSION,
                        "unsupported database format version {value}",
                    );
                }
                "main_password" => value.value().clone_into(&mut db.main_password),
                "main_sub_uuid" => value.value().clone_into(&mut db.main_sub_uuid),
                "main_vk_hashes" => value.value().clone_into(&mut db.main_vk_hashes),
                "main_vk_token_enabled" => db.main_vk_token_enabled = value.value() == "1",
                "dns" => value.value().clone_into(&mut db.dns),
                "dns_provider" => value.value().clone_into(&mut db.dns_provider),
                "auto_restart_interval_hours" => value
                    .value()
                    .parse()
                    .ok()
                    .clone_into(&mut db.auto_restart_interval_hours),
                "admin_id" => value.value().clone_into(&mut db.admin_id),
                "bot_token" => value.value().clone_into(&mut db.bot_token),
                "vk_access_token" => value.value().clone_into(&mut db.vk_access_token),
                "vk_hashes" => value.value().clone_into(&mut db.vk_hashes),
                "main_routing_rule_id" => value.value().clone_into(&mut db.main_routing_rule_id),
                "main_workers" => value
                    .value()
                    .parse::<u32>()
                    .ok()
                    .and_then(|w| (3..=100).contains(&w).then_some(w))
                    .clone_into(&mut db.main_workers),
                "logging_active" => db.logging_active.clone_from(&Some(value.value() == "1")),
                _ => {}
            }
        }

        let counters = read_txn
            .open_table(COUNTERS_TABLE)
            .context("open counters table")?;
        if let Some(main) = counters
            .get(MAIN_TRAFFIC_KEY)
            .context("read main traffic counters")?
        {
            db.main_traffic_counters.clone_from(&main.value());
        }

        let passwords = read_txn
            .open_table(PASSWORDS_TABLE)
            .context("open passwords table")?;
        for item in passwords.iter().context("iterate passwords")? {
            let (password, encoded) = item.context("read password row")?;
            db.passwords.insert(
                password.value().to_owned(),
                decode_json(encoded.value(), "password entry")?,
            );
        }

        let groups = read_txn
            .open_table(CLIENT_GROUPS_TABLE)
            .context("open client_groups table")?;
        for item in groups.iter().context("iterate client_groups")? {
            let (id, encoded) = item.context("read group row")?;
            let mut group: ClientGroup = decode_json(encoded.value(), "client group")?;
            if group.id != id.value() {
                id.value().clone_into(&mut group.id);
            }
            db.groups.insert(id.value().to_owned(), group);
        }

        let rules = read_txn
            .open_table(ROUTING_RULES_TABLE)
            .context("open routing_rules table")?;
        for item in rules.iter().context("iterate routing_rules")? {
            let (id, encoded) = item.context("read routing rule row")?;
            let rule: RoutingRule = decode_json(encoded.value(), "routing rule")?;
            db.routing_rules.insert(id.value().to_owned(), rule);
        }

        let profiles = read_txn
            .open_table(LOCAL_PROXY_PROFILES_TABLE)
            .context("open local_proxy_profiles table")?;
        let mut rows = Vec::new();
        for item in profiles.iter().context("iterate local proxy profiles")? {
            let (id, encoded) = item.context("read local proxy profile row")?;
            let mut row: LocalProxyProfileRow =
                decode_json(encoded.value(), "local proxy profile")?;
            if row.profile.id != id.value() {
                id.value().clone_into(&mut row.profile.id);
            }
            rows.push(row);
        }
        rows.sort_by(|left, right| {
            left.sort_order
                .cmp(&right.sort_order)
                .then_with(|| left.profile.id.cmp(&right.profile.id))
        });
        db.local_proxy.profiles = rows.into_iter().map(|row| row.profile).collect();

        let state = read_txn
            .open_table(LOCAL_PROXY_STATE_TABLE)
            .context("open local_proxy_state table")?;
        if let Some(active) = state
            .get(ACTIVE_PROFILE_KEY)
            .context("read active local proxy profile")?
        {
            active
                .value()
                .clone_into(&mut db.local_proxy.active_profile_id);
        }
        db.local_proxy.normalize();
        Ok(db)
    }

    pub fn auto_restart_interval_hours(&self) -> u8 {
        self.auto_restart_interval_hours
            .unwrap_or(DEFAULT_AUTO_RESTART_INTERVAL_HOURS)
    }

    pub const fn set_auto_restart_interval_hours(&mut self, hours: u8) {
        self.auto_restart_interval_hours = Some(hours);
    }

    fn repair_stale_password_bindings(&mut self) -> Vec<String> {
        let mut repairs = Vec::new();
        if self.main_password.trim().is_empty() {
            self.main_password = random_password();
            repairs.push("main_password regenerated".to_owned());
        }
        if self.main_sub_uuid.trim().is_empty() {
            self.main_sub_uuid = random_uuid_v4();
            repairs.push("main_sub_uuid regenerated".to_owned());
        }
        let mut old_keys: Vec<String> = self.passwords.keys().cloned().collect();
        old_keys.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        for key in old_keys {
            let tag = secret_tag(&key);
            let needs_new_key = key.trim().is_empty();
            let mut entry = self.passwords.remove(&key).unwrap();
            let new_key = if needs_new_key {
                let mut candidate = random_password();
                while secret_eq(&candidate, &self.main_password)
                    || self.passwords.contains_key(&candidate)
                {
                    candidate = random_password();
                }
                repairs.push(format!("password tag={tag} rekeyed"));
                candidate
            } else {
                key.clone()
            };
            if entry.ip.is_empty()
                && let Some(next_ip) = get_next_ip(self)
            {
                entry.ip = next_ip;
                repairs.push(format!("password tag={tag} ip assigned"));
            }
            if entry.sub_uuid.trim().is_empty() {
                entry.sub_uuid = random_uuid_v4();
                repairs.push(format!("password tag={tag} sub_uuid regenerated"));
            }
            self.passwords.insert(new_key, entry);
        }
        repairs
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientGroup {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub routing_rule_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub admin_uuid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sub_uuid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workers: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vk_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vk_hashes: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "Flat JSON schema with independent routing filter flags"
)]
pub struct RoutingRule {
    pub name: String,
    pub is_whitelist: bool,
    pub packages: Vec<String>,
    pub template_domains: bool,
    pub direct_domains: Vec<String>,
    pub domains_is_whitelist: bool,
    pub ip_is_whitelist: bool,
    pub ips: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PasswordEntry {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ip: String,
    pub expires_at: i64,
    pub traffic_counters: TrafficCounters,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub vk_hash: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ports: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub is_deactivated: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub vk_hashes: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub vk_token_enabled: bool,
    pub dtls_port: u16,
    pub wg_port: u16,
    pub local_port: u16,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub group_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub routing_rule_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sub_uuid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workers: Option<u32>,
}

pub const DEFAULT_LOCAL_PROXY_PORT: u16 = 45000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalProxyProfile {
    pub id: String,
    pub name: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
}

impl LocalProxyProfile {
    pub fn new_id() -> String {
        let mut bytes = [0u8; 6];
        if let Err(e) = SysRng.try_fill_bytes(&mut bytes) {
            panic!("Error: {e}");
        }
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    pub fn validate(&self) -> Result<()> {
        if self.port == 0 {
            bail!("SOCKS5 port must be in range 1-65535");
        }
        if self.username.len() > u8::MAX as usize || self.password.len() > u8::MAX as usize {
            bail!("SOCKS5 username and password must not exceed 255 bytes");
        }
        if self.username.is_empty() && !self.password.is_empty() {
            bail!("SOCKS5 username is required when a password is set");
        }
        if self
            .username
            .chars()
            .chain(self.password.chars())
            .any(char::is_control)
        {
            bail!("SOCKS5 credentials must not contain control characters");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct LocalProxyState {
    pub active_profile_id: String,
    pub profiles: Vec<LocalProxyProfile>,
}

impl LocalProxyState {
    fn normalize(&mut self) {
        for profile in &mut self.profiles {
            if profile.port == 0 {
                profile.port = DEFAULT_LOCAL_PROXY_PORT;
            }
        }
        if !self.active_profile_id.is_empty()
            && !self.profiles.iter().any(|p| p.id == self.active_profile_id)
        {
            self.active_profile_id.clear();
        }
    }

    pub fn active_profile(&self) -> Option<&LocalProxyProfile> {
        if self.active_profile_id.is_empty() {
            return None;
        }
        self.profiles
            .iter()
            .find(|p| p.id == self.active_profile_id)
    }

    pub fn find_profile(&self, id: &str) -> Option<&LocalProxyProfile> {
        self.profiles.iter().find(|p| p.id == id)
    }

    pub fn find_profile_mut(&mut self, id: &str) -> Option<&mut LocalProxyProfile> {
        self.profiles.iter_mut().find(|p| p.id == id)
    }

    pub fn remove_profile(&mut self, id: &str) -> bool {
        let before = self.profiles.len();
        self.profiles.retain(|p| p.id != id);
        if self.active_profile_id == id {
            self.active_profile_id.clear();
        }
        self.profiles.len() < before
    }
}

impl<'de> serde::Deserialize<'de> for LocalProxyState {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        value.get("profiles").map_or_else(
            || {
                if value.is_object() && value.get("port").is_some() {
                    let enabled = value
                        .get("enabled")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    let port = value
                        .get("port")
                        .and_then(serde_json::Value::as_u64)
                        .and_then(|n| n.try_into().ok())
                        .unwrap_or(DEFAULT_LOCAL_PROXY_PORT);
                    let username = value
                        .get("username")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_owned();
                    let password = value
                        .get("password")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_owned();
                    let id = LocalProxyProfile::new_id();
                    let profile = LocalProxyProfile {
                        id: id.clone(),
                        name: format!("SOCKS5 :{port}"),
                        port: if port == 0 {
                            DEFAULT_LOCAL_PROXY_PORT
                        } else {
                            port
                        },
                        username,
                        password,
                    };
                    Ok(Self {
                        active_profile_id: if enabled { id } else { String::new() },
                        profiles: vec![profile],
                    })
                } else {
                    Ok(Self::default())
                }
            },
            |profiles| {
                let active_profile_id = value
                    .get("active_profile_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_owned();
                let profiles: Vec<LocalProxyProfile> =
                    serde_json::from_value(profiles.clone()).unwrap_or_default();
                Ok(Self {
                    active_profile_id,
                    profiles,
                })
            },
        )
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficCounters {
    pub up_bytes: u64,
    pub down_bytes: u64,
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

#[derive(Debug, Default)]
pub struct TrafficSnapshot {
    pub main: Option<TrafficCounters>,
    pub passwords: BTreeMap<String, TrafficCounters>,
}

impl TrafficSnapshot {
    fn merge_from(&mut self, mut newer: Self) {
        if newer.main.is_some() {
            self.main = newer.main;
        }
        self.passwords.append(&mut newer.passwords);
    }

    const fn is_empty(&self) -> bool {
        self.main.is_none() && self.passwords.is_empty()
    }
}

#[derive(Clone)]
pub struct DatabasePersistence {
    inner: Arc<DatabasePersistenceInner>,
}

struct DatabasePersistenceInner {
    database: Mutex<Option<redb::Database>>,
    state: Mutex<DatabasePersistenceState>,
    queue_ready: Condvar,
    notify: tokio::sync::Notify,
    worker_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

#[derive(Default)]
struct DatabasePersistenceState {
    queue: PersistenceQueue,
    last_error: Option<Arc<str>>,
    stop_requested: bool,
}

#[derive(Debug)]
enum PersistenceUpdate {
    Snapshot(Box<Database>),
    Traffic(TrafficSnapshot),
}

#[derive(Default)]
struct PersistenceQueue {
    next_revision: u64,
    processed_revision: u64,
    successful_revision: u64,
    pending: VecDeque<(u64, PersistenceUpdate)>,
}

impl PersistenceQueue {
    const fn next_revision(&mut self) -> u64 {
        self.next_revision = self.next_revision.saturating_add(1);
        self.next_revision
    }

    fn submit_snapshot(&mut self, snapshot: Database) -> u64 {
        let revision = self.next_revision();
        self.pending.clear();
        self.pending
            .push_back((revision, PersistenceUpdate::Snapshot(Box::new(snapshot))));
        revision
    }

    fn submit_traffic(&mut self, traffic: TrafficSnapshot) -> u64 {
        let revision = self.next_revision();
        if let Some((pending_revision, PersistenceUpdate::Traffic(pending))) =
            self.pending.back_mut()
        {
            pending.merge_from(traffic);
            *pending_revision = revision;
        } else {
            self.pending
                .push_back((revision, PersistenceUpdate::Traffic(traffic)));
        }
        revision
    }

    fn take_pending(&mut self) -> Option<(u64, PersistenceUpdate)> {
        self.pending.pop_front()
    }

    const fn complete(&mut self, revision: u64, successful: bool) {
        if revision >= self.processed_revision {
            self.processed_revision = revision;
        }
        if successful && revision >= self.successful_revision {
            self.successful_revision = revision;
        }
    }
}

impl DatabasePersistence {
    pub fn new(database: redb::Database) -> Result<Self> {
        let inner = Arc::new(DatabasePersistenceInner {
            database: Mutex::new(Some(database)),
            state: Mutex::new(DatabasePersistenceState::default()),
            queue_ready: Condvar::new(),
            notify: tokio::sync::Notify::new(),
            worker_handle: Mutex::new(None),
        });
        let worker = inner.clone();
        let handle = std::thread::Builder::new()
            .name("csqtt-db-writer".to_owned())
            .spawn(move || database_persistence_worker(&worker))
            .context("start database persistence worker")?;
        *inner
            .worker_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(handle);
        Ok(Self { inner })
    }

    fn enqueue(&self, push: impl FnOnce(&mut PersistenceQueue) -> u64) -> u64 {
        let revision = {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.stop_requested {
                state.queue.successful_revision
            } else {
                push(&mut state.queue)
            }
        };
        self.inner.queue_ready.notify_one();
        revision
    }

    pub fn submit(&self, snapshot: Database) -> u64 {
        self.enqueue(|queue| queue.submit_snapshot(snapshot))
    }

    pub fn submit_traffic(&self, traffic: TrafficSnapshot) -> u64 {
        if traffic.is_empty() {
            return 0;
        }
        self.enqueue(|queue| queue.submit_traffic(traffic))
    }

    pub fn shutdown(&self) -> Result<()> {
        let handle = {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.stop_requested = true;
            drop(state);
            self.inner.queue_ready.notify_all();
            self.inner
                .worker_handle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
        };
        if let Some(handle) = handle {
            drop(handle.join());
        }

        let database = self
            .inner
            .database
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(database) = database {
            database.close().context("close database")?;
        }
        Ok(())
    }

    pub async fn wait(&self, revision: u64) -> Result<()> {
        loop {
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            {
                let state = self
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);

                if state.queue.successful_revision >= revision {
                    return Ok(());
                } else if state.queue.processed_revision >= revision {
                    let err = state.last_error.clone();
                    drop(state);
                    return Err(anyhow::anyhow!(
                        "{}",
                        err.as_deref().unwrap_or("database persistence failed")
                    ));
                }
            }

            notified.await;
        }
    }
}

fn database_persistence_worker(inner: &Arc<DatabasePersistenceInner>) {
    loop {
        let next = {
            let mut state = inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while state.queue.pending.is_empty() && !state.stop_requested {
                state = inner
                    .queue_ready
                    .wait(state)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            state.queue.take_pending()
        };
        let Some((revision, update)) = next else {
            break;
        };
        let result = inner
            .database
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map_or(Ok(()), |database| persist_database_update(database, update));
        let error = result.err().map(|error| format!("{error:#}").into());
        {
            let mut state = inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.queue.complete(revision, error.is_none());
            if let Some(error) = error {
                state.last_error = Some(error);
            } else if state.queue.successful_revision >= revision {
                state.last_error = None;
            }
        }
        inner.notify.notify_waiters();
    }
    inner.notify.notify_waiters();
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .cast_signed()
}

static CACHED_NOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(feature = "diagnostics")]
pub fn cached_now() -> u64 {
    let cached = CACHED_NOW.load(std::sync::atomic::Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }
    refresh_cached_now()
}

pub fn refresh_cached_now() -> u64 {
    let ts = now().cast_unsigned();
    CACHED_NOW.store(ts, std::sync::atomic::Ordering::Relaxed);
    ts
}

pub fn random_password() -> String {
    let mut out = String::with_capacity(PASSWORD_LEN);
    let mut byte = [0u8; 1];
    while out.len() < PASSWORD_LEN {
        if let Err(e) = SysRng.try_fill_bytes(&mut byte) {
            panic!("Error: {e}");
        }
        let value = usize::from(byte[0]);
        if value < 256 - 256 % PASS_CHARS.len() {
            out.push(PASS_CHARS[value % PASS_CHARS.len()] as char);
        }
    }
    out
}

pub fn secret_eq(left: &str, right: &str) -> bool {
    bool::from(left.as_bytes().ct_eq(right.as_bytes()))
}

pub fn secret_tag(secret: &str) -> String {
    hex::encode(&Sha256::digest(secret.as_bytes())[..4])
}

pub fn random_token(size: usize) -> String {
    let mut data = vec![0u8; size];
    if let Err(e) = SysRng.try_fill_bytes(&mut data) {
        panic!("Error: {e}");
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

pub fn random_uuid_v4() -> String {
    let mut bytes = [0u8; 16];
    if let Err(e) = SysRng.try_fill_bytes(&mut bytes) {
        panic!("Error: {e}");
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

pub fn generate_unique_client_name<I, S>(existing_names: I) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let set: std::collections::HashSet<String> = existing_names
        .into_iter()
        .map(|s| s.as_ref().trim().to_lowercase())
        .collect();
    for _ in 0..1000 {
        let mut b = [0u8; 2];
        if let Err(e) = SysRng.try_fill_bytes(&mut b) {
            panic!("Error: {e}");
        }
        let num = 100 + (u16::from_le_bytes(b) % 900);
        let candidate = format!("Клиент{num}");
        if !set.contains(&candidate.to_lowercase()) {
            return candidate;
        }
    }
    let mut b = [0u8; 4];
    if let Err(e) = SysRng.try_fill_bytes(&mut b) {
        panic!("Error: {e}");
    }
    let num = 1000 + (u32::from_le_bytes(b) % 900_000);
    format!("Клиент{num}")
}

pub fn is_client_name_taken<I, S>(existing_names: I, new_name: &str) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let norm = new_name.trim().to_lowercase();
    if norm.is_empty() {
        return false;
    }
    existing_names
        .into_iter()
        .any(|s| s.as_ref().trim().to_lowercase() == norm)
}

pub fn existing_client_names_in_scope(
    db: &Database,
    group_id: &str,
    exclude_password: Option<&str>,
) -> Vec<String> {
    let gid = group_id.trim();
    db.passwords
        .iter()
        .filter_map(|(pass, entry)| {
            if Some(pass.as_str()) == exclude_password {
                return None;
            }
            if entry.group_id.trim() == gid {
                Some(entry.name.clone())
            } else {
                None
            }
        })
        .collect()
}

pub fn derive_wrap_key(password: &str) -> Result<[u8; 32]> {
    if password.is_empty() {
        bail!("empty password");
    }
    let hk = Hkdf::<Sha256>::new(Some(b"CSQTT-WRAP-v1"), password.as_bytes());
    let mut key = [0u8; 32];
    hk.expand(b"rtp-obfs/chacha20poly1305", &mut key)
        .map_err(|_| anyhow::anyhow!("HKDF expansion failed"))?;
    Ok(key)
}

pub fn is_expired(entry: &PasswordEntry) -> bool {
    entry.expires_at != 0 && now() > entry.expires_at
}

pub const OWNER_TUNNEL_IP: &str = "10.66.67.2";

pub fn get_next_ip(db: &Database) -> Option<String> {
    let mut buf = String::with_capacity(16);
    for i in 3..=250u8 {
        use std::fmt::Write;
        buf.clear();
        let _ = write!(buf, "10.66.67.{i}");
        let is_used = db.passwords.values().any(|d| d.ip == buf);
        if !is_used {
            return Some(buf);
        }
    }
    None
}

pub fn resolve_session_ip(db: &Database, session_password: &str) -> Option<String> {
    if secret_eq(session_password, &db.main_password) {
        return Some(OWNER_TUNNEL_IP.to_owned());
    }
    db.passwords.get(session_password).and_then(|entry| {
        if entry.ip.is_empty() {
            None
        } else {
            Some(entry.ip.clone())
        }
    })
}

#[derive(Serialize, Deserialize)]
struct LocalProxyProfileRow {
    sort_order: usize,
    profile: LocalProxyProfile,
}

fn encode_json<T: Serialize>(value: &T, what: &str) -> Result<Vec<u8>> {
    serde_json::to_vec(value).with_context(|| format!("serialize {what}"))
}

fn decode_json<'a, T: Deserialize<'a>>(encoded: &'a [u8], what: &str) -> Result<T> {
    serde_json::from_slice(encoded).with_context(|| format!("deserialize {what}"))
}

fn remove_stale_keys<V: redb::Value + 'static>(
    table: &mut redb::Table<'_, &str, V>,
    keep: impl Fn(&str) -> bool,
) -> Result<()> {
    let mut stale = Vec::new();
    for item in table.iter().context("iterate table keys")? {
        let (key, _) = item.context("read table key")?;
        if !keep(key.value()) {
            stale.push(key.value().to_owned());
        }
    }
    for key in stale {
        table
            .remove(key.as_str())
            .with_context(|| format!("remove stale row {key}"))?;
    }
    Ok(())
}

fn has_format_version(database: &redb::Database) -> Result<bool> {
    let read_txn = database.begin_read().context("begin read transaction")?;
    let meta = read_txn.open_table(META_TABLE).context("open meta table")?;
    Ok(meta
        .get(FORMAT_VERSION_KEY)
        .context("read format version")?
        .is_some())
}

fn write_database_snapshot(database: &redb::Database, db: &Database) -> Result<()> {
    let mut write_txn = database
        .begin_write()
        .context("begin database transaction")?;
    write_txn
        .set_durability(redb::Durability::Immediate)
        .context("set immediate durability")?;
    {
        let mut meta = write_txn
            .open_table(META_TABLE)
            .context("open meta table")?;
        meta.insert(FORMAT_VERSION_KEY, FORMAT_VERSION)
            .context("write format version")?;
        for (key, value) in [
            ("main_password", db.main_password.as_str()),
            ("main_sub_uuid", db.main_sub_uuid.as_str()),
            ("main_vk_hashes", db.main_vk_hashes.as_str()),
            (
                "main_vk_token_enabled",
                if db.main_vk_token_enabled { "1" } else { "0" },
            ),
            ("dns", db.dns.as_str()),
            ("dns_provider", db.dns_provider.as_str()),
            ("admin_id", db.admin_id.as_str()),
            ("bot_token", db.bot_token.as_str()),
            ("vk_access_token", db.vk_access_token.as_str()),
            ("vk_hashes", db.vk_hashes.as_str()),
            ("main_routing_rule_id", db.main_routing_rule_id.as_str()),
        ] {
            meta.insert(key, value)
                .with_context(|| format!("write meta {key}"))?;
        }
        for (key, value) in [
            (
                "auto_restart_interval_hours",
                db.auto_restart_interval_hours
                    .map(|hours| hours.to_string()),
            ),
            ("main_workers", db.main_workers.map(|w| w.to_string())),
            (
                "logging_active",
                db.logging_active
                    .map(|active| if active { "1" } else { "0" }.to_owned()),
            ),
        ] {
            match value {
                Some(value) => meta
                    .insert(key, value.as_str())
                    .with_context(|| format!("write meta {key}"))?,
                None => meta
                    .remove(key)
                    .with_context(|| format!("clear meta {key}"))?,
            };
        }
    }
    {
        let mut counters = write_txn
            .open_table(COUNTERS_TABLE)
            .context("open counters table")?;
        counters
            .insert(MAIN_TRAFFIC_KEY, db.main_traffic_counters)
            .context("write main traffic counters")?;
    }
    {
        let mut passwords = write_txn
            .open_table(PASSWORDS_TABLE)
            .context("open passwords table")?;
        remove_stale_keys(&mut passwords, |password| {
            db.passwords.contains_key(password)
        })
        .context("remove stale passwords")?;
        for (password, entry) in &db.passwords {
            let encoded = encode_json(entry, "password entry")?;
            passwords
                .insert(password.as_str(), encoded.as_slice())
                .with_context(|| format!("write password {}", secret_tag(password)))?;
        }
    }
    {
        let mut groups = write_txn
            .open_table(CLIENT_GROUPS_TABLE)
            .context("open client_groups table")?;
        remove_stale_keys(&mut groups, |id| db.groups.contains_key(id))
            .context("remove stale client groups")?;
        for group in db.groups.values() {
            let encoded = encode_json(group, "client group")?;
            groups
                .insert(group.id.as_str(), encoded.as_slice())
                .with_context(|| format!("write group {}", group.id))?;
        }
    }
    {
        let mut rules = write_txn
            .open_table(ROUTING_RULES_TABLE)
            .context("open routing_rules table")?;
        remove_stale_keys(&mut rules, |id| db.routing_rules.contains_key(id))
            .context("remove stale routing rules")?;
        for (id, rule) in &db.routing_rules {
            let encoded = encode_json(rule, "routing rule")?;
            rules
                .insert(id.as_str(), encoded.as_slice())
                .with_context(|| format!("write routing rule {}", id))?;
        }
    }
    {
        let mut profiles = write_txn
            .open_table(LOCAL_PROXY_PROFILES_TABLE)
            .context("open local_proxy_profiles table")?;
        remove_stale_keys(&mut profiles, |id| {
            db.local_proxy
                .profiles
                .iter()
                .any(|profile| profile.id == id)
        })
        .context("remove stale local proxy profiles")?;
        for (sort_order, profile) in db.local_proxy.profiles.iter().enumerate() {
            let encoded = encode_json(
                &LocalProxyProfileRow {
                    sort_order,
                    profile: profile.clone(),
                },
                "local proxy profile",
            )?;
            profiles
                .insert(profile.id.as_str(), encoded.as_slice())
                .with_context(|| format!("write local proxy profile {}", profile.id))?;
        }
    }
    {
        let mut state = write_txn
            .open_table(LOCAL_PROXY_STATE_TABLE)
            .context("open local_proxy_state table")?;
        state
            .insert(
                ACTIVE_PROFILE_KEY,
                db.local_proxy.active_profile_id.as_str(),
            )
            .context("write active local proxy profile")?;
    }
    write_txn.commit().context("commit database transaction")?;
    Ok(())
}

fn repair_loaded_database(database: &redb::Database, db: &mut Database) -> Result<()> {
    const LOG_LIMIT: usize = 16;
    let repairs = db.repair_stale_password_bindings();
    if repairs.is_empty() {
        return Ok(());
    }
    write_database_snapshot(database, db)?;
    let shown = repairs
        .iter()
        .take(LOG_LIMIT)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join("; ");
    let hidden = repairs.len().saturating_sub(LOG_LIMIT);
    let suffix = if hidden > 0 {
        format!(" (+{hidden} more)")
    } else {
        String::new()
    };
    if has_format_version(database)? {
        eprintln!(
            "[DB] WARN repaired {} stale password binding change(s) in {DATABASE_FILE}: {shown}{suffix}",
            repairs.len()
        );
    } else {
        eprintln!("[DB] initialized fresh {DATABASE_FILE}");
    }
    Ok(())
}

fn persist_database_update(database: &redb::Database, update: PersistenceUpdate) -> Result<()> {
    match update {
        PersistenceUpdate::Snapshot(snapshot) => write_database_snapshot(database, &snapshot),
        PersistenceUpdate::Traffic(traffic) => write_traffic(database, &traffic),
    }
}

pub fn save_database(database: &redb::Database, db: &Database) -> Result<()> {
    write_database_snapshot(database, db)
}

fn write_traffic(database: &redb::Database, traffic: &TrafficSnapshot) -> Result<()> {
    if traffic.is_empty() {
        return Ok(());
    }
    let mut write_txn = database
        .begin_write()
        .context("begin traffic persistence transaction")?;
    write_txn
        .set_durability(redb::Durability::Immediate)
        .context("set immediate durability")?;
    if let Some(main) = traffic.main {
        let mut counters = write_txn
            .open_table(COUNTERS_TABLE)
            .context("open counters table")?;
        counters
            .insert(MAIN_TRAFFIC_KEY, main)
            .context("write main traffic counters")?;
    }
    {
        let mut passwords = write_txn
            .open_table(PASSWORDS_TABLE)
            .context("open passwords table")?;
        for (password, counters) in &traffic.passwords {
            let Some(encoded) = passwords
                .get(password.as_str())
                .with_context(|| format!("read password {}", secret_tag(password)))?
            else {
                continue;
            };
            let mut entry: PasswordEntry = decode_json(encoded.value(), "password entry")
                .with_context(|| format!("decode password {}", secret_tag(password)))?;
            drop(encoded);
            if entry.traffic_counters == *counters {
                continue;
            }
            entry.traffic_counters = *counters;
            let updated = encode_json(&entry, "password entry")?;
            passwords
                .insert(password.as_str(), updated.as_slice())
                .with_context(|| format!("write traffic for password {}", secret_tag(password)))?;
        }
    }
    write_txn
        .commit()
        .context("commit traffic persistence transaction")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        Database, DatabasePersistence, LocalProxyProfile, PasswordEntry, PersistenceQueue,
        PersistenceUpdate, TrafficCounters, TrafficSnapshot, load_database, open_database,
        save_database,
    };
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            static NEXT_ID: AtomicU64 = AtomicU64::new(0);
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("csqtt-model-test-{}-{id}", std::process::id()));
            fs::create_dir_all(&path).expect("create test directory");
            Self(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn config() -> LocalProxyProfile {
        LocalProxyProfile {
            id: "test".to_owned(),
            name: "Test".to_owned(),
            port: 45000,
            username: String::new(),
            password: String::new(),
        }
    }
    #[test]
    fn validates_proxy_credentials() {
        let mut value = config();
        assert!(value.validate().is_ok());
        value.password = "password".to_owned();
        assert!(value.validate().is_err());
        value.username = "user\nname".to_owned();
        assert!(value.validate().is_err());
    }

    #[test]
    fn dns_survives_database_restart() {
        let dir = TestDir::new();
        let handle = open_database(&dir.0).unwrap();
        let database = Database {
            dns: "9.9.9.9,149.112.112.112".to_owned(),
            dns_provider: "custom".to_owned(),
            ..Database::default()
        };

        save_database(&handle, &database).expect("save database");
        handle.close().expect("close database");
        let reopened = open_database(&dir.0).unwrap();
        let restored = load_database(&reopened).expect("load database");

        assert_eq!(restored.dns, database.dns);
        assert_eq!(restored.dns_provider, database.dns_provider);
    }

    #[test]
    fn vk_token_settings_and_access_flag_survive_database_restart() {
        let dir = TestDir::new();
        let handle = open_database(&dir.0).unwrap();
        let mut database = Database {
            vk_access_token: "vk1.shared-token".to_owned(),
            ..Database::default()
        };
        database.passwords.insert(
            "client-password1".to_owned(),
            PasswordEntry {
                vk_token_enabled: true,
                ..PasswordEntry::default()
            },
        );

        save_database(&handle, &database).expect("save database");
        handle.close().expect("close database");
        let reopened = open_database(&dir.0).unwrap();
        let restored = load_database(&reopened).expect("load database");

        assert_eq!(restored.vk_access_token, "vk1.shared-token");
        assert!(restored.passwords["client-password1"].vk_token_enabled);
    }

    #[test]
    fn auto_restart_interval_defaults_to_disabled_and_persists_disabled() {
        let dir = TestDir::new();
        let handle = open_database(&dir.0).unwrap();

        let database = Database {
            auto_restart_interval_hours: None,
            ..Database::default()
        };
        assert_eq!(database.auto_restart_interval_hours(), 0);
        save_database(&handle, &database).expect("save default interval");

        let mut restored = load_database(&handle).expect("load snapshot without interval");
        assert_eq!(restored.auto_restart_interval_hours(), 0);

        restored.set_auto_restart_interval_hours(0);
        save_database(&handle, &restored).expect("save disabled interval");
        let disabled = load_database(&handle).expect("load disabled interval");
        assert_eq!(disabled.auto_restart_interval_hours(), 0);
    }

    #[test]
    fn load_repairs_stale_passwords_and_assigns_ip() {
        let dir = TestDir::new();
        let handle = open_database(&dir.0).unwrap();
        let mut database = Database {
            main_password: "short".to_owned(),
            ..Database::default()
        };
        database.passwords.insert(
            "old8pass".to_owned(),
            PasswordEntry {
                ip: String::new(),
                ..PasswordEntry::default()
            },
        );
        save_database(&handle, &database).unwrap();

        let restored = load_database(&handle).unwrap();
        assert_eq!(restored.main_password, "short");
        assert!(restored.passwords.contains_key("old8pass"));
        let entry = &restored.passwords["old8pass"];
        assert_eq!(entry.ip, "10.66.67.3");

        let reloaded = load_database(&handle).unwrap();
        assert_eq!(reloaded.main_password, restored.main_password);
        assert_eq!(reloaded.passwords["old8pass"].ip, "10.66.67.3");
    }

    #[test]
    fn persistence_queue_coalesces_traffic_and_ignores_late_completion() {
        let mut queue = PersistenceQueue::default();
        let mut first = TrafficSnapshot::default();
        first.passwords.insert(
            "first".to_owned(),
            TrafficCounters {
                up_bytes: 1,
                down_bytes: 2,
            },
        );
        let first_revision = queue.submit_traffic(first);
        let mut second = TrafficSnapshot::default();
        second.passwords.insert(
            "second".to_owned(),
            TrafficCounters {
                up_bytes: 3,
                down_bytes: 4,
            },
        );
        let second_revision = queue.submit_traffic(second);
        assert!(second_revision > first_revision);
        let Some((pending_revision, PersistenceUpdate::Traffic(pending))) = queue.take_pending()
        else {
            panic!("expected a merged traffic operation");
        };
        assert_eq!(pending_revision, second_revision);
        assert_eq!(pending.passwords["first"].up_bytes, 1);
        assert_eq!(pending.passwords["second"].down_bytes, 4);

        queue.complete(second_revision, true);
        queue.complete(first_revision, false);
        assert_eq!(queue.processed_revision, second_revision);
        assert_eq!(queue.successful_revision, second_revision);
    }

    #[test]
    fn persistence_snapshot_supersedes_queued_traffic() {
        let mut queue = PersistenceQueue::default();
        let traffic_revision = queue.submit_traffic(TrafficSnapshot::default());
        let snapshot_revision = queue.submit_snapshot(Database {
            main_traffic_counters: TrafficCounters {
                up_bytes: 42,
                down_bytes: 0,
            },
            ..Database::default()
        });
        assert!(snapshot_revision > traffic_revision);
        let Some((revision, PersistenceUpdate::Snapshot(snapshot))) = queue.take_pending() else {
            panic!("expected latest database snapshot");
        };
        assert_eq!(revision, snapshot_revision);
        assert_eq!(snapshot.main_traffic_counters.up_bytes, 42);
    }

    #[tokio::test]
    async fn database_persistence_finishes_with_latest_coalesced_snapshot() {
        let dir = TestDir::new();
        let persistence = DatabasePersistence::new(open_database(&dir.0).unwrap()).unwrap();
        let mut final_revision = 0;
        for mutation in 1..=512 {
            final_revision = persistence.submit(Database {
                main_traffic_counters: TrafficCounters {
                    up_bytes: mutation,
                    down_bytes: 0,
                },
                ..Database::default()
            });
        }
        persistence.wait(final_revision).await.unwrap();
        persistence.shutdown().unwrap();

        let handle = open_database(&dir.0).unwrap();
        let restored = load_database(&handle).unwrap();
        assert_eq!(restored.main_traffic_counters.up_bytes, 512);
    }

    #[tokio::test]
    async fn traffic_persistence_updates_only_changed_counter_rows() {
        let dir = TestDir::new();
        let handle = open_database(&dir.0).unwrap();
        let mut database = Database {
            main_traffic_counters: TrafficCounters {
                up_bytes: 1,
                down_bytes: 2,
            },
            ..Database::default()
        };
        database.passwords.insert(
            "client-password1".to_owned(),
            PasswordEntry {
                ip: "10.66.67.3".to_owned(),
                traffic_counters: TrafficCounters {
                    up_bytes: 3,
                    down_bytes: 4,
                },
                ..PasswordEntry::default()
            },
        );
        save_database(&handle, &database).unwrap();

        let persistence = DatabasePersistence::new(handle).unwrap();
        let mut traffic = TrafficSnapshot {
            main: Some(TrafficCounters {
                up_bytes: 101,
                down_bytes: 102,
            }),
            ..TrafficSnapshot::default()
        };
        traffic.passwords.insert(
            "client-password1".to_owned(),
            TrafficCounters {
                up_bytes: 103,
                down_bytes: 104,
            },
        );
        let revision = persistence.submit_traffic(traffic);
        persistence.wait(revision).await.unwrap();
        persistence.shutdown().unwrap();

        let reopened = open_database(&dir.0).unwrap();
        let restored = load_database(&reopened).unwrap();
        assert_eq!(
            (
                restored.main_traffic_counters.up_bytes,
                restored.main_traffic_counters.down_bytes
            ),
            (101, 102)
        );
        let password = restored.passwords.get("client-password1").unwrap();
        assert_eq!(
            (
                password.traffic_counters.up_bytes,
                password.traffic_counters.down_bytes
            ),
            (103, 104)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_database_mutations_persist_the_highest_revision() {
        let dir = TestDir::new();
        let persistence = DatabasePersistence::new(open_database(&dir.0).unwrap()).unwrap();
        let database = std::sync::Arc::new(tokio::sync::Mutex::new(Database::default()));
        let final_revision = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..16 {
            let database = database.clone();
            let persistence = persistence.clone();
            let final_revision = final_revision.clone();
            tasks.spawn(async move {
                for _ in 0..256 {
                    let mut database = database.lock().await;
                    database.main_traffic_counters.up_bytes =
                        database.main_traffic_counters.up_bytes.saturating_add(1);
                    let revision = persistence.submit(database.clone());
                    drop(database);
                    final_revision.fetch_max(revision, std::sync::atomic::Ordering::AcqRel);
                }
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
        let final_revision = final_revision.load(std::sync::atomic::Ordering::Acquire);
        persistence.wait(final_revision).await.unwrap();
        persistence.shutdown().unwrap();

        let handle = open_database(&dir.0).unwrap();
        let restored = load_database(&handle).unwrap();
        assert_eq!(restored.main_traffic_counters.up_bytes, 4096);
    }

    #[tokio::test]
    async fn client_group_vk_settings_persist_across_restarts() {
        let dir = TestDir::new();
        let persistence = DatabasePersistence::new(open_database(&dir.0).unwrap()).unwrap();
        let mut db = Database::default();
        let group_id = "group-123".to_string();
        db.groups.insert(
            group_id.clone(),
            super::ClientGroup {
                id: group_id.clone(),
                name: "Test Group".to_string(),
                admin_uuid: "admin-uuid-456".to_string(),
                sub_uuid: "sub-uuid-789".to_string(),
                workers: Some(99),
                vk_token: Some("vk1.a.group_custom_token".to_string()),
                vk_hashes: Some("group_hash_1,group_hash_2".to_string()),
                routing_rule_id: String::new(),
            },
        );
        let revision = persistence.submit(db);
        persistence.wait(revision).await.unwrap();
        persistence.shutdown().unwrap();

        let handle = open_database(&dir.0).unwrap();
        let restored = load_database(&handle).unwrap();
        let restored_group = restored.groups.get(&group_id).expect("group should exist");
        assert_eq!(restored_group.name, "Test Group");
        assert_eq!(restored_group.admin_uuid, "admin-uuid-456");
        assert_eq!(restored_group.workers, Some(99));
        assert_eq!(
            restored_group.vk_token.as_deref(),
            Some("vk1.a.group_custom_token")
        );
        assert_eq!(
            restored_group.vk_hashes.as_deref(),
            Some("group_hash_1,group_hash_2")
        );
    }

    #[test]
    fn test_client_name_uniqueness_and_scope_isolation() {
        let mut db = Database::default();
        db.passwords.insert(
            "pass-root".to_string(),
            PasswordEntry {
                name: "Клиент100".to_string(),
                group_id: String::new(),
                ..PasswordEntry::default()
            },
        );
        db.passwords.insert(
            "pass-g1".to_string(),
            PasswordEntry {
                name: "Клиент100".to_string(),
                group_id: "group-1".to_string(),
                ..PasswordEntry::default()
            },
        );
        db.passwords.insert(
            "pass-g2".to_string(),
            PasswordEntry {
                name: "Клиент100".to_string(),
                group_id: "group-2".to_string(),
                ..PasswordEntry::default()
            },
        );

        let root_names = super::existing_client_names_in_scope(&db, "", None);
        assert!(super::is_client_name_taken(&root_names, "Клиент100"));
        assert!(super::is_client_name_taken(&root_names, "клиент100"));
        assert!(!super::is_client_name_taken(&root_names, "Клиент101"));

        let g1_names = super::existing_client_names_in_scope(&db, "group-1", None);
        assert!(super::is_client_name_taken(&g1_names, "Клиент100"));
        let g1_names_excl = super::existing_client_names_in_scope(&db, "group-1", Some("pass-g1"));
        assert!(!super::is_client_name_taken(&g1_names_excl, "Клиент100"));

        let gen_name = super::generate_unique_client_name(&root_names);
        assert!(gen_name.starts_with("Клиент"));
        assert_ne!(gen_name, "Клиент100");
    }

    #[test]
    fn test_random_password_format_and_entropy() {
        use std::collections::HashSet;

        let mut seen = HashSet::new();
        for _ in 0..100 {
            let pass = super::random_password();
            assert_eq!(pass.len(), super::PASSWORD_LEN);
            assert!(pass.chars().all(|c| super::PASS_CHARS.contains(&(c as u8))));
            seen.insert(pass);
        }
        assert_eq!(seen.len(), 100);
    }

    #[test]
    fn repair_migrates_passwords_and_assigns_ip() {
        let mut db = super::Database {
            main_password: String::new(),
            ..super::Database::default()
        };
        db.passwords
            .insert("legacy-slot-pw".to_owned(), super::PasswordEntry::default());
        db.passwords
            .insert(String::new(), super::PasswordEntry::default());

        assert_ne!(db.repair_stale_password_bindings(), [] as [String; 0]);
        assert_eq!(db.main_password.len(), super::PASSWORD_LEN);
        assert!(db.main_password.chars().all(|c| c.is_ascii_alphanumeric()));
        let main_sub_uuid = db.main_sub_uuid.clone();
        assert_ne!(main_sub_uuid, "");

        let legacy_entry = db.passwords.get("legacy-slot-pw").unwrap();
        assert_eq!(legacy_entry.ip, "10.66.67.3");
        assert_ne!(legacy_entry.sub_uuid, "");

        let (_, slot_entry) = db
            .passwords
            .iter()
            .find(|(k, _)| {
                k.len() == super::PASSWORD_LEN && *k != &db.main_password && *k != "legacy-slot-pw"
            })
            .unwrap();
        assert_eq!(slot_entry.ip, "10.66.67.4");
        assert_ne!(slot_entry.sub_uuid, "");

        assert_eq!(db.repair_stale_password_bindings(), [] as [String; 0]);
    }

    #[tokio::test]
    async fn test_password_and_ip_database_persistence() {
        let dir = TestDir::new();
        let persistence = super::DatabasePersistence::new(open_database(&dir.0).unwrap()).unwrap();
        let mut db = super::Database {
            main_password: "owner12345678901".to_string(),
            ..super::Database::default()
        };
        db.passwords.insert(
            "slot123456789012".to_string(),
            super::PasswordEntry {
                name: "Клиент555".to_string(),
                ip: "10.66.67.55".to_string(),
                ..super::PasswordEntry::default()
            },
        );
        let revision = persistence.submit(db);
        persistence.wait(revision).await.unwrap();
        persistence.shutdown().unwrap();

        let handle = open_database(&dir.0).unwrap();
        let restored = super::load_database(&handle).unwrap();
        assert_eq!(restored.main_password, "owner12345678901");
        let slot = restored
            .passwords
            .get("slot123456789012")
            .expect("slot must exist");
        assert_eq!(slot.ip, "10.66.67.55");
    }

    #[tokio::test]
    async fn persistence_shutdown_closes_database_idempotently() {
        let dir = TestDir::new();
        let persistence = DatabasePersistence::new(open_database(&dir.0).unwrap()).unwrap();
        let revision = persistence.submit(Database {
            dns: "203.0.113.1".to_owned(),
            ..Database::default()
        });
        persistence.wait(revision).await.unwrap();

        persistence.shutdown().expect("first shutdown");
        persistence.shutdown().expect("repeated shutdown");

        let handle = open_database(&dir.0).expect("reopen database");
        let restored = load_database(&handle).expect("load database");
        assert_eq!(restored.dns, "203.0.113.1");
    }

    #[test]
    fn load_preserves_stored_password_names() {
        let dir = TestDir::new();
        let handle = open_database(&dir.0).unwrap();

        let mut initial = Database {
            main_password: "main123456789012".to_owned(),
            ..Database::default()
        };
        initial.passwords.insert(
            "main123456789012".to_owned(),
            PasswordEntry {
                name: "Главный пароль".to_owned(),
                ..PasswordEntry::default()
            },
        );
        initial.passwords.insert(
            "client1234567890".to_owned(),
            PasswordEntry {
                name: "Клиент".to_owned(),
                ..PasswordEntry::default()
            },
        );
        save_database(&handle, &initial).unwrap();

        let db = load_database(&handle).unwrap();
        assert_eq!(db.passwords["main123456789012"].name, "Главный пароль");
        assert_eq!(db.passwords["client1234567890"].name, "Клиент");
        assert_eq!(db.passwords["client1234567890"].ip, "10.66.67.3");
    }

    #[test]
    fn normalized_tables_round_trip_all_entities() {
        use super::{ClientGroup, LocalProxyProfile, LocalProxyState, RoutingRule};

        let dir = TestDir::new();
        let handle = open_database(&dir.0).unwrap();
        let mut database = Database {
            main_password: "main123456789012".to_owned(),
            dns: "9.9.9.9".to_owned(),
            dns_provider: "custom".to_owned(),
            vk_access_token: "vk1.token".to_owned(),
            vk_hashes: "hash1".to_owned(),
            main_traffic_counters: TrafficCounters {
                up_bytes: 11,
                down_bytes: 22,
            },
            logging_active: Some(true),
            local_proxy: LocalProxyState {
                active_profile_id: "profile-b".to_owned(),
                profiles: vec![
                    LocalProxyProfile {
                        id: "profile-a".to_owned(),
                        name: "A".to_owned(),
                        port: 45000,
                        username: String::new(),
                        password: String::new(),
                    },
                    LocalProxyProfile {
                        id: "profile-b".to_owned(),
                        name: "B".to_owned(),
                        port: 45001,
                        username: "user".to_owned(),
                        password: "secret".to_owned(),
                    },
                ],
            },
            ..Database::default()
        };
        database.set_auto_restart_interval_hours(12);
        database.main_workers = Some(10);
        database.passwords.insert(
            "client1234567890".to_owned(),
            PasswordEntry {
                ip: "10.66.67.3".to_owned(),
                name: "Клиент".to_owned(),
                expires_at: 123_456,
                traffic_counters: TrafficCounters {
                    up_bytes: 33,
                    down_bytes: 44,
                },
                ..PasswordEntry::default()
            },
        );
        database.groups.insert(
            "group-1".to_owned(),
            ClientGroup {
                id: "group-1".to_owned(),
                name: "Группа".to_owned(),
                routing_rule_id: "rule-1".to_owned(),
                sub_uuid: "sub-1".to_owned(),
                workers: Some(5),
                vk_token: Some("group-token".to_owned()),
                vk_hashes: Some("group-hash".to_owned()),
                ..ClientGroup::default()
            },
        );
        database.routing_rules.insert(
            "rule-1".to_owned(),
            RoutingRule {
                name: "Правило".to_owned(),
                is_whitelist: true,
                packages: vec!["com.example.app".to_owned()],
                template_domains: true,
                direct_domains: vec!["example.org".to_owned()],
                domains_is_whitelist: true,
                ip_is_whitelist: false,
                ips: vec!["1.2.3.4".to_owned()],
            },
        );
        save_database(&handle, &database).unwrap();

        let restored = load_database(&handle).unwrap();
        assert_eq!(restored.main_password, database.main_password);
        assert_eq!(restored.dns, database.dns);
        assert_eq!(restored.dns_provider, database.dns_provider);
        assert_eq!(restored.vk_access_token, database.vk_access_token);
        assert_eq!(restored.vk_hashes, database.vk_hashes);
        assert_eq!(restored.auto_restart_interval_hours, Some(12));
        assert_eq!(restored.main_workers, Some(10));
        assert_eq!(restored.logging_active, Some(true));
        assert_eq!(
            restored.main_traffic_counters,
            database.main_traffic_counters
        );
        let password = &restored.passwords["client1234567890"];
        let expected_password = &database.passwords["client1234567890"];
        assert_eq!(password.ip, expected_password.ip);
        assert_eq!(password.name, expected_password.name);
        assert_eq!(password.expires_at, expected_password.expires_at);
        assert_eq!(
            password.traffic_counters,
            expected_password.traffic_counters
        );
        assert_eq!(restored.groups["group-1"], database.groups["group-1"]);
        assert_eq!(
            restored.routing_rules["rule-1"],
            database.routing_rules["rule-1"]
        );
        assert_eq!(
            restored.local_proxy.active_profile_id,
            database.local_proxy.active_profile_id
        );
        assert_eq!(restored.local_proxy.profiles, database.local_proxy.profiles);
    }
}
