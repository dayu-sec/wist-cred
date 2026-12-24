//! 安全资源（订阅者秘密）：集合 / 订阅者公钥 / 条目密文。
//!
//! 模型：
//!
//! - **集合**（`SecretCollection`）：分发单位，带一组订阅者（认证系统名）；
//! - **订阅者公钥**（`SubscriberKey`）：每个订阅者（peer）上报的 X25519 公钥；
//!   `kid` 由公钥推导（[`wist_auth::envelope::key_id`]），不需要另外分配；
//! - **条目**（`SecretItem`）：集合里的 `key → value`，落盘的是**密文信封**
//!   （每个订阅者各自一份 `wrapped_cek`）。明文只在内存里出现一次，随即被加密封装。
//! - **投递状态**（`DeliveryState`）：按订阅者记录上一次推送是否成功（页面/排障用）。
//!
//! 版本单调按条目计：`revision` 只增；删除留墓碑，防止旧版本被重放回来。
//!
//! 新增/移除订阅者的限制（`cek` 只封装给发布时的订阅者）：
//!
//! - 新增订阅者：旧信封里没有它，需要**重新发布**一个条目（`put_item` 出新 `revision`）；
//! - 移除订阅者：它已经拿到的旧密文仍可解，**必须同时轮换真实凭据**（例如网关重新签发）。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context;
use serde::{Deserialize, Serialize};
use wist_auth::envelope::{self, Envelope, RecipientKey, X25519_KEY_LEN};

/// 单个秘密值的上限（防止一次请求把整份表撑爆）。
const MAX_SECRET_BYTES: usize = 64 * 1024;
/// 刚发布时给同步推送留的窗口；后台 worker 不会在这个窗口内抢先重试。
const DELIVERY_INITIAL_DELAY_SECONDS: i64 = 15;

/// 定义表契约版本（与 `wist-cred-peer` 同一值）。
pub const SECRET_SCHEMA_VERSION: u32 = 1;
const MAX_SCHEMA_COLLECTIONS: usize = 64;
const MAX_SCHEMA_ITEMS_PER_COLLECTION: usize = 2048;
const MAX_SCHEMA_DISPLAY_NAME_CHARS: usize = 128;

/// 退避秒数：首次失败后 5s、15s、30s、60s、120s，之后封顶 300s。
pub fn delivery_backoff_seconds(attempts: u32) -> i64 {
    match attempts {
        0 | 1 => 5,
        2 => 15,
        3 => 30,
        4 => 60,
        5 => 120,
        _ => 300,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretError {
    BadRequest(String),
    CollectionNotFound(String),
    ItemNotFound {
        collection: String,
        key: String,
    },
    CollectionNotEmpty(String),
    /// 集合创建后订阅者固定，不允许修改。
    SubscribersLocked(String),
    MissingSubscriberKey(String),
    Store(String),
}

impl SecretError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::BadRequest(_) => "secret_bad_request",
            Self::CollectionNotFound(_) => "secret_collection_not_found",
            Self::ItemNotFound { .. } => "secret_not_found",
            Self::CollectionNotEmpty(_) => "secret_collection_not_empty",
            Self::SubscribersLocked(_) => "secret_collection_subscribers_locked",
            Self::MissingSubscriberKey(_) => "subscriber_key_missing",
            Self::Store(_) => "secret_store_unavailable",
        }
    }

    pub fn status(&self) -> u16 {
        match self {
            Self::BadRequest(_) => 400,
            Self::CollectionNotFound(_) => 404,
            Self::ItemNotFound { .. } => 404,
            Self::CollectionNotEmpty(_) => 409,
            Self::SubscribersLocked(_) => 409,
            Self::MissingSubscriberKey(_) => 400,
            Self::Store(_) => 500,
        }
    }
}

impl std::fmt::Display for SecretError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadRequest(message) => write!(f, "{message}"),
            Self::CollectionNotFound(name) => {
                write!(f, "secret collection {name:?} does not exist")
            }
            Self::ItemNotFound { collection, key } => {
                write!(f, "secret {collection}/{key} does not exist")
            }
            Self::CollectionNotEmpty(name) => {
                write!(f, "secret collection {name:?} still has items")
            }
            Self::SubscribersLocked(name) => {
                write!(
                    f,
                    "subscribers of secret collection {name:?} are locked after creation and cannot be changed"
                )
            }
            Self::MissingSubscriberKey(subscriber) => {
                write!(f, "subscriber {subscriber:?} has no registered public key")
            }
            Self::Store(message) => write!(f, "{message}"),
        }
    }
}

/// 订阅者登记的一把公钥（可多把，加密时用最新的一把）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubscriberKey {
    pub peer: String,
    pub kid: String,
    /// X25519 公钥（小写 hex，64 字符）。
    pub public_key: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretCollection {
    /// 稳定机器标识（也是 URL path 段）；订阅者固化，不因展示名变化而改变。
    pub name: String,
    /// 展示名（来自定义表或人工填写）；纯展示用途，不参与寻址。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub subscribers: Vec<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// 定义表里的一个集合（只存期望的键，不含任何值）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretSchemaCollection {
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default)]
    pub items: Vec<String>,
}

/// 某个订阅者（声明方）最新一次同步到的定义表快照。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretSchemaSnapshot {
    /// 声明方（拉取来源 peer）。`items` 的归属由这个值确定，不信任 schema 自报。
    pub peer: String,
    pub revision: String,
    pub fetched_at: i64,
    #[serde(default = "default_schema_version")]
    pub version: u32,
    #[serde(default)]
    pub generated_at: i64,
    #[serde(default)]
    pub collections: Vec<SecretSchemaCollection>,
}

fn default_schema_version() -> u32 {
    SECRET_SCHEMA_VERSION
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaApplyOutcome {
    pub changed: bool,
    pub collections: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeliveryState {
    pub delivered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretItem {
    pub collection: String,
    pub key: String,
    pub revision: u64,
    pub cek_id: String,
    pub envelope: Envelope,
    pub updated_at: i64,
    pub updated_by: String,
    #[serde(default)]
    pub deliveries: BTreeMap<String, DeliveryState>,
}

impl SecretItem {
    /// 当前订阅者列表（来自信封里的收件人）。
    pub fn recipient_kids(&self) -> Vec<&str> {
        self.envelope.recipient_kids()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretTombstone {
    pub collection: String,
    pub key: String,
    pub revision: u64,
    pub updated_at: i64,
}

/// 删除条目后用于推送的目标快照。
/// 删除条目后用于推送的目标快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretDeletion {
    pub collection: String,
    pub key: String,
    pub revision: u64,
    pub subscribers: Vec<String>,
}

/// 投递任务类型：发布（含更新）或删除。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryKind {
    Put,
    Delete,
}

/// outbox 里的一条待投递任务（持久化，重启不丢）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OutboxTask {
    pub collection: String,
    pub key: String,
    pub revision: u64,
    pub subscriber: String,
    pub kind: DeliveryKind,
    pub attempts: u32,
    pub next_attempt_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct FileData {
    #[serde(default)]
    revision: u64,
    #[serde(default)]
    subscriber_keys: Vec<SubscriberKey>,
    #[serde(default)]
    collections: Vec<SecretCollection>,
    #[serde(default)]
    items: Vec<SecretItem>,
    #[serde(default)]
    tombstones: Vec<SecretTombstone>,
    #[serde(default)]
    outbox: Vec<OutboxTask>,
    #[serde(default)]
    schemas: Vec<SecretSchemaSnapshot>,
}

pub struct SecretStore {
    path: PathBuf,
    lock: Mutex<()>,
}

impl SecretStore {
    pub fn open(path: PathBuf) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .with_context(|| format!("create secret store dir {}", parent.display()))?;
        }
        Ok(Self {
            path,
            lock: Mutex::new(()),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    // ── 订阅者公钥 ─────────────────────────────────────────────────────

    /// 登记（或更新）一个订阅者的公钥。`kid` 由公钥推导；同一 `(peer, kid)` 幂等。
    pub fn register_key(
        &self,
        peer: &str,
        public_key_hex: &str,
        now: i64,
    ) -> Result<SubscriberKey, SecretError> {
        envelope::validate_secret_name(peer)
            .map_err(|err| SecretError::BadRequest(format!("peer {err}")))?;
        let key_bytes =
            decode_hex_exact(public_key_hex.trim(), X25519_KEY_LEN).ok_or_else(|| {
                SecretError::BadRequest("public_key must be 64 hex characters".into())
            })?;
        let mut raw = [0u8; X25519_KEY_LEN];
        raw.copy_from_slice(&key_bytes);
        let kid = envelope::key_id(&raw);

        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        let mut data = self.read().map_err(SecretError::Store)?;
        if let Some(existing) = data
            .subscriber_keys
            .iter()
            .find(|item| item.peer == peer && item.kid == kid)
        {
            return Ok(existing.clone());
        }
        let record = SubscriberKey {
            peer: peer.to_string(),
            kid,
            public_key: encode_hex(&raw),
            created_at: now,
        };
        data.subscriber_keys.push(record.clone());
        data.revision += 1;
        self.write(&data).map_err(SecretError::Store)?;
        Ok(record)
    }

    /// 幂等登记：只在未登记时写入，返回新登记的那条（已有则 `None`）。
    ///
    /// 心跳周期会反复上报同一把公钥，这里不给每次探测都写盘/刷日志。
    pub fn ensure_key(
        &self,
        peer: &str,
        public_key_hex: &str,
        now: i64,
    ) -> Result<Option<SubscriberKey>, SecretError> {
        envelope::validate_secret_name(peer)
            .map_err(|err| SecretError::BadRequest(format!("peer {err}")))?;
        let key_bytes =
            decode_hex_exact(public_key_hex.trim(), X25519_KEY_LEN).ok_or_else(|| {
                SecretError::BadRequest("public_key must be 64 hex characters".into())
            })?;
        let mut raw = [0u8; X25519_KEY_LEN];
        raw.copy_from_slice(&key_bytes);
        let kid = envelope::key_id(&raw);

        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        let mut data = self.read().map_err(SecretError::Store)?;
        if data
            .subscriber_keys
            .iter()
            .any(|item| item.peer == peer && item.kid == kid)
        {
            return Ok(None);
        }
        let record = SubscriberKey {
            peer: peer.to_string(),
            kid,
            public_key: encode_hex(&raw),
            created_at: now,
        };
        data.subscriber_keys.push(record.clone());
        data.revision += 1;
        self.write(&data).map_err(SecretError::Store)?;
        Ok(Some(record))
    }

    pub fn list_keys(&self) -> Result<Vec<SubscriberKey>, SecretError> {
        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        let mut keys = self.read().map_err(SecretError::Store)?.subscriber_keys;
        keys.sort_by(|left, right| (&left.peer, &left.kid).cmp(&(&right.peer, &right.kid)));
        Ok(keys)
    }

    /// 该订阅者是否被某个集合订阅（心跳据此判断“缺公钥”是否值得告警）。
    pub fn is_subscribed(&self, peer: &str) -> Result<bool, SecretError> {
        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        let data = self.read().map_err(SecretError::Store)?;
        Ok(data
            .collections
            .iter()
            .any(|collection| collection.subscribers.iter().any(|item| item == peer)))
    }

    // ── 集合 ───────────────────────────────────────────────────────────

    pub fn upsert_collection(
        &self,
        name: &str,
        subscribers: &[String],
        now: i64,
    ) -> Result<SecretCollection, SecretError> {
        self.upsert_collection_named(name, None, subscribers, now)
    }

    /// 同 [`Self::upsert_collection`]，但可附带展示名（创建集合或补全展示名时用）。
    pub fn upsert_collection_named(
        &self,
        name: &str,
        display_name: Option<&str>,
        subscribers: &[String],
        now: i64,
    ) -> Result<SecretCollection, SecretError> {
        envelope::validate_secret_name(name)
            .map_err(|err| SecretError::BadRequest(format!("collection {err}")))?;
        let display_name = normalize_display_name(display_name)?;
        let mut normalized = Vec::new();
        for subscriber in subscribers {
            let trimmed = subscriber.trim();
            envelope::validate_secret_name(trimmed)
                .map_err(|err| SecretError::BadRequest(format!("subscriber {err}")))?;
            if !normalized.iter().any(|item| item == trimmed) {
                normalized.push(trimmed.to_string());
            }
        }
        if normalized.is_empty() {
            return Err(SecretError::BadRequest(
                "collection must have at least one subscriber".to_string(),
            ));
        }
        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        let mut data = self.read().map_err(SecretError::Store)?;
        if let Some(index) = data
            .collections
            .iter()
            .position(|collection| collection.name == name)
        {
            if data.collections[index].subscribers != normalized {
                return Err(SecretError::SubscribersLocked(name.to_string()));
            }
            // 展示名是纯展示字段，允许从定义表补全/更新；订阅者列表仍不可变。
            if let Some(display) = display_name
                && data.collections[index].display_name.as_deref() != Some(display.as_str())
            {
                data.collections[index].display_name = Some(display);
                data.collections[index].updated_at = now;
                let updated = data.collections[index].clone();
                data.revision += 1;
                self.write(&data).map_err(SecretError::Store)?;
                return Ok(updated);
            }
            // 同一份订阅者列表重复保存：幂等返回，不刷 revision。
            return Ok(data.collections[index].clone());
        }
        let created = SecretCollection {
            name: name.to_string(),
            display_name,
            subscribers: normalized,
            created_at: now,
            updated_at: now,
        };
        data.collections.push(created.clone());
        data.revision += 1;
        self.write(&data).map_err(SecretError::Store)?;
        Ok(created)
    }

    /// 保存某个声明方最新拉到的定义表快照。
    ///
    /// - 只更新“期望状态”，不会自动创建集合、不会写空条目、不会删已有密钥；
    /// - 集合已存在时顺带同步展示名（纯展示，不影响订阅者/寻址）；
    /// - 同一份快照重复拉取幂等，不刷 revision。
    pub fn apply_schema(
        &self,
        snapshot: SecretSchemaSnapshot,
    ) -> Result<SchemaApplyOutcome, SecretError> {
        if snapshot.peer.trim().is_empty() {
            return Err(SecretError::BadRequest(
                "secret schema source peer must not be empty".to_string(),
            ));
        }
        if snapshot.revision.trim().is_empty() || snapshot.revision.len() > 256 {
            return Err(SecretError::BadRequest(
                "secret schema revision must be 1..=256 characters".to_string(),
            ));
        }
        if snapshot.version != SECRET_SCHEMA_VERSION {
            return Err(SecretError::BadRequest(format!(
                "unsupported secret schema version {} (expected {SECRET_SCHEMA_VERSION})",
                snapshot.version
            )));
        }
        if snapshot.collections.len() > MAX_SCHEMA_COLLECTIONS {
            return Err(SecretError::BadRequest(format!(
                "secret schema declares {} collections (limit {MAX_SCHEMA_COLLECTIONS})",
                snapshot.collections.len()
            )));
        }
        let mut seen_collections = BTreeSet::new();
        let mut collections = Vec::with_capacity(snapshot.collections.len());
        for collection in snapshot.collections {
            envelope::validate_secret_name(&collection.key)
                .map_err(|err| SecretError::BadRequest(format!("collection {err}")))?;
            if !seen_collections.insert(collection.key.clone()) {
                return Err(SecretError::BadRequest(format!(
                    "duplicate collection key {:?} in secret schema",
                    collection.key
                )));
            }
            if collection.items.len() > MAX_SCHEMA_ITEMS_PER_COLLECTION {
                return Err(SecretError::BadRequest(format!(
                    "collection {:?} declares {} items (limit {MAX_SCHEMA_ITEMS_PER_COLLECTION})",
                    collection.key,
                    collection.items.len()
                )));
            }
            let display_name = normalize_display_name(collection.display_name.as_deref())?;
            let mut seen_items = BTreeSet::new();
            let mut items = Vec::with_capacity(collection.items.len());
            for item in collection.items {
                envelope::validate_secret_name(&item).map_err(|err| {
                    SecretError::BadRequest(format!("collection {:?}: item {err}", collection.key))
                })?;
                if seen_items.insert(item.clone()) {
                    items.push(item);
                }
            }
            collections.push(SecretSchemaCollection {
                key: collection.key,
                display_name,
                items,
            });
        }
        let fetched_at = snapshot.fetched_at;
        let peer = snapshot.peer.trim().to_string();
        let snapshot = SecretSchemaSnapshot {
            peer: peer.clone(),
            revision: snapshot.revision,
            fetched_at,
            version: snapshot.version,
            generated_at: snapshot.generated_at,
            collections,
        };
        let counted = snapshot.collections.len();
        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        let mut data = self.read().map_err(SecretError::Store)?;
        let mut changed = false;
        if let Some(index) = data.schemas.iter().position(|item| item.peer == peer) {
            if data.schemas[index].revision != snapshot.revision
                || data.schemas[index].collections != snapshot.collections
            {
                data.schemas[index] = snapshot.clone();
                changed = true;
            }
        } else {
            data.schemas.push(snapshot.clone());
            changed = true;
        }
        data.schemas
            .sort_by(|left, right| left.peer.cmp(&right.peer));
        // 同步已有集合的展示名（只改展示字段，不动订阅者/条目/投放状态）。
        // 即使快照未变也检查：集合可能刚被重建，需要把展示名补回来。
        for declaration in &snapshot.collections {
            if let Some(collection) = data
                .collections
                .iter_mut()
                .find(|collection| collection.name == declaration.key)
                && declaration.display_name.is_some()
                && collection.display_name != declaration.display_name
            {
                collection.display_name = declaration.display_name.clone();
                collection.updated_at = fetched_at;
                changed = true;
            }
        }
        if changed {
            data.revision += 1;
            self.write(&data).map_err(SecretError::Store)?;
        }
        Ok(SchemaApplyOutcome {
            changed,
            collections: counted,
        })
    }

    pub fn list_schemas(&self) -> Result<Vec<SecretSchemaSnapshot>, SecretError> {
        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        let mut schemas = self.read().map_err(SecretError::Store)?.schemas;
        schemas.sort_by(|left, right| left.peer.cmp(&right.peer));
        Ok(schemas)
    }

    /// 所有已填值条目的 `(collection, key)`（待填值统计 / 对账用）。
    pub fn item_refs(&self) -> Result<Vec<(String, String)>, SecretError> {
        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        Ok(self
            .read()
            .map_err(SecretError::Store)?
            .items
            .iter()
            .map(|item| (item.collection.clone(), item.key.clone()))
            .collect())
    }

    /// 某条目的删除墓碑 revision（没有墓碑时 `None`）。用于区分“从未填值”与“填过但已删除”。
    pub fn tombstone_revision(
        &self,
        collection: &str,
        key: &str,
    ) -> Result<Option<u64>, SecretError> {
        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        Ok(self
            .read()
            .map_err(SecretError::Store)?
            .tombstones
            .iter()
            .find(|tombstone| tombstone.collection == collection && tombstone.key == key)
            .map(|tombstone| tombstone.revision))
    }

    pub fn list_collections(&self) -> Result<Vec<SecretCollection>, SecretError> {
        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        let mut collections = self.read().map_err(SecretError::Store)?.collections;
        collections.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(collections)
    }

    pub fn get_collection(&self, name: &str) -> Result<Option<SecretCollection>, SecretError> {
        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        Ok(self
            .read()
            .map_err(SecretError::Store)?
            .collections
            .into_iter()
            .find(|collection| collection.name == name))
    }

    pub fn delete_collection(&self, name: &str) -> Result<SecretCollection, SecretError> {
        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        let mut data = self.read().map_err(SecretError::Store)?;
        if data.items.iter().any(|item| item.collection == name) {
            return Err(SecretError::CollectionNotEmpty(name.to_string()));
        }
        let Some(index) = data
            .collections
            .iter()
            .position(|collection| collection.name == name)
        else {
            return Err(SecretError::CollectionNotFound(name.to_string()));
        };
        let removed = data.collections.remove(index);
        data.revision += 1;
        self.write(&data).map_err(SecretError::Store)?;
        Ok(removed)
    }

    // ── 条目 ───────────────────────────────────────────────────────────

    /// 新增或更新一个条目：加密成信封、`revision + 1`、落盘。
    pub fn put_item(
        &self,
        collection: &str,
        key: &str,
        plaintext: &[u8],
        operator: &str,
        now: i64,
    ) -> Result<SecretItem, SecretError> {
        envelope::validate_secret_name(collection)
            .map_err(|err| SecretError::BadRequest(format!("collection {err}")))?;
        envelope::validate_secret_name(key)
            .map_err(|err| SecretError::BadRequest(format!("key {err}")))?;
        if plaintext.is_empty() {
            return Err(SecretError::BadRequest(
                "value must not be empty".to_string(),
            ));
        }
        if plaintext.len() > MAX_SECRET_BYTES {
            return Err(SecretError::BadRequest(format!(
                "value exceeds {MAX_SECRET_BYTES} bytes"
            )));
        }

        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        let mut data = self.read().map_err(SecretError::Store)?;
        let subscribers = data
            .collections
            .iter()
            .find(|item| item.name == collection)
            .map(|item| item.subscribers.clone())
            .ok_or_else(|| SecretError::CollectionNotFound(collection.to_string()))?;
        if subscribers.is_empty() {
            return Err(SecretError::BadRequest(format!(
                "secret collection {collection:?} has no subscribers"
            )));
        }

        let mut recipients = Vec::with_capacity(subscribers.len());
        for subscriber in &subscribers {
            let key_record = active_key(&data.subscriber_keys, subscriber)
                .ok_or_else(|| SecretError::MissingSubscriberKey(subscriber.clone()))?;
            let bytes = decode_hex_exact(&key_record.public_key, X25519_KEY_LEN)
                .ok_or_else(|| SecretError::Store("stored public key is invalid".into()))?;
            let mut raw = [0u8; X25519_KEY_LEN];
            raw.copy_from_slice(&bytes);
            recipients.push(RecipientKey::new(key_record.kid.clone(), raw));
        }

        let current = current_revision(&data, collection, key);
        let revision = current + 1;
        let cek_id = random_hex(16);
        let aad = envelope::secret_aad(collection, key, &cek_id);
        let envelope = envelope::encrypt(plaintext, &aad, &recipients)
            .map_err(|err| SecretError::Store(format!("encrypt secret failed: {err}")))?;

        let deliveries = subscribers
            .iter()
            .map(|subscriber| {
                (
                    subscriber.clone(),
                    DeliveryState {
                        delivered: false,
                        last_error: None,
                        updated_at: now,
                    },
                )
            })
            .collect();

        let item = SecretItem {
            collection: collection.to_string(),
            key: key.to_string(),
            revision,
            cek_id,
            envelope,
            updated_at: now,
            updated_by: operator.to_string(),
            deliveries,
        };
        data.items
            .retain(|existing| !(existing.collection == collection && existing.key == key));
        data.items.push(item.clone());
        data.tombstones
            .retain(|tombstone| !(tombstone.collection == collection && tombstone.key == key));
        // 新 revision 取代旧的待投递任务（否则 worker 可能把旧版本推出去）。
        data.outbox
            .retain(|task| !(task.collection == collection && task.key == key));
        for subscriber in &subscribers {
            data.outbox.push(OutboxTask {
                collection: collection.to_string(),
                key: key.to_string(),
                revision,
                subscriber: subscriber.clone(),
                kind: DeliveryKind::Put,
                attempts: 0,
                next_attempt_at: now + DELIVERY_INITIAL_DELAY_SECONDS,
                last_error: None,
                created_at: now,
            });
        }
        data.revision += 1;
        self.write(&data).map_err(SecretError::Store)?;
        Ok(item)
    }

    pub fn get_item(&self, collection: &str, key: &str) -> Result<Option<SecretItem>, SecretError> {
        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        Ok(self
            .read()
            .map_err(SecretError::Store)?
            .items
            .into_iter()
            .find(|item| item.collection == collection && item.key == key))
    }

    pub fn list_items(&self, collection: &str) -> Result<Vec<SecretItem>, SecretError> {
        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        let data = self.read().map_err(SecretError::Store)?;
        if !data.collections.iter().any(|item| item.name == collection) {
            return Err(SecretError::CollectionNotFound(collection.to_string()));
        }
        let mut items: Vec<SecretItem> = data
            .items
            .into_iter()
            .filter(|item| item.collection == collection)
            .collect();
        items.sort_by(|left, right| left.key.cmp(&right.key));
        Ok(items)
    }

    /// 删除条目（留墓碑），返回删除推送需要的信息。
    pub fn delete_item(
        &self,
        collection: &str,
        key: &str,
        now: i64,
    ) -> Result<SecretDeletion, SecretError> {
        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        let mut data = self.read().map_err(SecretError::Store)?;
        let subscribers = data
            .collections
            .iter()
            .find(|item| item.name == collection)
            .map(|item| item.subscribers.clone())
            .ok_or_else(|| SecretError::CollectionNotFound(collection.to_string()))?;
        let Some(index) = data
            .items
            .iter()
            .position(|item| item.collection == collection && item.key == key)
        else {
            return Err(SecretError::ItemNotFound {
                collection: collection.to_string(),
                key: key.to_string(),
            });
        };
        let revision = current_revision(&data, collection, key) + 1;
        data.items.remove(index);
        data.tombstones
            .retain(|tombstone| !(tombstone.collection == collection && tombstone.key == key));
        data.tombstones.push(SecretTombstone {
            collection: collection.to_string(),
            key: key.to_string(),
            revision,
            updated_at: now,
        });
        data.outbox
            .retain(|task| !(task.collection == collection && task.key == key));
        for subscriber in &subscribers {
            data.outbox.push(OutboxTask {
                collection: collection.to_string(),
                key: key.to_string(),
                revision,
                subscriber: subscriber.clone(),
                kind: DeliveryKind::Delete,
                attempts: 0,
                next_attempt_at: now + DELIVERY_INITIAL_DELAY_SECONDS,
                last_error: None,
                created_at: now,
            });
        }
        data.revision += 1;
        self.write(&data).map_err(SecretError::Store)?;
        Ok(SecretDeletion {
            collection: collection.to_string(),
            key: key.to_string(),
            revision,
            subscribers,
        })
    }

    /// 记录一次发布推送结果：同步更新条目投递状态 + outbox 任务。
    ///
    /// - 成功：删除对应 outbox 任务；
    /// - 失败：任务 `attempts + 1`，按退避排下一次；尚未有任务时补建一条（手动重推失败也算）。
    pub fn mark_delivery(
        &self,
        collection: &str,
        key: &str,
        revision: u64,
        subscriber: &str,
        result: Result<(), String>,
        now: i64,
    ) -> Result<(), SecretError> {
        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        let mut data = self.read().map_err(SecretError::Store)?;
        if let Some(item) = data.items.iter_mut().find(|item| {
            item.collection == collection && item.key == key && item.revision == revision
        }) {
            let state = match &result {
                Ok(()) => DeliveryState {
                    delivered: true,
                    last_error: None,
                    updated_at: now,
                },
                Err(error) => DeliveryState {
                    delivered: false,
                    last_error: Some(error.clone()),
                    updated_at: now,
                },
            };
            item.deliveries.insert(subscriber.to_string(), state);
        }
        apply_delivery_result(
            &mut data.outbox,
            DeliveryTarget {
                collection,
                key,
                revision,
                subscriber,
                kind: DeliveryKind::Put,
            },
            result,
            now,
        );
        data.revision += 1;
        self.write(&data).map_err(SecretError::Store)?;
        Ok(())
    }

    /// 记录一次删除推送结果：只维护 outbox 任务（墓碑不挂条目状态）。
    pub fn mark_delete_delivery(
        &self,
        collection: &str,
        key: &str,
        revision: u64,
        subscriber: &str,
        result: Result<(), String>,
        now: i64,
    ) -> Result<(), SecretError> {
        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        let mut data = self.read().map_err(SecretError::Store)?;
        apply_delivery_result(
            &mut data.outbox,
            DeliveryTarget {
                collection,
                key,
                revision,
                subscriber,
                kind: DeliveryKind::Delete,
            },
            result,
            now,
        );
        data.revision += 1;
        self.write(&data).map_err(SecretError::Store)?;
        Ok(())
    }

    /// 到点的待投递任务（按预定时间升序）。
    pub fn due_deliveries(&self, now: i64) -> Result<Vec<OutboxTask>, SecretError> {
        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        let data = self.read().map_err(SecretError::Store)?;
        let mut tasks: Vec<OutboxTask> = data
            .outbox
            .into_iter()
            .filter(|task| task.next_attempt_at <= now)
            .collect();
        tasks.sort_by_key(|task| task.next_attempt_at);
        Ok(tasks)
    }

    /// 丢弃一条过期的 outbox 任务（条目被更新的 revision 取代 / 已被删除）。
    pub fn discard_delivery(
        &self,
        collection: &str,
        key: &str,
        revision: u64,
        subscriber: &str,
        kind: DeliveryKind,
    ) -> Result<(), SecretError> {
        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        let mut data = self.read().map_err(SecretError::Store)?;
        let before = data.outbox.len();
        data.outbox.retain(|task| {
            !(task.collection == collection
                && task.key == key
                && task.revision == revision
                && task.subscriber == subscriber
                && task.kind == kind)
        });
        if data.outbox.len() != before {
            data.revision += 1;
            self.write(&data).map_err(SecretError::Store)?;
        }
        Ok(())
    }

    /// 当前 outbox 快照（测试 / 排障用）。
    pub fn outbox(&self) -> Result<Vec<OutboxTask>, SecretError> {
        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        Ok(self.read().map_err(SecretError::Store)?.outbox)
    }

    fn read(&self) -> Result<FileData, String> {
        match fs::read_to_string(&self.path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|err| format!("parse secret store {}: {err}", self.path.display())),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(FileData::default()),
            Err(err) => Err(format!("read secret store {}: {err}", self.path.display())),
        }
    }

    fn write(&self, data: &FileData) -> Result<(), String> {
        let text = serde_json::to_string_pretty(data)
            .map_err(|err| format!("serialize secret store: {err}"))?;
        let tmp = self.path.with_extension("tmp");
        fs::write(&tmp, text).map_err(|err| format!("write {}: {err}", tmp.display()))?;
        set_private_perms(&tmp).map_err(|err| format!("chmod {}: {err}", tmp.display()))?;
        fs::rename(&tmp, &self.path)
            .map_err(|err| format!("rename {} -> {}: {err}", tmp.display(), self.path.display()))
    }
}

fn normalize_display_name(value: Option<&str>) -> Result<Option<String>, SecretError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_SCHEMA_DISPLAY_NAME_CHARS {
        return Err(SecretError::BadRequest(format!(
            "display_name exceeds {MAX_SCHEMA_DISPLAY_NAME_CHARS} characters"
        )));
    }
    Ok(Some(trimmed.to_string()))
}

fn active_key<'a>(keys: &'a [SubscriberKey], peer: &str) -> Option<&'a SubscriberKey> {
    keys.iter()
        .filter(|key| key.peer == peer)
        // 最新的在最后（`created_at` 相同时取后面登记的）。
        .max_by(|left, right| {
            left.created_at
                .cmp(&right.created_at)
                .then_with(|| left.kid.cmp(&right.kid))
        })
}

fn current_revision(data: &FileData, collection: &str, key: &str) -> u64 {
    let item_rev = data
        .items
        .iter()
        .find(|item| item.collection == collection && item.key == key)
        .map(|item| item.revision)
        .unwrap_or(0);
    let tomb_rev = data
        .tombstones
        .iter()
        .find(|tombstone| tombstone.collection == collection && tombstone.key == key)
        .map(|tombstone| tombstone.revision)
        .unwrap_or(0);
    item_rev.max(tomb_rev)
}

struct DeliveryTarget<'a> {
    collection: &'a str,
    key: &'a str,
    revision: u64,
    subscriber: &'a str,
    kind: DeliveryKind,
}

fn apply_delivery_result(
    outbox: &mut Vec<OutboxTask>,
    target: DeliveryTarget<'_>,
    result: Result<(), String>,
    now: i64,
) {
    let DeliveryTarget {
        collection,
        key,
        revision,
        subscriber,
        kind,
    } = target;
    let matches = |task: &OutboxTask| {
        task.collection == collection
            && task.key == key
            && task.revision == revision
            && task.subscriber == subscriber
            && task.kind == kind
    };
    match result {
        Ok(()) => {
            outbox.retain(|task| !matches(task));
        }
        Err(error) => {
            if let Some(task) = outbox.iter_mut().find(|task| matches(task)) {
                task.attempts += 1;
                task.last_error = Some(error);
                task.next_attempt_at = now + delivery_backoff_seconds(task.attempts);
            } else {
                let attempts = 1;
                outbox.push(OutboxTask {
                    collection: collection.to_string(),
                    key: key.to_string(),
                    revision,
                    subscriber: subscriber.to_string(),
                    kind,
                    attempts,
                    next_attempt_at: now + delivery_backoff_seconds(attempts),
                    last_error: Some(error),
                    created_at: now,
                });
            }
        }
    }
}

#[cfg(unix)]
fn set_private_perms(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_private_perms(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

pub(crate) fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    getrandom::fill(&mut buffer).expect("OS entropy");
    encode_hex(&buffer)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn decode_hex_exact(text: &str, length: usize) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() != length * 2 {
        return None;
    }
    let mut out = Vec::with_capacity(length);
    for pair in bytes.chunks(2) {
        let hi = hex_value(pair[0])?;
        let lo = hex_value(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// 当前 unix 时间戳（秒）。给没有外部时钟注入的调用点用。
pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wist_auth::envelope::SecretKey;

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new() -> Self {
            let mut bytes = [0u8; 8];
            getrandom::fill(&mut bytes).expect("entropy");
            let name: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            let path = std::env::temp_dir().join(format!("wist-cred-secrets-{name}"));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn store() -> (TempDirGuard, SecretStore) {
        let dir = TempDirGuard::new();
        let store = SecretStore::open(dir.path.join("secrets.json")).expect("open");
        (dir, store)
    }

    fn subscriber(store: &SecretStore, peer: &str) -> SecretKey {
        let key = SecretKey::generate().expect("key");
        store
            .register_key(peer, &encode_hex(&key.public_key()), 1)
            .expect("register key");
        key
    }

    #[test]
    fn put_encrypts_for_all_subscribers_and_round_trips() {
        let (_dir, store) = store();
        let alice = subscriber(&store, "center-a");
        let bob = subscriber(&store, "center-b");
        store
            .upsert_collection("gateways", &["center-a".into(), "center-b".into()], 1)
            .unwrap();
        let item = store
            .put_item("gateways", "X4", b"wmg_abc", "alice", 2)
            .unwrap();
        assert_eq!(item.revision, 1);
        let aad = envelope::secret_aad("gateways", "X4", &item.cek_id);
        assert_eq!(
            envelope::decrypt(
                &item.envelope,
                &aad,
                &envelope::key_id(&alice.public_key()),
                &alice,
            )
            .unwrap(),
            b"wmg_abc"
        );
        assert_eq!(
            envelope::decrypt(
                &item.envelope,
                &aad,
                &envelope::key_id(&bob.public_key()),
                &bob,
            )
            .unwrap(),
            b"wmg_abc"
        );
    }

    #[test]
    fn missing_subscriber_key_is_rejected() {
        let (_dir, store) = store();
        subscriber(&store, "center-a");
        store
            .upsert_collection("gateways", &["center-a".into(), "center-b".into()], 1)
            .unwrap();
        assert!(store.is_subscribed("center-b").unwrap());
        assert!(!store.is_subscribed("center-z").unwrap());
        let err = store
            .put_item("gateways", "X4", b"x", "alice", 2)
            .unwrap_err();
        assert_eq!(err.code(), "subscriber_key_missing");
    }

    #[test]
    fn revisions_increase_and_delete_leaves_tombstone() {
        let (_dir, store) = store();
        subscriber(&store, "center-a");
        store
            .upsert_collection("gateways", &["center-a".into()], 1)
            .unwrap();
        let first = store.put_item("gateways", "X4", b"v1", "alice", 2).unwrap();
        let second = store.put_item("gateways", "X4", b"v2", "alice", 3).unwrap();
        assert_eq!(first.revision, 1);
        assert_eq!(second.revision, 2);

        let deleted = store.delete_item("gateways", "X4", 4).unwrap();
        assert_eq!(deleted.revision, 3);
        assert!(store.get_item("gateways", "X4").unwrap().is_none());

        let recreated = store.put_item("gateways", "X4", b"v3", "alice", 5).unwrap();
        assert_eq!(recreated.revision, 4);
    }

    #[test]
    fn subscribers_are_locked_after_collection_creation() {
        let (_dir, store) = store();
        subscriber(&store, "center-a");
        subscriber(&store, "center-b");
        store
            .upsert_collection("gateways", &["center-a".into()], 1)
            .unwrap();
        // 同一份订阅者列表重复保存：幂等。
        let same = store
            .upsert_collection("gateways", &["center-a".into()], 2)
            .unwrap();
        assert_eq!(same.subscribers, vec!["center-a".to_string()]);
        // 变更订阅者：拒绝。
        let err = store
            .upsert_collection("gateways", &["center-a".into(), "center-b".into()], 3)
            .unwrap_err();
        assert_eq!(err.code(), "secret_collection_subscribers_locked");
        assert_eq!(err.status(), 409);
    }

    #[test]
    fn collection_requires_at_least_one_subscriber() {
        let (_dir, store) = store();
        let err = store.upsert_collection("gateways", &[], 1).unwrap_err();
        assert_eq!(err.code(), "secret_bad_request");
        assert!(err.to_string().contains("at least one subscriber"));
    }

    #[test]
    fn outbox_retries_with_backoff_and_clears_on_success() {
        let (_dir, store) = store();
        subscriber(&store, "center-a");
        store
            .upsert_collection("gateways", &["center-a".into()], 1)
            .unwrap();
        store
            .put_item("gateways", "X4", b"v1", "alice", 100)
            .unwrap();

        let tasks = store.outbox().unwrap();
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].kind, DeliveryKind::Put);
        assert_eq!(tasks[0].revision, 1);
        assert_eq!(tasks[0].attempts, 0);
        assert_eq!(
            tasks[0].next_attempt_at,
            100 + DELIVERY_INITIAL_DELAY_SECONDS
        );

        // 未到时间不投。
        assert!(store.due_deliveries(114).unwrap().is_empty());
        assert_eq!(store.due_deliveries(115).unwrap().len(), 1);

        // 第一次失败 → attempts=1，5s 后再试。
        store
            .mark_delivery("gateways", "X4", 1, "center-a", Err("offline".into()), 120)
            .unwrap();
        let tasks = store.outbox().unwrap();
        assert_eq!(tasks[0].attempts, 1);
        assert_eq!(tasks[0].next_attempt_at, 125);
        assert_eq!(tasks[0].last_error.as_deref(), Some("offline"));

        // 第二次失败 → attempts=2，15s 后再试。
        store
            .mark_delivery("gateways", "X4", 1, "center-a", Err("offline".into()), 125)
            .unwrap();
        let tasks = store.outbox().unwrap();
        assert_eq!(tasks[0].attempts, 2);
        assert_eq!(tasks[0].next_attempt_at, 140);

        // 成功 → 任务删除，条目投递状态变 delivered。
        store
            .mark_delivery("gateways", "X4", 1, "center-a", Ok(()), 140)
            .unwrap();
        assert!(store.outbox().unwrap().is_empty());
        let item = store.get_item("gateways", "X4").unwrap().unwrap();
        assert!(item.deliveries["center-a"].delivered);
    }

    #[test]
    fn newer_revision_or_delete_supersedes_old_outbox_tasks() {
        let (_dir, store) = store();
        subscriber(&store, "center-a");
        store
            .upsert_collection("gateways", &["center-a".into()], 1)
            .unwrap();
        store
            .put_item("gateways", "X4", b"v1", "alice", 100)
            .unwrap();
        store
            .put_item("gateways", "X4", b"v2", "alice", 110)
            .unwrap();

        let tasks = store.outbox().unwrap();
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].revision, 2);
        assert_eq!(tasks[0].kind, DeliveryKind::Put);

        let deletion = store.delete_item("gateways", "X4", 120).unwrap();
        assert_eq!(deletion.revision, 3);
        let tasks = store.outbox().unwrap();
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].kind, DeliveryKind::Delete);
        assert_eq!(tasks[0].revision, 3);

        store
            .mark_delete_delivery("gateways", "X4", 3, "center-a", Err("offline".into()), 121)
            .unwrap();
        let tasks = store.outbox().unwrap();
        assert_eq!(tasks[0].attempts, 1);
        store
            .mark_delete_delivery("gateways", "X4", 3, "center-a", Ok(()), 126)
            .unwrap();
        assert!(store.outbox().unwrap().is_empty());
    }

    #[test]
    fn collection_with_items_cannot_be_deleted() {
        let (_dir, store) = store();
        subscriber(&store, "center-a");
        store
            .upsert_collection("gateways", &["center-a".into()], 1)
            .unwrap();
        store.put_item("gateways", "X4", b"v1", "alice", 2).unwrap();
        let err = store.delete_collection("gateways").unwrap_err();
        assert_eq!(err.code(), "secret_collection_not_empty");
    }

    fn schema_snapshot(peer: &str, revision: &str, items: &[&str]) -> SecretSchemaSnapshot {
        SecretSchemaSnapshot {
            peer: peer.to_string(),
            revision: revision.to_string(),
            fetched_at: 100,
            version: SECRET_SCHEMA_VERSION,
            generated_at: 90,
            collections: vec![SecretSchemaCollection {
                key: "gateway-maintenance".to_string(),
                display_name: Some("网关维护码".to_string()),
                items: items.iter().map(|item| item.to_string()).collect(),
            }],
        }
    }

    #[test]
    fn schema_snapshot_does_not_create_collections_items_or_outbox() {
        let (_dir, store) = store();
        subscriber(&store, "wist-center");
        let outcome = store
            .apply_schema(schema_snapshot(
                "wist-center",
                "rev-1",
                &["gw-001", "gw-002"],
            ))
            .unwrap();
        assert!(outcome.changed);
        assert_eq!(outcome.collections, 1);

        // 定义表只是期望状态：不自动建集合、不写空条目、不进 outbox。
        assert!(store.list_collections().unwrap().is_empty());
        assert_eq!(
            store.list_items("gateway-maintenance").unwrap_err().code(),
            "secret_collection_not_found"
        );
        assert!(store.outbox().unwrap().is_empty());
        let schemas = store.list_schemas().unwrap();
        assert_eq!(schemas.len(), 1);
        assert_eq!(schemas[0].peer, "wist-center");
        assert_eq!(schemas[0].collections[0].items, vec!["gw-001", "gw-002"]);

        // 同一份快照重复拉取：幂等，不变。
        let again = store
            .apply_schema(schema_snapshot(
                "wist-center",
                "rev-1",
                &["gw-001", "gw-002"],
            ))
            .unwrap();
        assert!(!again.changed);
    }

    #[test]
    fn applying_schema_updates_existing_collection_display_name_only() {
        let (_dir, store) = store();
        subscriber(&store, "wist-center");
        store
            .upsert_collection_named(
                "gateway-maintenance",
                Some("旧名字"),
                &["wist-center".into()],
                1,
            )
            .unwrap();
        let outcome = store
            .apply_schema(schema_snapshot("wist-center", "rev-1", &["gw-001"]))
            .unwrap();
        assert!(outcome.changed);
        let collection = store
            .get_collection("gateway-maintenance")
            .unwrap()
            .unwrap();
        assert_eq!(collection.display_name.as_deref(), Some("网关维护码"));
        assert_eq!(collection.subscribers, vec!["wist-center".to_string()]);
    }

    #[test]
    fn invalid_schema_is_rejected_without_mutating_store() {
        let (_dir, store) = store();
        let mut bad = schema_snapshot("wist-center", "rev-1", &["bad key"]);
        let err = store.apply_schema(bad.clone()).unwrap_err();
        assert_eq!(err.code(), "secret_bad_request");
        assert!(store.list_schemas().unwrap().is_empty());

        bad = schema_snapshot("wist-center", "rev-1", &["gw-001"]);
        bad.version = 99;
        assert!(store.apply_schema(bad).is_err());
        assert!(store.list_schemas().unwrap().is_empty());
    }

    #[test]
    fn schema_dedupes_items_and_keeps_existing_items_and_subscribers() {
        let (_dir, store) = store();
        subscriber(&store, "wist-center");
        store
            .upsert_collection("gateway-maintenance", &["wist-center".into()], 1)
            .unwrap();
        let first = store
            .put_item("gateway-maintenance", "gw-001", b"v1", "alice", 2)
            .unwrap();
        let mut snapshot = schema_snapshot("wist-center", "rev-1", &["gw-001"]);
        snapshot.collections[0].items = vec![
            "gw-001".to_string(),
            "gw-002".to_string(),
            "gw-002".to_string(),
        ];
        snapshot.collections[0].display_name = Some("  新展示名  ".to_string());
        let outcome = store.apply_schema(snapshot).unwrap();
        assert!(outcome.changed);

        let schemas = store.list_schemas().unwrap();
        assert_eq!(
            schemas[0].collections[0].items,
            vec!["gw-001", "gw-002"],
            "entries in schema are deduped"
        );
        assert_eq!(
            schemas[0].collections[0].display_name.as_deref(),
            Some("新展示名")
        );
        let collection = store
            .get_collection("gateway-maintenance")
            .unwrap()
            .unwrap();
        assert_eq!(collection.subscribers, vec!["wist-center".to_string()]);
        assert_eq!(collection.display_name.as_deref(), Some("新展示名"));
        let item = store
            .get_item("gateway-maintenance", "gw-001")
            .unwrap()
            .unwrap();
        assert_eq!(item.revision, first.revision);
        assert_eq!(item.updated_by, "alice");
    }

    #[test]
    fn schema_rejects_duplicate_collections_and_invalid_metadata() {
        let (_dir, store) = store();
        let mut snapshot = schema_snapshot("wist-center", "rev-1", &[]);
        snapshot.collections.push(snapshot.collections[0].clone());
        let error = store.apply_schema(snapshot).unwrap_err();
        assert!(error.to_string().contains("duplicate collection"));

        let mut snapshot = schema_snapshot("wist-center", "rev-1", &[]);
        snapshot.collections[0].display_name = Some("x".repeat(129));
        let error = store.apply_schema(snapshot).unwrap_err();
        assert!(error.to_string().contains("display_name"));

        let mut snapshot = schema_snapshot("wist-center", "", &[]);
        assert!(store.apply_schema(snapshot.clone()).is_err());
        snapshot.revision = "rev-1".to_string();
        snapshot.peer = "  ".to_string();
        assert!(store.apply_schema(snapshot).is_err());
        assert!(store.list_schemas().unwrap().is_empty());
    }

    #[test]
    fn schemas_from_multiple_declaring_peers_are_kept_side_by_side() {
        let (_dir, store) = store();
        store
            .apply_schema(schema_snapshot("wist-center", "rev-1", &["gw-001"]))
            .unwrap();
        let mut other = schema_snapshot("wist-hub", "rev-2", &["gw-002"]);
        other.collections[0].key = "other-collection".to_string();
        other.collections[0].display_name = Some("其它集合".to_string());
        store.apply_schema(other).unwrap();
        let schemas = store.list_schemas().unwrap();
        assert_eq!(schemas.len(), 2);
        assert_eq!(schemas[0].peer, "wist-center");
        assert_eq!(schemas[1].peer, "wist-hub");
    }

    #[test]
    fn tombstone_revision_distinguishes_deleted_from_never_filled() {
        let (_dir, store) = store();
        subscriber(&store, "wist-center");
        store
            .upsert_collection("gateways", &["wist-center".into()], 1)
            .unwrap();
        assert_eq!(
            store.tombstone_revision("gateways", "gw-001").unwrap(),
            None
        );
        store
            .put_item("gateways", "gw-001", b"v1", "alice", 2)
            .unwrap();
        let deletion = store.delete_item("gateways", "gw-001", 3).unwrap();
        assert_eq!(
            store.tombstone_revision("gateways", "gw-001").unwrap(),
            Some(deletion.revision)
        );
    }
}
