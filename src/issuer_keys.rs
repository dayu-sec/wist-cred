//! issuer keyset：root 签名的签发钥集合（credential / trust-bundle 用途分离）。
//!
//! 目录结构（`[issue].signing_dir`）：
//!   `issuer-keys.json`  公钥集合 + 签名（根钥签，0600）
//!   `keys/<kid>.key`    动态生成的凭据私钥（PKCS#8 DER，0600）
//!
//! 旧 `[issue].signing_key` 作为 `legacy-1`（Ed25519 credential）加入 keyset。

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wist_auth::signing::{SignatureAlgorithm, VerifierKey, encode_hex, generate_signing_key};
use wist_auth::trust_bundle::{
    IssuerKeySet, IssuerPublicKey, IssuerRootKey, KeyPurpose, KeyStatus, SignatureEntry,
    sign_keyset, verify_keyset,
};

use crate::config::{IssueConfig, SigningKey};
use crate::trust::BundleSigningKey;

#[derive(Debug)]
pub enum KeyError {
    Invalid(String),
    NotFound,
    Conflict(String),
    Store(String),
}

impl KeyError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Invalid(_) => "issuer_key_invalid",
            Self::NotFound => "issuer_key_not_found",
            Self::Conflict(_) => "issuer_key_conflict",
            Self::Store(_) => "issuer_keys_store_unavailable",
        }
    }

    pub fn status(&self) -> u16 {
        match self {
            Self::Invalid(_) => 400,
            Self::NotFound => 404,
            Self::Conflict(_) => 409,
            Self::Store(_) => 503,
        }
    }
}

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(message) | Self::Conflict(message) => write!(f, "{message}"),
            Self::NotFound => write!(f, "issuer key not found"),
            Self::Store(message) => write!(f, "issuer keys store error: {message}"),
        }
    }
}

impl std::error::Error for KeyError {}

/// trust-bundle 签名钥的公开描述（用于加入初始 keyset）。
#[derive(Debug, Clone)]
pub struct TrustKeyInfo {
    pub kid: String,
    pub alg: SignatureAlgorithm,
    pub public_key: String,
}

pub struct IssuerKeyService {
    dir: PathBuf,
    keyset_path: PathBuf,
    keys_dir: PathBuf,
    root_state_path: PathBuf,
    root_keys_dir: PathBuf,
    root_rotations_path: PathBuf,
    root_rotations: Mutex<Vec<RootRotationRecord>>,
    roots: RwLock<Vec<RootKey>>,
    pending_new_kid: Mutex<Option<String>>,
    /// 「收缩到新 root」时实际移除的旧 root kid（final 阶段完成但 peer 尚未确认时保留，
    /// 供续跑完成时写进轮转记录）。
    pending_removed_roots: Mutex<Vec<String>>,
    last_rotated_at: Mutex<Option<i64>>,
    root_rotation_error: Mutex<Option<String>>,
    /// 是否有一次手动/定时轮换（或加 root）正在跑（异步任务的可观察状态）。
    rotation_running: AtomicBool,
    rotation_lock: Mutex<()>,
    pub(crate) rotation_gate: tokio::sync::Mutex<()>,
    rotate_days: u64,
    trust_key: Option<TrustKeyInfo>,
    private_keys: Mutex<BTreeMap<String, Arc<SigningKey>>>,
    state: Mutex<IssuerKeySet>,
    signer_slot: Arc<RwLock<Option<Arc<SigningKey>>>>,
    bundle_signer_slot: Arc<RwLock<Option<Arc<BundleSigningKey>>>>,
}

#[derive(Clone)]
struct RootKey {
    signing: SigningKey,
    path: PathBuf,
}

/// 「轮换进行中」标记的 RAII 释放器：后台任务结束（含 panic）后自动清掉标记。
pub struct RotationRunningGuard {
    service: Arc<IssuerKeyService>,
}

impl Drop for RotationRunningGuard {
    fn drop(&mut self) {
        self.service
            .rotation_running
            .store(false, Ordering::Release);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RootStateFile {
    roots: Vec<RootStateEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_new_kid: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending_removed_roots: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_rotated_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RootStateEntry {
    kid: String,
    alg: String,
    path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct RootRotation {
    pub kid: String,
    pub public_line: String,
    pub generation: u64,
    pub roots: Vec<String>,
    pub pending_new_kid: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RootRotationResult {
    pub kid: String,
    pub generation: u64,
    pub roots: Vec<String>,
    pub removed_roots: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootRotationRecord {
    /// Unix 秒。
    pub at: i64,
    /// `completed` / `failed`。
    pub status: String,
    /// `manual` / `scheduled`。
    pub trigger: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    pub kid: String,
    pub generation: u64,
    #[serde(default)]
    pub active_roots: Vec<String>,
    #[serde(default)]
    pub removed_roots: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

const MAX_ROOT_ROTATION_RECORDS: usize = 100;

impl IssuerKeyService {
    /// 配置了 `signing_dir` + 至少一把 root 私钥时启用；否则返回 `None`（兼容旧部署）。
    pub fn open(
        issue: &IssueConfig,
        trust_key: Option<TrustKeyInfo>,
        signer_slot: Arc<RwLock<Option<Arc<SigningKey>>>>,
        bundle_signer_slot: Arc<RwLock<Option<Arc<BundleSigningKey>>>>,
    ) -> anyhow::Result<Option<Arc<Self>>> {
        let Some(dir) = &issue.signing_dir else {
            return Ok(None);
        };
        let keyset_path = dir.join("issuer-keys.json");
        let keys_dir = dir.join("keys");
        let root_state_path = dir.join("issuer-roots.json");
        let root_keys_dir = dir.join("roots");
        let root_rotations_path = dir.join("root-rotations.json");
        let root_rotations = load_root_rotations(&root_rotations_path);
        fs::create_dir_all(&keys_dir)
            .map_err(|err| anyhow::anyhow!("create {}: {err}", keys_dir.display()))?;

        // root 集合以 cred 管理的 `issuer-roots.json` 为准（自动轮换后退旧 root）；
        // 无状态文件时用配置里的 root 初始化。
        let (roots, pending_new_kid, last_rotated_at, pending_removed_roots) =
            if root_state_path.exists() {
                let text = fs::read_to_string(&root_state_path)
                    .map_err(|err| anyhow::anyhow!("read {}: {err}", root_state_path.display()))?;
                let state: RootStateFile = serde_json::from_str(&text)
                    .map_err(|err| anyhow::anyhow!("parse {}: {err}", root_state_path.display()))?;
                if state.roots.is_empty() {
                    anyhow::bail!("{} has no roots", root_state_path.display());
                }
                let mut roots = Vec::with_capacity(state.roots.len());
                for entry in &state.roots {
                    let alg = SignatureAlgorithm::parse(&entry.alg)
                        .map_err(|err| anyhow::anyhow!("root {:?} alg: {err}", entry.kid))?;
                    let signing = SigningKey::load_with_alg(&entry.path, alg, &entry.kid)?;
                    roots.push(RootKey {
                        signing,
                        path: entry.path.clone(),
                    });
                }
                if let Some(pending) = &state.pending_new_kid
                    && !roots.iter().any(|root| root.signing.kid() == pending)
                {
                    anyhow::bail!(
                        "{} pending root {:?} is not in the active root list",
                        root_state_path.display(),
                        pending
                    );
                }
                (
                    roots,
                    state.pending_new_kid,
                    state.last_rotated_at,
                    state.pending_removed_roots,
                )
            } else {
                if issue.issuer_roots.is_empty() {
                    return Ok(None);
                }
                let roots = issue
                    .issuer_roots
                    .iter()
                    .map(|root| {
                        Ok(RootKey {
                            signing: SigningKey::load_with_alg(&root.path, root.alg, &root.kid)?,
                            path: root.path.clone(),
                        })
                    })
                    .collect::<anyhow::Result<Vec<_>>>()?;
                (roots, None, None, Vec::new())
            };
        let root_signers: Vec<SigningKey> = roots.iter().map(|root| root.signing.clone()).collect();
        let root_verifiers: Vec<VerifierKey> = roots
            .iter()
            .map(|root| {
                VerifierKey::new(root.signing.alg(), root.signing.public_bytes().to_vec())
                    .map_err(|err| anyhow::anyhow!("root key: {err}"))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;

        let mut private_keys: BTreeMap<String, Arc<SigningKey>> = BTreeMap::new();
        if let Some(legacy) = &issue.signing_key {
            private_keys.insert(legacy.kid().to_string(), Arc::new(legacy.clone()));
        }

        let keyset = if keyset_path.exists() {
            let text = fs::read_to_string(&keyset_path)
                .map_err(|err| anyhow::anyhow!("read {}: {err}", keyset_path.display()))?;
            let keyset: IssuerKeySet = serde_json::from_str(&text)
                .map_err(|err| anyhow::anyhow!("parse {}: {err}", keyset_path.display()))?;
            if !verify_keyset(&keyset, &root_verifiers) {
                anyhow::bail!(
                    "issuer keyset {} failed root verification (root state/keyset mismatch; if the signing directory was lost or mounted wrong, restore it from backup with `gops sys restore`; do not delete the keyset)",
                    keyset_path.display()
                );
            }
            let mut keyset = keyset;
            // 配置的 root 集合变化（新增/移除）时，用当前全部 root 重签一份 keyset：
            // 新增 → 双签过渡；移除 → 清掉旧 root 的签名。
            if !keyset_signatures_match_roots(&keyset, &root_signers) {
                let mut next = keyset.clone();
                bump_and_sign(&root_signers, &mut next).map_err(|err| anyhow::anyhow!("{err}"))?;
                persist_keyset(&keyset_path, &next)?;
                log::info!(
                    "issuer keyset re-signed for configured roots: path={} generation={} roots={}",
                    keyset_path.display(),
                    next.generation,
                    root_signers.len()
                );
                keyset = next;
            }
            let active_credentials = keyset
                .keys
                .iter()
                .filter(|key| {
                    key.purpose.contains(&KeyPurpose::Credential) && key.status == KeyStatus::Active
                })
                .count();
            if active_credentials > 1 {
                anyhow::bail!(
                    "issuer keyset {} has {active_credentials} active credential keys; expected at most one",
                    keyset_path.display()
                );
            }
            let active_trust_bundles = keyset
                .keys
                .iter()
                .filter(|key| {
                    key.purpose.contains(&KeyPurpose::TrustBundle)
                        && key.status == KeyStatus::Active
                })
                .count();
            if active_trust_bundles > 1 {
                anyhow::bail!(
                    "issuer keyset {} has {active_trust_bundles} active trust-bundle keys; expected at most one",
                    keyset_path.display()
                );
            }
            let mut active_trust_material: Option<Arc<SigningKey>> = None;
            for key in &keyset.keys {
                let is_credential = key.purpose.contains(&KeyPurpose::Credential);
                let is_trust_bundle = key.purpose.contains(&KeyPurpose::TrustBundle);
                if !is_credential && !is_trust_bundle {
                    continue;
                }
                let path = keys_dir.join(format!("{}.key", key.kid));
                if path.is_file() {
                    match SigningKey::load_with_alg(&path, key.alg, &key.kid) {
                        Ok(signing) => {
                            if let Err(error) = ensure_public_matches(key, &signing) {
                                if key.status == KeyStatus::Active {
                                    anyhow::bail!(
                                        "active signing key {} is invalid: {error}",
                                        path.display()
                                    );
                                }
                                log::warn!(
                                    "key {} at {} skipped: {error}",
                                    key.kid,
                                    path.display()
                                );
                            } else {
                                let signing = Arc::new(signing);
                                if is_trust_bundle && key.status == KeyStatus::Active {
                                    active_trust_material = Some(signing.clone());
                                }
                                private_keys.insert(key.kid.clone(), signing);
                            }
                        }
                        Err(err) => {
                            if key.status == KeyStatus::Active {
                                anyhow::bail!(
                                    "active signing key {} is unreadable: {err}",
                                    path.display()
                                );
                            }
                            log::warn!(
                                "key {} at {} is unreadable: {err}",
                                key.kid,
                                path.display()
                            );
                        }
                    }
                } else if is_credential && key.kid == "legacy-1" && issue.signing_key.is_some() {
                    // 旧钥仍在 [issue].signing_key；校验它与 keyset 里登记的公钥一致。
                    if let Some(legacy) = &issue.signing_key
                        && let Err(error) = ensure_public_matches(key, legacy)
                    {
                        private_keys.remove("legacy-1");
                        if key.status == KeyStatus::Active {
                            anyhow::bail!(
                                "active legacy signing key does not match keyset {}: {error}",
                                keyset_path.display()
                            );
                        }
                        log::warn!(
                            "legacy signing key does not match keyset entry {}: {error}",
                            key.kid
                        );
                    }
                } else if is_trust_bundle
                    && trust_key.as_ref().is_some_and(|trust| trust.kid == key.kid)
                {
                    if let Some(trust) = &trust_key
                        && (trust.alg != key.alg
                            || !trust.public_key.eq_ignore_ascii_case(&key.public_key))
                    {
                        if key.status == KeyStatus::Active {
                            anyhow::bail!(
                                "active trust-bundle signing key {} does not match keyset {}: configured key differs",
                                trust.kid,
                                keyset_path.display()
                            );
                        }
                        log::warn!(
                            "trust-bundle signing key does not match keyset entry {}: configured key differs",
                            key.kid
                        );
                    }
                } else if key.status == KeyStatus::Active {
                    anyhow::bail!(
                        "active signing key {} is missing at {}",
                        key.kid,
                        path.display()
                    );
                }
            }
            if let Some(material) = active_trust_material {
                *bundle_signer_slot
                    .write()
                    .unwrap_or_else(|err| err.into_inner()) =
                    Some(Arc::new(BundleSigningKey::from_signing_key(&material)));
            }
            keyset
        } else {
            let now = now_secs();
            let not_before = rfc3339(now);
            let not_after = rfc3339(now + 10 * 365 * 86_400);
            let mut keys = Vec::new();
            if let Some(legacy) = &issue.signing_key {
                keys.push(IssuerPublicKey {
                    kid: legacy.kid().to_string(),
                    alg: legacy.alg(),
                    purpose: vec![KeyPurpose::Credential],
                    public_key: legacy.public_hex(),
                    status: KeyStatus::Active,
                    not_before: not_before.clone(),
                    not_after: not_after.clone(),
                });
            }
            if let Some(trust) = &trust_key {
                keys.push(IssuerPublicKey {
                    kid: trust.kid.clone(),
                    alg: trust.alg,
                    purpose: vec![KeyPurpose::TrustBundle],
                    public_key: trust.public_key.clone(),
                    status: KeyStatus::Active,
                    not_before,
                    not_after,
                });
            }
            let mut keyset = IssuerKeySet {
                generation: 1,
                keys,
                roots: Vec::new(),
                signatures: Vec::new(),
            };
            sync_keyset_roots(&mut keyset, &root_signers);
            sign_and_attach(&root_signers, &mut keyset)?;
            persist_keyset(&keyset_path, &keyset)?;
            log::info!(
                "issuer keyset initialized: path={} generation={} keys={}",
                keyset_path.display(),
                keyset.generation,
                keyset.keys.len()
            );
            keyset
        };

        // 选择当前 active credential 私钥作为实际签名钥。
        if let Some(active) = keyset.keys.iter().find(|key| {
            key.purpose.contains(&KeyPurpose::Credential) && key.status == KeyStatus::Active
        }) && let Some(signing) = private_keys.get(&active.kid)
        {
            *signer_slot.write().unwrap_or_else(|err| err.into_inner()) =
                Some(Arc::new((**signing).clone()));
        }

        Ok(Some(Arc::new(Self {
            dir: dir.clone(),
            keyset_path,
            keys_dir,
            root_state_path,
            root_keys_dir,
            root_rotations_path,
            root_rotations: Mutex::new(root_rotations),
            roots: RwLock::new(roots),
            pending_new_kid: Mutex::new(pending_new_kid),
            pending_removed_roots: Mutex::new(pending_removed_roots),
            last_rotated_at: Mutex::new(last_rotated_at),
            root_rotation_error: Mutex::new(None),
            rotation_running: AtomicBool::new(false),
            rotation_lock: Mutex::new(()),
            rotation_gate: tokio::sync::Mutex::new(()),
            rotate_days: issue.issuer_root_rotate_days,
            trust_key,
            private_keys: Mutex::new(private_keys),
            state: Mutex::new(keyset),
            signer_slot,
            bundle_signer_slot,
        })))
    }

    pub fn keyset(&self) -> IssuerKeySet {
        self.state
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    pub fn generation(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .generation
    }

    pub fn view(&self) -> Value {
        let keyset = self.keyset();
        let mut value = serde_json::to_value(&keyset).unwrap_or_else(|_| json!({}));
        if let Some(object) = value.as_object_mut() {
            let lines = self.root_public_lines();
            object.insert("root_public_key".to_string(), json!(lines.join("\n")));
            object.insert("root_public_keys".to_string(), json!(lines));
            let pending = self
                .pending_new_kid
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .clone();
            object.insert("root_rotation_pending".to_string(), json!(pending));
            object.insert(
                "root_rotation_phase".to_string(),
                json!(self.root_rotation_phase()),
            );
            object.insert(
                "root_rotation_interval_days".to_string(),
                json!(self.rotate_days),
            );
            let last_rotated = self.last_root_rotated_at();
            object.insert("last_root_rotated_at".to_string(), json!(last_rotated));
            let next_at = if self.rotate_days == 0 {
                None
            } else {
                last_rotated.map(|last| last + (self.rotate_days as i64) * 86_400)
            };
            object.insert("next_root_rotation_at".to_string(), json!(next_at));
            object.insert(
                "root_rotation_last_error".to_string(),
                json!(self.root_rotation_last_error()),
            );
            object.insert(
                "root_rotation_running".to_string(),
                json!(self.rotation_running()),
            );
            object.insert("root_kids".to_string(), json!(self.root_kids()));
            object.insert(
                "root_rotations".to_string(),
                json!(self.root_rotation_records()),
            );
        }
        value
    }

    pub fn rotation_running(&self) -> bool {
        self.rotation_running.load(Ordering::Acquire)
    }

    /// 占用「轮换进行中」标记；已有轮换在跑时返回 None。
    pub fn try_start_rotation(self: &Arc<Self>) -> Option<RotationRunningGuard> {
        self.rotation_running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        Some(RotationRunningGuard {
            service: Arc::clone(self),
        })
    }

    pub fn root_kids(&self) -> Vec<String> {
        self.roots
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .iter()
            .map(|root| root.signing.kid().to_string())
            .collect()
    }

    /// 轮转历史（新的在前）。
    pub fn root_rotation_records(&self) -> Vec<RootRotationRecord> {
        let mut records = self
            .root_rotations
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        records.reverse();
        records
    }

    fn append_root_rotation_record(&self, record: RootRotationRecord) {
        let mut records = self
            .root_rotations
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        // 定时任务每 tick 都会重试同一失败；连续相同失败只记一条，避免刷屏。
        if record.status == "failed"
            && let Some(last) = records.last()
            && last.status == record.status
            && last.kid == record.kid
            && last.active_roots == record.active_roots
            && last.error == record.error
        {
            return;
        }
        records.push(record);
        if records.len() > MAX_ROOT_ROTATION_RECORDS {
            let overflow = records.len() - MAX_ROOT_ROTATION_RECORDS;
            records.drain(0..overflow);
        }
        let text = match serde_json::to_string_pretty(&*records) {
            Ok(text) => text,
            Err(err) => {
                log::warn!("serialize issuer root rotation records failed: {err}");
                return;
            }
        };
        if let Err(err) = write_atomic(&self.root_rotations_path, text.as_bytes(), 0o600) {
            log::warn!(
                "persist issuer root rotation records {} failed: {err}",
                self.root_rotations_path.display()
            );
        }
    }

    pub fn record_root_rotation_completed(
        &self,
        kid: &str,
        generation: u64,
        removed_roots: Vec<String>,
        trigger: &str,
        operator: Option<&str>,
    ) {
        self.append_root_rotation_record(RootRotationRecord {
            at: now_secs(),
            status: "completed".to_string(),
            trigger: trigger.to_string(),
            operator: operator.map(str::to_string),
            kid: kid.to_string(),
            generation,
            active_roots: self.root_kids(),
            removed_roots,
            error: None,
        });
    }

    pub fn record_root_rotation_failed(
        &self,
        kid: &str,
        generation: u64,
        trigger: &str,
        operator: Option<&str>,
        error: &str,
    ) {
        self.append_root_rotation_record(RootRotationRecord {
            at: now_secs(),
            status: "failed".to_string(),
            trigger: trigger.to_string(),
            operator: operator.map(str::to_string),
            kid: kid.to_string(),
            generation,
            active_roots: self.root_kids(),
            removed_roots: Vec::new(),
            error: Some(error.to_string()),
        });
    }

    pub fn root_public_lines(&self) -> Vec<String> {
        self.roots
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .iter()
            .map(|root| root.signing.public_line())
            .collect()
    }

    /// 所有 root 公钥行（多把时换行分隔，可直接写 `issuer-root.pub`）。
    pub fn root_public_line(&self) -> String {
        self.root_public_lines().join("\n")
    }

    fn root_signers(&self) -> Vec<SigningKey> {
        self.roots
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .iter()
            .map(|root| root.signing.clone())
            .collect()
    }

    fn persist_root_state(
        &self,
        roots: &[RootKey],
        pending_new_kid: Option<&str>,
        last_rotated_at: Option<i64>,
    ) -> Result<(), KeyError> {
        let state = RootStateFile {
            roots: roots
                .iter()
                .map(|root| RootStateEntry {
                    kid: root.signing.kid().to_string(),
                    alg: root.signing.alg().as_str().to_string(),
                    path: root.path.clone(),
                })
                .collect(),
            pending_new_kid: pending_new_kid.map(str::to_string),
            pending_removed_roots: self
                .pending_removed_roots
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .clone(),
            last_rotated_at,
        };
        let text = serde_json::to_string_pretty(&state)
            .map_err(|err| KeyError::Store(format!("serialize issuer root state: {err}")))?;
        write_atomic(&self.root_state_path, text.as_bytes(), 0o600)
    }

    pub fn pending_root_rotation(&self) -> Option<String> {
        self.pending_new_kid
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    fn pending_removed_roots(&self) -> Vec<String> {
        self.pending_removed_roots
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    fn set_pending_removed_roots(&self, roots: Vec<String>) {
        *self
            .pending_removed_roots
            .lock()
            .unwrap_or_else(|err| err.into_inner()) = roots;
    }

    pub fn root_rotation_phase(&self) -> &'static str {
        if self.pending_root_rotation().is_none() {
            return "idle";
        }
        let root_count = self
            .roots
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .len();
        if root_count > 1 {
            "preparing"
        } else {
            "finalizing"
        }
    }

    pub fn last_root_rotated_at(&self) -> Option<i64> {
        *self
            .last_rotated_at
            .lock()
            .unwrap_or_else(|err| err.into_inner())
    }

    pub fn root_rotation_interval_days(&self) -> u64 {
        self.rotate_days
    }

    /// 定时轮换是否到期：有 pending 时总是续跑；否则按上次轮换时间 + 周期判断。
    pub fn root_rotation_due(&self, now: i64) -> bool {
        if self.rotate_days == 0 {
            return false;
        }
        if self.pending_root_rotation().is_some() {
            return true;
        }
        match self.last_root_rotated_at() {
            Some(last) => {
                now.saturating_sub(last) >= (self.rotate_days as i64).saturating_mul(86_400)
            }
            None => false,
        }
    }

    pub fn root_rotation_last_error(&self) -> Option<String> {
        self.root_rotation_error
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    /// 记录/清除轮换错误；返回是否发生变化（便于后台任务只在变化时打日志）。
    pub fn set_root_rotation_error(&self, error: Option<String>) -> bool {
        let mut slot = self
            .root_rotation_error
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if *slot == error {
            return false;
        }
        *slot = error;
        true
    }

    /// 首次启动/无基线时记录轮换计时起点（不触发轮换）。
    pub fn set_root_rotation_baseline(&self, now: i64) -> Result<(), KeyError> {
        let _rotation = self
            .rotation_lock
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if self.last_root_rotated_at().is_some() {
            return Ok(());
        }
        let roots = self
            .roots
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        let pending = self.pending_root_rotation();
        self.persist_root_state(&roots, pending.as_deref(), Some(now))?;
        *self
            .last_rotated_at
            .lock()
            .unwrap_or_else(|err| err.into_inner()) = Some(now);
        Ok(())
    }

    /// 开始（或恢复）root 轮换：生成新 root（或复用已 pending 的）并将 keyset 双签，
    /// 同时在 keyset 里携带新的 root 集合供验证方自动采纳。
    pub fn ensure_root_rotation(
        &self,
        requested_kid: Option<&str>,
    ) -> Result<RootRotation, KeyError> {
        let _rotation = self
            .rotation_lock
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if let Some(pending) = self.pending_root_rotation() {
            let roots = self
                .roots
                .read()
                .unwrap_or_else(|err| err.into_inner())
                .clone();
            let Some(root) = roots.iter().find(|root| root.signing.kid() == pending) else {
                return Err(KeyError::Store(format!(
                    "pending issuer root {pending:?} is missing from the active root set"
                )));
            };
            return Ok(RootRotation {
                kid: pending.clone(),
                public_line: root.signing.public_line(),
                generation: self.generation(),
                roots: roots
                    .iter()
                    .map(|root| root.signing.public_line())
                    .collect(),
                pending_new_kid: Some(pending),
            });
        }
        let current_roots = self
            .roots
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        let kid = match requested_kid.map(str::trim).filter(|kid| !kid.is_empty()) {
            Some(kid) => {
                validate_kid(kid)?;
                if current_roots.iter().any(|root| root.signing.kid() == kid) {
                    return Err(KeyError::Conflict(format!(
                        "issuer root {kid:?} already exists"
                    )));
                }
                kid.to_string()
            }
            None => {
                let base = format!("root-{}", now_secs());
                let mut candidate = base.clone();
                let mut suffix = 2u32;
                while current_roots
                    .iter()
                    .any(|root| root.signing.kid() == candidate)
                    || self.root_keys_dir.join(format!("{candidate}.key")).exists()
                {
                    candidate = format!("{base}-{suffix}");
                    suffix += 1;
                }
                candidate
            }
        };
        let key_path = self.root_keys_dir.join(format!("{kid}.key"));
        if key_path.exists() {
            return Err(KeyError::Conflict(format!(
                "issuer root key file {} already exists",
                key_path.display()
            )));
        }
        let (pkcs8, _public) = generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384)
            .map_err(|err| KeyError::Invalid(format!("generate issuer root: {err}")))?;
        let signing = SigningKey::from_pkcs8_with_alg(
            pkcs8.clone(),
            SignatureAlgorithm::EcdsaP384Sha384,
            &kid,
        )
        .map_err(|err| KeyError::Invalid(format!("{err:#}")))?;
        write_atomic(&key_path, &pkcs8, 0o600)?;
        let mut updated_roots = current_roots.clone();
        updated_roots.push(RootKey {
            signing: signing.clone(),
            path: key_path.clone(),
        });
        let old_pending = self.pending_root_rotation();
        let old_removed = self.pending_removed_roots();
        let last_rotated = self.last_root_rotated_at();
        self.set_pending_removed_roots(Vec::new());
        if let Err(err) = self.persist_root_state(&updated_roots, Some(&kid), last_rotated) {
            self.set_pending_removed_roots(old_removed);
            let _ = fs::remove_file(&key_path);
            return Err(err);
        }
        let new_signers: Vec<SigningKey> = updated_roots
            .iter()
            .map(|root| root.signing.clone())
            .collect();
        let mut state = self.state.lock().unwrap_or_else(|err| err.into_inner());
        let mut next = state.clone();
        if let Err(err) = bump_and_sign(&new_signers, &mut next) {
            self.set_pending_removed_roots(old_removed);
            let _ = self.persist_root_state(&current_roots, old_pending.as_deref(), last_rotated);
            let _ = fs::remove_file(&key_path);
            return Err(err);
        }
        if let Err(err) = persist_keyset(&self.keyset_path, &next) {
            self.set_pending_removed_roots(old_removed);
            let _ = self.persist_root_state(&current_roots, old_pending.as_deref(), last_rotated);
            let _ = fs::remove_file(&key_path);
            return Err(err);
        }
        let generation = next.generation;
        *state = next;
        *self.roots.write().unwrap_or_else(|err| err.into_inner()) = updated_roots.clone();
        *self
            .pending_new_kid
            .lock()
            .unwrap_or_else(|err| err.into_inner()) = Some(kid.clone());
        drop(state);
        log::info!(
            "event=IssuerRootRotationPrepared kid={} generation={} roots={}",
            kid,
            generation,
            updated_roots.len()
        );
        Ok(RootRotation {
            public_line: signing.public_line(),
            kid,
            generation,
            roots: updated_roots
                .iter()
                .map(|root| root.signing.public_line())
                .collect(),
            pending_new_kid: self.pending_root_rotation(),
        })
    }

    /// 切换到只保留新 root（幂等；keyset 重新签名并收缩 `roots` 元数据）。
    pub fn finalize_root_rotation(&self) -> Result<RootRotationResult, KeyError> {
        let _rotation = self
            .rotation_lock
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let pending = self
            .pending_root_rotation()
            .ok_or_else(|| KeyError::Conflict("no pending issuer root rotation".to_string()))?;
        let current_roots = self
            .roots
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        let Some(new_root) = current_roots
            .iter()
            .find(|root| root.signing.kid() == pending)
            .cloned()
        else {
            return Err(KeyError::Store(format!(
                "pending issuer root {pending:?} is missing from the active root set"
            )));
        };
        if current_roots.len() == 1 {
            return Ok(RootRotationResult {
                kid: pending,
                generation: self.generation(),
                roots: self.root_public_lines(),
                removed_roots: self.pending_removed_roots(),
            });
        }
        let kept = vec![new_root];
        let kept_signers = vec![kept[0].signing.clone()];
        let last_rotated = self.last_root_rotated_at();
        let mut removed_roots = Vec::new();
        for root in &current_roots {
            let kid = root.signing.kid().to_string();
            if kid == pending {
                continue;
            }
            removed_roots.push(kid);
        }
        let old_removed = self.pending_removed_roots();
        self.set_pending_removed_roots(removed_roots.clone());
        if let Err(err) = self.persist_root_state(&kept, Some(&pending), last_rotated) {
            self.set_pending_removed_roots(old_removed);
            return Err(err);
        }
        let mut state = self.state.lock().unwrap_or_else(|err| err.into_inner());
        let mut next = state.clone();
        if let Err(err) = bump_and_sign(&kept_signers, &mut next) {
            self.set_pending_removed_roots(old_removed);
            let _ = self.persist_root_state(&current_roots, Some(&pending), last_rotated);
            return Err(err);
        }
        if let Err(err) = persist_keyset(&self.keyset_path, &next) {
            self.set_pending_removed_roots(old_removed);
            let _ = self.persist_root_state(&current_roots, Some(&pending), last_rotated);
            return Err(err);
        }
        let generation = next.generation;
        *state = next;
        *self.roots.write().unwrap_or_else(|err| err.into_inner()) = kept.clone();
        drop(state);
        for root in &current_roots {
            let kid = root.signing.kid().to_string();
            if kid == pending {
                continue;
            }
            if root.path.parent() == Some(self.root_keys_dir.as_path()) && root.path != kept[0].path
            {
                let _ = fs::remove_file(&root.path);
            }
        }
        log::info!(
            "event=IssuerRootRotationFinalized kid={} generation={} removed={:?}",
            pending,
            generation,
            removed_roots
        );
        Ok(RootRotationResult {
            kid: pending,
            generation,
            roots: kept.iter().map(|root| root.signing.public_line()).collect(),
            removed_roots,
        })
    }

    /// 所有 peer 确认最终 keyset 后清除 pending 标记。
    pub fn complete_root_rotation(&self) -> Result<(), KeyError> {
        let _rotation = self
            .rotation_lock
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if self.pending_root_rotation().is_none() {
            return Ok(());
        }
        let roots = self
            .roots
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        let now = now_secs();
        let old_removed = self.pending_removed_roots();
        self.set_pending_removed_roots(Vec::new());
        if let Err(err) = self.persist_root_state(&roots, None, Some(now)) {
            self.set_pending_removed_roots(old_removed);
            return Err(err);
        }
        *self
            .pending_new_kid
            .lock()
            .unwrap_or_else(|err| err.into_inner()) = None;
        *self
            .last_rotated_at
            .lock()
            .unwrap_or_else(|err| err.into_inner()) = Some(now);
        log::info!("event=IssuerRootRotationCompleted roots={}", roots.len());
        Ok(())
    }

    /// 当前 active credential 公钥行（Ed25519 裸 hex / 其它 `alg:hex`）。
    pub fn active_credential_public_line(&self) -> Option<String> {
        let keyset = self.state.lock().unwrap_or_else(|err| err.into_inner());
        keyset
            .keys
            .iter()
            .find(|key| {
                key.purpose.contains(&KeyPurpose::Credential) && key.status == KeyStatus::Active
            })
            .map(|key| line_for(key.alg, &key.public_key))
    }

    /// 生成一把新钥（credential / trust-bundle），落 `status=next`。
    pub fn create_key(
        &self,
        alg: SignatureAlgorithm,
        purpose: KeyPurpose,
        kid: Option<&str>,
        ttl_seconds: Option<u64>,
    ) -> Result<IssuerPublicKey, KeyError> {
        if purpose == KeyPurpose::TrustBundle && alg != SignatureAlgorithm::EcdsaP384Sha384 {
            return Err(KeyError::Invalid(
                "trust-bundle signing keys must use ecdsa-p384-sha384".to_string(),
            ));
        }
        let mut state = self.state.lock().unwrap_or_else(|err| err.into_inner());
        let now = now_secs();
        let kid = match kid.map(str::trim).filter(|kid| !kid.is_empty()) {
            Some(kid) => {
                validate_kid(kid)?;
                kid.to_string()
            }
            None => {
                let prefix = match (purpose, alg) {
                    (KeyPurpose::Credential, SignatureAlgorithm::Ed25519) => "cred-ed25519",
                    (KeyPurpose::Credential, SignatureAlgorithm::EcdsaP384Sha384) => "cred-p384",
                    (KeyPurpose::TrustBundle, SignatureAlgorithm::EcdsaP384Sha384) => {
                        "trust-bundle-p384"
                    }
                    (KeyPurpose::TrustBundle, SignatureAlgorithm::Ed25519) => {
                        "trust-bundle-ed25519"
                    }
                };
                let base = format!("{prefix}-{now}");
                let mut candidate = base.clone();
                let mut suffix = 2u32;
                while state.keys.iter().any(|key| key.kid == candidate) {
                    candidate = format!("{base}-{suffix}");
                    suffix += 1;
                }
                candidate
            }
        };
        if state.keys.iter().any(|key| key.kid == kid) {
            return Err(KeyError::Conflict(format!(
                "issuer key {kid:?} already exists"
            )));
        }
        let (pkcs8, public) =
            generate_signing_key(alg).map_err(|err| KeyError::Invalid(err.to_string()))?;
        let signing = SigningKey::from_pkcs8_with_alg(pkcs8.clone(), alg, &kid)
            .map_err(|err| KeyError::Invalid(format!("{err:#}")))?;
        let path = self.keys_dir.join(format!("{kid}.key"));
        write_atomic(&path, &pkcs8, 0o600).map_err(|err| KeyError::Store(err.to_string()))?;
        let ttl = ttl_seconds.unwrap_or(365 * 86_400).max(60);
        let key = IssuerPublicKey {
            kid: kid.clone(),
            alg,
            purpose: vec![purpose],
            public_key: encode_hex(&public),
            status: KeyStatus::Next,
            not_before: rfc3339(now),
            not_after: rfc3339(now + ttl as i64),
        };
        let mut next = state.clone();
        next.keys.push(key.clone());
        bump_and_sign(&self.root_signers(), &mut next)?;
        if let Err(error) = persist_keyset(&self.keyset_path, &next) {
            let _ = fs::remove_file(&path);
            return Err(error);
        }
        let generation = next.generation;
        *state = next;
        drop(state);
        self.private_keys
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .insert(kid.clone(), Arc::new(signing));
        log::info!(
            "event=IssuerKeyCreated kid={} alg={} purpose={} generation={}",
            kid,
            alg.as_str(),
            purpose.as_str(),
            generation
        );
        Ok(key)
    }

    /// 激活一把钥（credential / trust-bundle）：同用途旧 active → retired，
    /// 新钥 → active；热切换对应的签名钥槽。
    pub fn activate_key(&self, kid: &str) -> Result<IssuerPublicKey, KeyError> {
        let mut state = self.state.lock().unwrap_or_else(|err| err.into_inner());
        let index = state
            .keys
            .iter()
            .position(|key| key.kid == kid)
            .ok_or(KeyError::NotFound)?;
        let purpose = entry_purpose(&state.keys[index]).ok_or_else(|| {
            KeyError::Invalid(format!("issuer key {kid:?} has no supported purpose"))
        })?;
        if state.keys[index].status == KeyStatus::Active {
            return Ok(state.keys[index].clone());
        }
        if state.keys[index].status == KeyStatus::Retired {
            return Err(KeyError::Conflict(format!(
                "issuer key {kid:?} is retired; generate a new key instead"
            )));
        }
        let signing = self
            .private_keys
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .get(kid)
            .cloned()
            .ok_or_else(|| {
                KeyError::Conflict(format!(
                    "private key for issuer key {kid:?} is not available on this node"
                ))
            })?;
        let mut next = state.clone();
        for key in next.keys.iter_mut() {
            if key.kid != kid
                && key.status == KeyStatus::Active
                && entry_purpose(key) == Some(purpose)
            {
                key.status = KeyStatus::Retired;
            }
        }
        next.keys[index].status = KeyStatus::Active;
        bump_and_sign(&self.root_signers(), &mut next)?;
        persist_keyset(&self.keyset_path, &next)?;
        let activated = next.keys[index].clone();
        let generation = next.generation;
        *state = next;
        drop(state);
        match purpose {
            KeyPurpose::Credential => {
                *self
                    .signer_slot
                    .write()
                    .unwrap_or_else(|err| err.into_inner()) = Some(signing);
            }
            KeyPurpose::TrustBundle => {
                *self
                    .bundle_signer_slot
                    .write()
                    .unwrap_or_else(|err| err.into_inner()) =
                    Some(Arc::new(BundleSigningKey::from_signing_key(&signing)));
            }
        }
        log::info!(
            "event=IssuerKeyActivated kid={} purpose={} generation={}",
            kid,
            purpose.as_str(),
            generation
        );
        Ok(activated)
    }

    /// 吊销/退休一把钥（当前 active 不可退休）。
    pub fn retire_key(&self, kid: &str) -> Result<IssuerPublicKey, KeyError> {
        let mut state = self.state.lock().unwrap_or_else(|err| err.into_inner());
        let index = state
            .keys
            .iter()
            .position(|key| key.kid == kid)
            .ok_or(KeyError::NotFound)?;
        if entry_purpose(&state.keys[index]).is_none() {
            return Err(KeyError::Invalid(format!(
                "issuer key {kid:?} has no supported purpose"
            )));
        }
        match state.keys[index].status {
            KeyStatus::Retired => return Ok(state.keys[index].clone()),
            KeyStatus::Active => {
                return Err(KeyError::Conflict(format!(
                    "issuer key {kid:?} is active; activate another key first"
                )));
            }
            KeyStatus::Next => {}
        }
        let mut next = state.clone();
        next.keys[index].status = KeyStatus::Retired;
        bump_and_sign(&self.root_signers(), &mut next)?;
        persist_keyset(&self.keyset_path, &next)?;
        let retired = next.keys[index].clone();
        let generation = next.generation;
        *state = next;
        log::info!(
            "event=IssuerKeyRetired kid={} generation={}",
            kid,
            generation
        );
        Ok(retired)
    }

    /// 取出某把钥的私钥材料（供 trust-bundle 热切换签名钥使用）。
    pub fn key_material(&self, kid: &str) -> Option<Arc<SigningKey>> {
        self.private_keys
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .get(kid)
            .cloned()
    }

    pub fn trust_key(&self) -> Option<&TrustKeyInfo> {
        self.trust_key.as_ref()
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

fn entry_purpose(key: &IssuerPublicKey) -> Option<KeyPurpose> {
    key.purpose
        .iter()
        .copied()
        .find(|purpose| *purpose == KeyPurpose::Credential || *purpose == KeyPurpose::TrustBundle)
}

fn line_for(alg: SignatureAlgorithm, public_key_hex: &str) -> String {
    if alg == SignatureAlgorithm::Ed25519 {
        public_key_hex.to_string()
    } else {
        format!("{}:{public_key_hex}", alg.as_str())
    }
}

fn ensure_public_matches(key: &IssuerPublicKey, signing: &SigningKey) -> Result<(), String> {
    if !signing.public_hex().eq_ignore_ascii_case(&key.public_key) {
        return Err(format!(
            "private key does not match keyset public key for kid {}",
            key.kid
        ));
    }
    Ok(())
}

fn load_root_rotations(path: &Path) -> Vec<RootRotationRecord> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(err) => {
            log::warn!(
                "read issuer root rotations {} failed: {err}",
                path.display()
            );
            return Vec::new();
        }
    };
    match serde_json::from_str::<Vec<RootRotationRecord>>(&text) {
        Ok(records) => records,
        Err(err) => {
            log::warn!(
                "parse issuer root rotations {} failed: {err}",
                path.display()
            );
            Vec::new()
        }
    }
}

fn validate_kid(value: &str) -> Result<(), KeyError> {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return Err(KeyError::Invalid("kid must not be empty".to_string()));
    };
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err(KeyError::Invalid("kid is invalid".to_string()));
    }
    if value.len() > 64
        || !chars.all(|ch| {
            ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '.' | '_' | '-')
        })
    {
        return Err(KeyError::Invalid("kid is invalid".to_string()));
    }
    Ok(())
}

fn keyset_signed_by_root(keyset: &IssuerKeySet, root: &SigningKey) -> bool {
    let Ok(verifier) = VerifierKey::new(root.alg(), root.public_bytes().to_vec()) else {
        return false;
    };
    let payload = wist_auth::trust_bundle::canonical_keyset(keyset);
    keyset.signatures.iter().any(|entry| {
        let message = wist_auth::trust_bundle::signature_message(&payload, entry.alg, &entry.kid);
        wist_auth::signing::verify_message(
            &message,
            &entry.value,
            entry.alg,
            std::slice::from_ref(&verifier),
        )
    })
}

fn keyset_signatures_match_roots(keyset: &IssuerKeySet, roots: &[SigningKey]) -> bool {
    if keyset.signatures.len() != roots.len()
        || !roots.iter().all(|root| keyset_signed_by_root(keyset, root))
    {
        return false;
    }
    let include_roots = roots.len() > 1 || !keyset.roots.is_empty();
    if include_roots {
        let expected: Vec<IssuerRootKey> = roots
            .iter()
            .map(|root| IssuerRootKey {
                kid: root.kid().to_string(),
                alg: root.alg(),
                public_key: root.public_hex(),
            })
            .collect();
        keyset.roots == expected
    } else {
        keyset.roots.is_empty()
    }
}

fn sync_keyset_roots(keyset: &mut IssuerKeySet, roots: &[SigningKey]) {
    if roots.len() > 1 || !keyset.roots.is_empty() {
        keyset.roots = roots
            .iter()
            .map(|root| IssuerRootKey {
                kid: root.kid().to_string(),
                alg: root.alg(),
                public_key: root.public_hex(),
            })
            .collect();
    } else {
        keyset.roots.clear();
    }
}

fn sign_and_attach(roots: &[SigningKey], keyset: &mut IssuerKeySet) -> anyhow::Result<()> {
    for root in roots {
        let value = sign_keyset(keyset, root.alg(), root.kid(), root.pkcs8())
            .map_err(|err| anyhow::anyhow!("sign issuer keyset: {err}"))?;
        keyset.signatures.push(SignatureEntry {
            alg: root.alg(),
            kid: root.kid().to_string(),
            value,
        });
    }
    Ok(())
}

fn bump_and_sign(roots: &[SigningKey], keyset: &mut IssuerKeySet) -> Result<(), KeyError> {
    keyset.generation += 1;
    sync_keyset_roots(keyset, roots);
    keyset.signatures.clear();
    sign_and_attach(roots, keyset).map_err(|err| KeyError::Store(err.to_string()))
}

fn persist_keyset(path: &Path, keyset: &IssuerKeySet) -> Result<(), KeyError> {
    let text = serde_json::to_string_pretty(keyset)
        .map_err(|err| KeyError::Store(format!("serialize issuer keyset: {err}")))?;
    write_atomic(path, text.as_bytes(), 0o600)
}

fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), KeyError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|err| KeyError::Store(format!("mkdir {}: {err}", parent.display())))?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("issuer-state");
    let tmp = parent.join(format!(".{name}.tmp.{}.{nanos}", std::process::id()));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        let mut file = options
            .open(&tmp)
            .map_err(|err| KeyError::Store(format!("create {}: {err}", tmp.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))
                .map_err(|err| KeyError::Store(format!("chmod {}: {err}", tmp.display())))?;
        }
        file.write_all(bytes)
            .map_err(|err| KeyError::Store(format!("write {}: {err}", tmp.display())))?;
        file.sync_all()
            .map_err(|err| KeyError::Store(format!("fsync {}: {err}", tmp.display())))?;
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(KeyError::Store(format!("rename {}: {err}", path.display())));
    }
    Ok(())
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

fn rfc3339(seconds: i64) -> String {
    chrono::DateTime::from_timestamp(seconds, 0)
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_else(|| seconds.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::RwLock;
    use wist_auth::trust_bundle::KeyPurpose;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wist-cred-issuer-keys-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn issue_config(dir: &Path, legacy: Option<SigningKey>) -> IssueConfig {
        let (root_pkcs8, _root_public) =
            generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).expect("root key");
        let root_path = dir.join("issuer-root.key");
        fs::write(&root_path, root_pkcs8).expect("write root key");
        IssueConfig {
            digest: "sha256".to_string(),
            max_ttl_seconds: 2_592_000,
            break_glass_max_ttl_seconds: 7_776_000,
            overlap_seconds: 300,
            signing_key: legacy,
            signing_dir: Some(dir.join("signing")),
            issuer_roots: vec![crate::config::IssuerRootConfig {
                path: root_path,
                alg: SignatureAlgorithm::EcdsaP384Sha384,
                kid: "root-1".to_string(),
            }],
            issuer_root_rotate_days: 0,
        }
    }

    fn trust_info() -> TrustKeyInfo {
        let (_, public) =
            generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).expect("trust key");
        TrustKeyInfo {
            kid: "trust-bundle-1".to_string(),
            alg: SignatureAlgorithm::EcdsaP384Sha384,
            public_key: encode_hex(&public),
        }
    }

    #[test]
    fn initial_keyset_creates_activates_and_persists_credentials_keys() {
        let dir = temp_dir("lifecycle");
        let (legacy_pkcs8, _legacy_public) =
            generate_signing_key(SignatureAlgorithm::Ed25519).expect("legacy key");
        let legacy = SigningKey::from_pkcs8(legacy_pkcs8).expect("legacy signing key");
        let issue = issue_config(&dir, Some(legacy.clone()));
        let trust = trust_info();
        let slot = Arc::new(RwLock::new(Some(Arc::new(legacy.clone()))));
        let service = IssuerKeyService::open(
            &issue,
            Some(trust.clone()),
            slot.clone(),
            Arc::new(RwLock::new(None)),
        )
        .expect("open")
        .expect("keyset enabled");
        let keyset = service.keyset();
        assert_eq!(keyset.generation, 1);
        assert_eq!(keyset.keys.len(), 2);
        assert_eq!(
            service.active_credential_public_line().as_deref(),
            Some(legacy.public_hex().as_str())
        );
        assert!(service.root_public_line().starts_with("ecdsa-p384-sha384:"));
        let root_verifier = VerifierKey::new(
            SignatureAlgorithm::EcdsaP384Sha384,
            service.roots.read().unwrap()[0]
                .signing
                .public_bytes()
                .to_vec(),
        )
        .expect("root verifier");
        assert!(verify_keyset(&keyset, &[root_verifier]));

        // 生成 P-384 credential 钥（status=next）。
        let next = service
            .create_key(
                SignatureAlgorithm::EcdsaP384Sha384,
                KeyPurpose::Credential,
                Some("cred-p384-1"),
                Some(3600),
            )
            .expect("create");
        assert_eq!(next.status, KeyStatus::Next);
        assert!(dir.join("signing/keys/cred-p384-1.key").is_file());
        assert_eq!(service.generation(), 2);

        // 激活：旧 active → retired；新 active；共享槽位切到 P-384。
        let active = service.activate_key("cred-p384-1").expect("activate");
        assert_eq!(active.status, KeyStatus::Active);
        assert_eq!(service.generation(), 3);
        let keyset = service.keyset();
        let legacy_key = keyset
            .keys
            .iter()
            .find(|key| key.kid == "legacy-1")
            .expect("legacy");
        assert_eq!(legacy_key.status, KeyStatus::Retired);
        {
            let guard = slot.read().unwrap();
            let signer = guard.as_ref().expect("signer set");
            assert_eq!(signer.alg(), SignatureAlgorithm::EcdsaP384Sha384);
            assert_eq!(signer.kid(), "cred-p384-1");
        }
        assert!(
            service
                .active_credential_public_line()
                .is_some_and(|line| line.starts_with("ecdsa-p384-sha384:"))
        );

        // 用新钥签一条授权记录并验证。
        let signing = slot.read().unwrap().as_ref().expect("signer").clone();
        let entry = wist_auth::credential::CredentialEntry {
            credential_id: "cred_1".to_string(),
            digest: format!("sha256:{}", "ab".repeat(32)),
            subject: "ci".to_string(),
            roles: vec!["read".to_string()],
            resources: Default::default(),
            audience: "wist-center".to_string(),
            issued_at: 1,
            expires_at: 2,
            revision: 1,
            revoked_at: None,
            signature_algorithm: Some("ecdsa-p384-sha384".to_string()),
            signature: None,
        };
        let signature = signing.sign(&entry).expect("sign p-384");
        let verifier = VerifierKey::new(active.alg, hex_decode(&active.public_key)).expect("key");
        assert!(wist_auth::signing::verify_entry(
            &entry,
            &signature,
            &[verifier]
        ));

        // active 不可退休；next 可退休；already retired 幂等不 bump。
        assert!(matches!(
            service.retire_key("cred-p384-1"),
            Err(KeyError::Conflict(_))
        ));
        let extra = service
            .create_key(
                SignatureAlgorithm::Ed25519,
                KeyPurpose::Credential,
                Some("cred-ed-2"),
                Some(3600),
            )
            .expect("create ed");
        assert_eq!(extra.status, KeyStatus::Next);
        let generation = service.generation();
        let retired = service.retire_key("cred-ed-2").expect("retire next");
        assert_eq!(retired.status, KeyStatus::Retired);
        assert_eq!(service.generation(), generation + 1);
        let _ = service.retire_key("cred-ed-2").expect("idempotent");
        assert_eq!(service.generation(), generation + 1);

        // 重启：从磁盘重新加载 keyset，active 私钥仍能恢复为签名钥。
        let reopened_slot = Arc::new(RwLock::new(None));
        let reopened = IssuerKeyService::open(
            &issue,
            Some(trust.clone()),
            reopened_slot.clone(),
            Arc::new(RwLock::new(None)),
        )
        .expect("reopen")
        .expect("enabled");
        assert_eq!(reopened.generation(), service.generation());
        let guard = reopened_slot.read().unwrap();
        let signer = guard.as_ref().expect("restored signer");
        assert_eq!(signer.kid(), "cred-p384-1");
        assert_eq!(signer.alg(), SignatureAlgorithm::EcdsaP384Sha384);
        assert_eq!(
            reopened
                .keyset()
                .keys
                .iter()
                .filter(|key| key.purpose.contains(&KeyPurpose::Credential)
                    && key.status == KeyStatus::Active)
                .count(),
            1
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn multiple_roots_dual_sign_keyset_and_rotate_without_reset() {
        let dir = temp_dir("multi-root");
        let (root1_priv, root1_pub) =
            generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).expect("root1");
        let (root2_priv, root2_pub) =
            generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).expect("root2");
        let path1 = dir.join("issuer-root.key");
        let path2 = dir.join("issuer-root-2.key");
        fs::write(&path1, &root1_priv).expect("write root1");
        fs::write(&path2, &root2_priv).expect("write root2");
        let make_issue = |paths: &[PathBuf]| IssueConfig {
            digest: "sha256".to_string(),
            max_ttl_seconds: 2_592_000,
            break_glass_max_ttl_seconds: 7_776_000,
            overlap_seconds: 300,
            signing_key: None,
            signing_dir: Some(dir.join("signing")),
            issuer_roots: paths
                .iter()
                .enumerate()
                .map(|(index, path)| crate::config::IssuerRootConfig {
                    path: path.clone(),
                    alg: SignatureAlgorithm::EcdsaP384Sha384,
                    kid: format!("root-{}", index + 1),
                })
                .collect(),
            issuer_root_rotate_days: 0,
        };
        let verifier1 = VerifierKey::ecdsa_p384(root1_pub).expect("v1");
        let verifier2 = VerifierKey::ecdsa_p384(root2_pub).expect("v2");

        // 单 root 初始化。
        let service = IssuerKeyService::open(
            &make_issue(std::slice::from_ref(&path1)),
            None,
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        )
        .expect("open")
        .expect("enabled");
        let keyset = service.keyset();
        assert_eq!(keyset.generation, 1);
        assert_eq!(keyset.signatures.len(), 1);
        assert_eq!(service.root_public_lines().len(), 1);
        assert!(verify_keyset(&keyset, std::slice::from_ref(&verifier1)));
        drop(service);

        // 加第二把 root：重开自动 bump 并双签（无需手动删 keyset）。
        let service = IssuerKeyService::open(
            &make_issue(&[path1.clone(), path2.clone()]),
            None,
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        )
        .expect("open dual")
        .expect("enabled");
        let keyset = service.keyset();
        assert_eq!(keyset.generation, 2);
        assert_eq!(keyset.signatures.len(), 2);
        assert_eq!(service.root_public_lines().len(), 2);
        assert!(verify_keyset(
            &keyset,
            &[verifier1.clone(), verifier2.clone()]
        ));
        assert!(verify_keyset(&keyset, std::slice::from_ref(&verifier1)));
        assert!(verify_keyset(&keyset, std::slice::from_ref(&verifier2)));
        assert_eq!(
            service.view()["root_public_keys"]
                .as_array()
                .expect("root_public_keys")
                .len(),
            2
        );
        drop(service);

        // 去掉旧 root：重开仍能验（dual-signed），并重签为只剩新 root 签名。
        let service = IssuerKeyService::open(
            &make_issue(std::slice::from_ref(&path2)),
            None,
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        )
        .expect("open rotated")
        .expect("enabled");
        let keyset = service.keyset();
        assert_eq!(keyset.generation, 3);
        assert_eq!(keyset.signatures.len(), 1);
        assert!(!verify_keyset(&keyset, std::slice::from_ref(&verifier1)));
        assert!(verify_keyset(&keyset, std::slice::from_ref(&verifier2)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn root_rotation_baseline_view_and_completion_are_persisted() {
        let dir = temp_dir("observe");
        let mut issue = issue_config(&dir, None);
        issue.issuer_root_rotate_days = 30;
        let service = IssuerKeyService::open(
            &issue,
            None,
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        )
        .expect("open")
        .expect("enabled");
        assert_eq!(service.root_rotation_phase(), "idle");
        assert!(service.last_root_rotated_at().is_none());
        assert!(!service.root_rotation_due(1_000_000));
        let view = service.view();
        assert_eq!(view["root_rotation_phase"], "idle");
        assert_eq!(view["root_rotation_interval_days"], 30);
        assert!(view["last_root_rotated_at"].is_null());
        assert!(view["next_root_rotation_at"].is_null());
        assert!(view["root_rotation_last_error"].is_null());

        service
            .set_root_rotation_baseline(1_000_000)
            .expect("baseline");
        assert_eq!(service.last_root_rotated_at(), Some(1_000_000));
        assert!(!service.root_rotation_due(1_000_000 + 30 * 86_400 - 1));
        assert!(service.root_rotation_due(1_000_000 + 30 * 86_400));
        let view = service.view();
        assert_eq!(view["last_root_rotated_at"], 1_000_000);
        assert_eq!(view["next_root_rotation_at"], 1_000_000 + 30 * 86_400);

        // 双签阶段 phase=preparing；重启后基线与 pending 都保留。
        service
            .ensure_root_rotation(Some("root-2"))
            .expect("prepare");
        assert_eq!(service.root_rotation_phase(), "preparing");
        assert!(service.set_root_rotation_error(Some("boom".to_string())));
        assert!(!service.set_root_rotation_error(Some("boom".to_string())));
        assert_eq!(service.view()["root_rotation_last_error"], "boom");
        drop(service);
        let reopened = IssuerKeyService::open(
            &issue,
            None,
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        )
        .expect("reopen")
        .expect("enabled");
        assert_eq!(reopened.last_root_rotated_at(), Some(1_000_000));
        assert_eq!(reopened.root_rotation_phase(), "preparing");
        assert_eq!(reopened.pending_root_rotation().as_deref(), Some("root-2"));

        // 收缩阶段 phase=finalizing；完成后清 pending 并把 last_rotated_at 推进到当前时间。
        reopened.finalize_root_rotation().expect("finalize");
        assert_eq!(reopened.root_rotation_phase(), "finalizing");
        reopened.complete_root_rotation().expect("complete");
        assert_eq!(reopened.root_rotation_phase(), "idle");
        assert!(reopened.pending_root_rotation().is_none());
        let completed_at = reopened.last_root_rotated_at().expect("completed at");
        assert!(completed_at > 1_000_000);
        let view = reopened.view();
        assert_eq!(view["last_root_rotated_at"], completed_at);
        assert_eq!(view["next_root_rotation_at"], completed_at + 30 * 86_400);
        assert!(view["root_rotation_pending"].is_null());
        drop(reopened);
        let done = IssuerKeyService::open(
            &issue,
            None,
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        )
        .expect("reopen done")
        .expect("enabled");
        assert_eq!(done.last_root_rotated_at(), Some(completed_at));
        assert_eq!(done.root_rotation_phase(), "idle");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn root_rotation_rejects_bad_kid_and_resumes_pending_without_new_key() {
        let dir = temp_dir("rotate-guards");
        let issue = issue_config(&dir, None);
        let service = IssuerKeyService::open(
            &issue,
            None,
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        )
        .expect("open")
        .expect("enabled");

        // 路径穿越/非法 kid 拒绝，不生成文件、不改 root 集合。
        for bad in ["../escape", "Root-Upper", "a/b"] {
            let error = service
                .ensure_root_rotation(Some(bad))
                .expect_err("bad kid must be rejected");
            assert_eq!(error.code(), "issuer_key_invalid", "kid={bad:?}");
        }
        assert_eq!(service.root_public_lines().len(), 1);
        assert!(service.pending_root_rotation().is_none());
        // 复用现有 root kid 冲突。
        let error = service
            .ensure_root_rotation(Some("root-1"))
            .expect_err("duplicate root kid must be rejected");
        assert_eq!(error.code(), "issuer_key_conflict");

        // baseline 只在无值时写入，后续不覆盖。
        service.set_root_rotation_baseline(1_000).expect("baseline");
        service
            .set_root_rotation_baseline(2_000)
            .expect("baseline again");
        assert_eq!(service.last_root_rotated_at(), Some(1_000));

        // pending 期间再次 ensure（即使请求不同 kid）只续跑，不重复生成 root。
        let prepared = service
            .ensure_root_rotation(Some("root-2"))
            .expect("prepare");
        assert_eq!(prepared.kid, "root-2");
        let resumed = service
            .ensure_root_rotation(Some("root-3"))
            .expect("resume");
        assert_eq!(resumed.kid, "root-2");
        assert!(!dir.join("signing/roots/root-3.key").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn finalize_removes_managed_old_root_but_keeps_bootstrap_file() {
        let dir = temp_dir("rotate-cleanup");
        let issue = issue_config(&dir, None);
        let service = IssuerKeyService::open(
            &issue,
            None,
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        )
        .expect("open")
        .expect("enabled");

        service
            .ensure_root_rotation(Some("root-2"))
            .expect("prepare 2");
        service.finalize_root_rotation().expect("finalize 2");
        service.complete_root_rotation().expect("complete 2");
        let managed2 = dir.join("signing/roots/root-2.key");
        assert!(managed2.is_file(), "new managed root key should exist");

        service
            .ensure_root_rotation(Some("root-3"))
            .expect("prepare 3");
        service.finalize_root_rotation().expect("finalize 3");
        service.complete_root_rotation().expect("complete 3");
        let managed3 = dir.join("signing/roots/root-3.key");
        assert!(managed3.is_file());
        assert!(
            !managed2.exists(),
            "previous managed root key should be deleted"
        );
        // bootstrap root 不在 managed 目录，不自动删除（可人工清理）。
        assert!(dir.join("issuer-root.key").is_file());
        assert_eq!(service.root_public_lines().len(), 1);

        // 重启后只加载 root-3。
        drop(service);
        let reopened = IssuerKeyService::open(
            &issue,
            None,
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        )
        .expect("reopen")
        .expect("enabled");
        assert_eq!(reopened.root_public_lines().len(), 1);
        assert!(reopened.pending_root_rotation().is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_removed_roots_survive_reopen_and_are_reported_on_resume() {
        let dir = temp_dir("rotate-removed-reopen");
        let issue = issue_config(&dir, None);
        let service = IssuerKeyService::open(
            &issue,
            None,
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        )
        .expect("open")
        .expect("enabled");

        service
            .ensure_root_rotation(Some("root-2"))
            .expect("prepare");
        let first = service.finalize_root_rotation().expect("finalize");
        assert_eq!(first.removed_roots, vec!["root-1"]);

        // 模拟 final 阶段等待 peer 确认时进程重启：pending 与已移除的旧 root 都要保留。
        drop(service);
        let reopened = IssuerKeyService::open(
            &issue,
            None,
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        )
        .expect("reopen")
        .expect("enabled");
        assert_eq!(reopened.pending_root_rotation().as_deref(), Some("root-2"));
        let resumed = reopened.finalize_root_rotation().expect("finalize again");
        assert_eq!(resumed.removed_roots, vec!["root-1"]);
        assert_eq!(reopened.root_public_lines().len(), 1);

        reopened.complete_root_rotation().expect("complete");
        assert!(
            reopened.finalize_root_rotation().is_err(),
            "no pending after complete"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_recovers_when_crash_happened_after_shrinking_root_state() {
        let dir = temp_dir("rotate-crash-shrink");
        let issue = issue_config(&dir, None);
        let service = IssuerKeyService::open(
            &issue,
            None,
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        )
        .expect("open")
        .expect("enabled");
        service
            .ensure_root_rotation(Some("root-2"))
            .expect("prepare");

        // 模拟 finalize 只落了 root state（已收缩）就崩溃：keyset 仍是双签 gen2。
        let kept: Vec<RootKey> = service
            .roots
            .read()
            .unwrap()
            .iter()
            .filter(|root| root.signing.kid() == "root-2")
            .cloned()
            .collect();
        assert_eq!(kept.len(), 1);
        service
            .persist_root_state(&kept, Some("root-2"), Some(1_000))
            .expect("simulate partial finalize");
        drop(service);

        let reopened = IssuerKeyService::open(
            &issue,
            None,
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        )
        .expect("recover")
        .expect("enabled");
        assert_eq!(reopened.generation(), 3);
        assert_eq!(reopened.root_public_lines().len(), 1);
        assert_eq!(reopened.root_rotation_phase(), "finalizing");
        assert_eq!(reopened.pending_root_rotation().as_deref(), Some("root-2"));
        let keyset = reopened.keyset();
        assert_eq!(keyset.signatures.len(), 1);
        assert_eq!(keyset.roots.len(), 1);
        reopened.complete_root_rotation().expect("complete");
        assert!(reopened.pending_root_rotation().is_none());
        assert_eq!(reopened.root_rotation_phase(), "idle");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_recovers_when_crash_happened_between_root_state_and_keyset() {
        let dir = temp_dir("rotate-crash-prepare");
        let issue = issue_config(&dir, None);
        let service = IssuerKeyService::open(
            &issue,
            None,
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        )
        .expect("open")
        .expect("enabled");
        assert_eq!(service.generation(), 1);
        drop(service);

        // 模拟 ensure 已落 root state（双 root + pending）但在重签 keyset 前崩溃：
        // 磁盘 keyset 仍是仅 root1 签的 gen1。
        let (root2_pkcs8, root2_public) =
            generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).expect("root2");
        let root2_path = dir.join("signing/roots/root-2.key");
        fs::create_dir_all(root2_path.parent().unwrap()).expect("mkdir roots");
        fs::write(&root2_path, root2_pkcs8).expect("write root2");
        let root1_path = dir.join("issuer-root.key");
        let state = RootStateFile {
            roots: vec![
                RootStateEntry {
                    kid: "root-1".to_string(),
                    alg: "ecdsa-p384-sha384".to_string(),
                    path: root1_path,
                },
                RootStateEntry {
                    kid: "root-2".to_string(),
                    alg: "ecdsa-p384-sha384".to_string(),
                    path: root2_path,
                },
            ],
            pending_new_kid: Some("root-2".to_string()),
            pending_removed_roots: Vec::new(),
            last_rotated_at: None,
        };
        fs::write(
            dir.join("signing/issuer-roots.json"),
            serde_json::to_string_pretty(&state).unwrap(),
        )
        .expect("write state");

        let reopened = IssuerKeyService::open(
            &issue,
            None,
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        )
        .expect("recover")
        .expect("enabled");
        assert_eq!(reopened.generation(), 2);
        assert_eq!(reopened.root_rotation_phase(), "preparing");
        assert_eq!(reopened.pending_root_rotation().as_deref(), Some("root-2"));
        let keyset = reopened.keyset();
        assert_eq!(keyset.signatures.len(), 2);
        assert_eq!(keyset.roots.len(), 2);
        let root2_verifier = VerifierKey::new(SignatureAlgorithm::EcdsaP384Sha384, root2_public)
            .expect("root2 verifier");
        assert!(verify_keyset(
            &keyset,
            std::slice::from_ref(&root2_verifier)
        ));
        reopened.finalize_root_rotation().expect("finalize");
        reopened.complete_root_rotation().expect("complete");
        assert_eq!(reopened.root_rotation_phase(), "idle");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn root_rotation_records_are_deduped_and_persisted() {
        let dir = temp_dir("rotate-records");
        let issue = issue_config(&dir, None);
        let service = IssuerKeyService::open(
            &issue,
            None,
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        )
        .expect("open")
        .expect("enabled");

        service.record_root_rotation_failed("root-2", 2, "scheduled", None, "timeout prepare");
        service.record_root_rotation_failed("root-2", 2, "scheduled", None, "timeout prepare");
        assert_eq!(service.root_rotation_records().len(), 1);
        service.record_root_rotation_failed("root-2", 3, "scheduled", None, "timeout finalize");
        service.record_root_rotation_completed(
            "root-2",
            3,
            vec!["root-1".to_string()],
            "manual",
            Some("admin:test"),
        );
        let records = service.root_rotation_records();
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].status, "completed");
        assert_eq!(records[0].trigger, "manual");
        assert_eq!(records[0].operator.as_deref(), Some("admin:test"));
        assert_eq!(records[0].removed_roots, vec!["root-1".to_string()]);
        assert_eq!(records[0].active_roots, vec!["root-1".to_string()]);
        assert_eq!(records[1].status, "failed");
        assert_eq!(records[1].error.as_deref(), Some("timeout finalize"));
        assert_eq!(records[2].status, "failed");
        let view = service.view();
        assert_eq!(view["root_rotations"].as_array().expect("records").len(), 3);
        assert_eq!(view["root_rotations"][0]["kid"], "root-2");
        assert_eq!(view["root_kids"], json!(["root-1"]));
        drop(service);

        let reopened = IssuerKeyService::open(
            &issue,
            None,
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        )
        .expect("reopen")
        .expect("enabled");
        let records = reopened.root_rotation_records();
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].status, "completed");
        assert_eq!(records[2].error.as_deref(), Some("timeout prepare"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn automatic_root_rotation_dual_signs_finalizes_and_survives_reopen() {
        let dir = temp_dir("auto-root-rotation");
        let issue = issue_config(&dir, None);
        let service = IssuerKeyService::open(
            &issue,
            None,
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        )
        .expect("open")
        .expect("enabled");
        assert_eq!(service.generation(), 1);
        assert_eq!(service.root_public_lines().len(), 1);
        let old_line = service.root_public_lines()[0].clone();
        let old_verifier = wist_auth::signing::parse_verifier_key_line(&old_line).expect("old");
        assert!(service.keyset().roots.is_empty());

        // 第一步：生成新 root，keyset 双签并携带 roots 元数据。
        let prepared = service
            .ensure_root_rotation(Some("root-2"))
            .expect("prepare");
        assert_eq!(prepared.kid, "root-2");
        assert_eq!(service.generation(), 2);
        assert_eq!(service.root_public_lines().len(), 2);
        assert_eq!(service.pending_root_rotation().as_deref(), Some("root-2"));
        let keyset = service.keyset();
        assert_eq!(keyset.roots.len(), 2);
        assert_eq!(keyset.signatures.len(), 2);
        let new_verifier =
            wist_auth::signing::parse_verifier_key_line(&prepared.public_line).expect("new");
        assert!(verify_keyset(&keyset, std::slice::from_ref(&old_verifier)));
        assert!(verify_keyset(&keyset, std::slice::from_ref(&new_verifier)));
        // 幂等：pending 时再次调用不会生成第三把 root。
        let resumed = service.ensure_root_rotation(None).expect("resume");
        assert_eq!(resumed.kid, "root-2");
        assert_eq!(service.generation(), 2);

        // 中途重启：管理状态（roots.json）被加载，仍为双 root + pending。
        drop(service);
        let reopened = IssuerKeyService::open(
            &issue,
            None,
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        )
        .expect("reopen pending")
        .expect("enabled");
        assert_eq!(reopened.generation(), 2);
        assert_eq!(reopened.root_public_lines().len(), 2);
        assert_eq!(reopened.pending_root_rotation().as_deref(), Some("root-2"));

        // 第二步：收缩到只信任新 root。
        let finalized = reopened.finalize_root_rotation().expect("finalize");
        assert_eq!(finalized.kid, "root-2");
        assert_eq!(finalized.removed_roots, vec!["root-1".to_string()]);
        assert_eq!(reopened.generation(), 3);
        assert_eq!(
            reopened.root_public_lines(),
            vec![prepared.public_line.clone()]
        );
        let keyset = reopened.keyset();
        assert_eq!(keyset.roots.len(), 1);
        assert_eq!(keyset.signatures.len(), 1);
        assert!(!verify_keyset(&keyset, std::slice::from_ref(&old_verifier)));
        assert!(verify_keyset(&keyset, std::slice::from_ref(&new_verifier)));
        assert!(reopened.keyset_path.with_extension("json").exists());
        // 第二次 finalize 幂等。
        assert_eq!(reopened.finalize_root_rotation().unwrap().generation, 3);

        reopened.complete_root_rotation().expect("complete");
        assert!(reopened.pending_root_rotation().is_none());
        drop(reopened);

        // 完成后再重启：只加载新 root，keyset 仍可验。
        let done = IssuerKeyService::open(
            &issue,
            None,
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        )
        .expect("reopen done")
        .expect("enabled");
        assert_eq!(done.generation(), 3);
        assert_eq!(done.root_public_lines(), vec![prepared.public_line.clone()]);
        assert!(done.pending_root_rotation().is_none());
        let keyset = done.keyset();
        assert!(verify_keyset(&keyset, std::slice::from_ref(&new_verifier)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn trust_bundle_key_rotation_switches_slot_and_survives_reopen() {
        let dir = temp_dir("trust-rotation");
        let issue = issue_config(&dir, None);
        let trust = trust_info();
        let bundle_slot = Arc::new(RwLock::new(None));
        let service = IssuerKeyService::open(
            &issue,
            Some(trust.clone()),
            Arc::new(RwLock::new(None)),
            bundle_slot.clone(),
        )
        .expect("open")
        .expect("enabled");

        let error = service
            .create_key(
                SignatureAlgorithm::Ed25519,
                KeyPurpose::TrustBundle,
                Some("trust-ed"),
                None,
            )
            .expect_err("trust-bundle keys must be P-384");
        assert_eq!(error.code(), "issuer_key_invalid");

        let next = service
            .create_key(
                SignatureAlgorithm::EcdsaP384Sha384,
                KeyPurpose::TrustBundle,
                Some("trust-bundle-2"),
                Some(3600),
            )
            .expect("create trust key");
        assert_eq!(next.status, KeyStatus::Next);
        assert_eq!(next.purpose, vec![KeyPurpose::TrustBundle]);
        assert!(dir.join("signing/keys/trust-bundle-2.key").is_file());

        let active = service
            .activate_key("trust-bundle-2")
            .expect("activate trust key");
        assert_eq!(active.status, KeyStatus::Active);
        let keyset = service.keyset();
        let old = keyset
            .keys
            .iter()
            .find(|key| key.kid == "trust-bundle-1")
            .expect("old trust key");
        assert_eq!(old.status, KeyStatus::Retired);
        {
            let guard = bundle_slot.read().unwrap();
            let signer = guard.as_ref().expect("bundle signer set");
            assert_eq!(signer.kid(), "trust-bundle-2");
            assert_eq!(signer.alg(), SignatureAlgorithm::EcdsaP384Sha384);
            assert_eq!(signer.public_hex(), active.public_key);
        }

        // 重启：即使配置里仍是旧 trust-bundle-1，也要从 keyset + keys/ 恢复新 active 钥。
        let reopened_slot = Arc::new(RwLock::new(None));
        let _reopened = IssuerKeyService::open(
            &issue,
            Some(trust),
            Arc::new(RwLock::new(None)),
            reopened_slot.clone(),
        )
        .expect("reopen")
        .expect("enabled");
        let guard = reopened_slot.read().unwrap();
        let signer = guard.as_ref().expect("restored bundle signer");
        assert_eq!(signer.kid(), "trust-bundle-2");
        assert_eq!(signer.public_hex(), active.public_key);
    }

    #[test]
    fn default_kids_do_not_collide_within_the_same_second() {
        let dir = temp_dir("default-kid");
        let issue = issue_config(&dir, None);
        let service = IssuerKeyService::open(
            &issue,
            Some(trust_info()),
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        )
        .expect("open")
        .expect("enabled");
        let first = service
            .create_key(
                SignatureAlgorithm::EcdsaP384Sha384,
                KeyPurpose::Credential,
                None,
                Some(3600),
            )
            .expect("first");
        let second = service
            .create_key(
                SignatureAlgorithm::EcdsaP384Sha384,
                KeyPurpose::Credential,
                None,
                Some(3600),
            )
            .expect("second");
        assert_ne!(first.kid, second.kid);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_persist_does_not_mutate_in_memory_keyset() {
        let dir = temp_dir("persist-fail");
        let (legacy_pkcs8, _) =
            generate_signing_key(SignatureAlgorithm::Ed25519).expect("legacy key");
        let legacy = SigningKey::from_pkcs8(legacy_pkcs8).expect("legacy signing key");
        let issue = issue_config(&dir, Some(legacy));
        let service = IssuerKeyService::open(
            &issue,
            Some(trust_info()),
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        )
        .expect("open")
        .expect("enabled");
        let generation = service.generation();
        let keys = service.keyset().keys.len();
        // 把 keyset 文件换成目录，让 rename 失败。
        let keyset_path = dir.join("signing/issuer-keys.json");
        fs::remove_file(&keyset_path).expect("remove keyset");
        fs::create_dir(&keyset_path).expect("create dir in its place");
        let error = service
            .create_key(
                SignatureAlgorithm::EcdsaP384Sha384,
                KeyPurpose::Credential,
                Some("cred-p384-1"),
                None,
            )
            .expect_err("persist must fail");
        assert_eq!(error.code(), "issuer_keys_store_unavailable");
        assert_eq!(
            service.generation(),
            generation,
            "generation must not advance"
        );
        assert_eq!(
            service.keyset().keys.len(),
            keys,
            "key must not be added in memory"
        );
        assert!(
            !dir.join("signing/keys/cred-p384-1.key").exists(),
            "orphan private key should be cleaned up"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_signing_key_mismatch_is_rejected() {
        let dir = temp_dir("legacy-mismatch");
        let (legacy_pkcs8, _) =
            generate_signing_key(SignatureAlgorithm::Ed25519).expect("legacy key");
        let issue = issue_config(
            &dir,
            Some(SigningKey::from_pkcs8(legacy_pkcs8).expect("signing")),
        );
        let trust = trust_info();
        let first = IssuerKeyService::open(
            &issue,
            Some(trust.clone()),
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        )
        .expect("open")
        .expect("enabled");
        drop(first);
        let (other_pkcs8, _) = generate_signing_key(SignatureAlgorithm::Ed25519).expect("other");
        let mut changed = issue.clone();
        changed.signing_key = Some(SigningKey::from_pkcs8(other_pkcs8).expect("other signing"));
        let error = match IssuerKeyService::open(
            &changed,
            Some(trust.clone()),
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        ) {
            Ok(_) => panic!("mismatched legacy key must be rejected"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("does not match keyset"),
            "{error}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_keyset_fails_root_verification_on_open() {
        let dir = temp_dir("tamper");
        let issue = issue_config(&dir, None);
        let slot = Arc::new(RwLock::new(None));
        let service = IssuerKeyService::open(
            &issue,
            Some(trust_info()),
            slot,
            Arc::new(RwLock::new(None)),
        )
        .expect("open")
        .expect("enabled");
        let path = dir.join("signing/issuer-keys.json");
        let mut keyset = service.keyset();
        keyset.generation = 99;
        fs::write(&path, serde_json::to_vec_pretty(&keyset).unwrap()).expect("write tampered");
        let err = match IssuerKeyService::open(
            &issue,
            Some(trust_info()),
            Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(None)),
        ) {
            Ok(_) => panic!("tampered keyset must fail root verification"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("root verification"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    fn hex_decode(text: &str) -> Vec<u8> {
        wist_auth::signing::decode_hex(text).expect("hex")
    }
}
