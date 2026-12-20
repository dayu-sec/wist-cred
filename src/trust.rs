//! 信任锚存储 + trust bundle 生成/签名。
//!
//! 单文件 JSON（tmp+rename、0600）；revision 在任何变更/启用锚到期时单调递增；
//! bundle 用独立的 P-384 trust-bundle 钥签名（未配则返回 `trust_bundle_signing_unavailable`）。

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wist_auth::signing::{SignatureAlgorithm, encode_hex, public_key_from_pkcs8_with_alg};
use wist_auth::trust_bundle::{
    AnchorKind, AnchorSource, BUNDLE_ISSUER, BUNDLE_VERSION, BundleAnchor, BundleError,
    SignatureEntry, TrustBundle, inspect_bundle_pem, sign_bundle, timestamp_expired,
};

use crate::config::BundleKeyConfig;
use crate::issuer_keys::IssuerKeyService;

#[derive(Debug)]
pub enum TrustError {
    NotFound,
    Conflict(String),
    Malformed(String),
    PrivateKeyRejected,
    KindMismatch,
    Store(String),
    SigningUnavailable,
}

impl TrustError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFound => "trust_anchor_not_found",
            Self::Conflict(_) => "trust_anchor_conflict",
            Self::Malformed(message) if message.contains("algorithm") => {
                "trust_anchor_weak_algorithm"
            }
            Self::Malformed(_) => "trust_anchor_invalid_pem",
            Self::PrivateKeyRejected => "trust_anchor_private_key_rejected",
            Self::KindMismatch => "trust_anchor_kind_mismatch",
            Self::Store(_) => "trust_anchor_store_unavailable",
            Self::SigningUnavailable => "trust_bundle_signing_unavailable",
        }
    }

    pub fn status(&self) -> u16 {
        match self {
            Self::NotFound => 404,
            Self::Conflict(_) => 409,
            Self::Store(_) | Self::SigningUnavailable => 503,
            _ => 400,
        }
    }
}

impl std::fmt::Display for TrustError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "trust anchor not found"),
            Self::Conflict(message) => write!(f, "{message}"),
            Self::Malformed(message) => write!(f, "{message}"),
            Self::PrivateKeyRejected => write!(
                f,
                "PEM contains PRIVATE KEY material; only certificate public keys are accepted \
                 (export with `openssl x509 -in server.crt -out pub.pem`)"
            ),
            Self::KindMismatch => write!(
                f,
                "kind does not match certificate basicConstraints \
                 (ca requires CA=true, leaf requires CA=false)"
            ),
            Self::Store(message) => write!(f, "trust anchor store error: {message}"),
            Self::SigningUnavailable => {
                write!(f, "trust bundle signing key is not configured")
            }
        }
    }
}

impl std::error::Error for TrustError {}

impl From<BundleError> for TrustError {
    fn from(error: BundleError) -> Self {
        match error {
            BundleError::PrivateKeyRejected => Self::PrivateKeyRejected,
            BundleError::Malformed(message) => Self::Malformed(message),
            other => Self::Malformed(other.to_string()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustAnchor {
    pub id: String,
    pub kind: AnchorKind,
    pub service: String,
    #[serde(default)]
    pub hosts: Vec<String>,
    pub pem: String,
    pub sha256: String,
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub source: AnchorSource,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
    pub updated_by: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct TrustFile {
    #[serde(default)]
    revision: u64,
    #[serde(default)]
    generated_at: String,
    #[serde(default)]
    anchors: Vec<TrustAnchor>,
    /// 长期方案开关的持久化覆盖；`None` = 用配置默认值。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    include_issuer_keys_in_bundle: Option<bool>,
}

pub struct AnchorInput {
    pub id: String,
    pub kind: AnchorKind,
    pub service: String,
    pub hosts: Vec<String>,
    pub pem: String,
    pub enabled: bool,
}

#[derive(Debug)]
pub struct AnchorMutation {
    pub anchor: TrustAnchor,
    pub revision: u64,
    pub created: bool,
    pub deduplicated: bool,
    pub warnings: Vec<String>,
}

#[derive(Clone)]
pub struct BundleSigningKey {
    alg: SignatureAlgorithm,
    kid: String,
    pkcs8: Vec<u8>,
    public_hex: String,
}

impl std::fmt::Debug for BundleSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BundleSigningKey")
            .field("alg", &self.alg)
            .field("kid", &self.kid)
            .field("public_hex", &self.public_hex)
            .finish()
    }
}

impl BundleSigningKey {
    /// 由 keyset 私钥构造（keyset 已校验过公私钥一致）。
    pub fn from_signing_key(key: &crate::config::SigningKey) -> Self {
        Self {
            alg: key.alg(),
            kid: key.kid().to_string(),
            pkcs8: key.pkcs8().to_vec(),
            public_hex: key.public_hex(),
        }
    }

    pub fn load(config: &BundleKeyConfig) -> anyhow::Result<Self> {
        let raw = fs::read(&config.path).map_err(|err| {
            anyhow::anyhow!(
                "read trust bundle signing key {}: {err}",
                config.path.display()
            )
        })?;
        let der = if raw.starts_with(b"-----BEGIN") {
            decode_pem(&raw)?
        } else {
            raw
        };
        let alg = SignatureAlgorithm::parse(&config.alg)
            .map_err(|err| anyhow::anyhow!("issue.trust_bundle_signing_alg: {err}"))?;
        let public = public_key_from_pkcs8_with_alg(alg, &der)
            .map_err(|err| anyhow::anyhow!("invalid trust bundle signing key: {err}"))?;
        Ok(Self {
            alg,
            kid: config.kid.clone(),
            pkcs8: der,
            public_hex: encode_hex(&public),
        })
    }

    pub fn alg(&self) -> SignatureAlgorithm {
        self.alg
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    pub fn public_hex(&self) -> &str {
        &self.public_hex
    }
}

pub struct TrustService {
    path: PathBuf,
    signing: Arc<RwLock<Option<Arc<BundleSigningKey>>>>,
    expiry_warn_days: u64,
    include_default: bool,
    issuer_keys: Option<Arc<IssuerKeyService>>,
    inner: Mutex<TrustFile>,
}

impl TrustService {
    pub fn open(
        path: PathBuf,
        signing: Option<BundleSigningKey>,
        expiry_warn_days: u64,
    ) -> anyhow::Result<Self> {
        let slot = Arc::new(RwLock::new(signing.map(Arc::new)));
        Self::open_with_signer_slot(path, slot, expiry_warn_days)
    }

    /// 与 `IssuerKeyService` 共享同一个签名钥槽（keyset 激活时热切换）。
    pub fn open_with_signer_slot(
        path: PathBuf,
        signing: Arc<RwLock<Option<Arc<BundleSigningKey>>>>,
        expiry_warn_days: u64,
    ) -> anyhow::Result<Self> {
        Self::open_with_signer_slot_and_settings(path, signing, expiry_warn_days, false, None)
    }

    /// `include_default`：配置里的默认开关；`issuer_keys`：keyset 服务（用于把 root 签名的
    /// 当前 keyset 放进 bundle）。
    pub fn open_with_signer_slot_and_settings(
        path: PathBuf,
        signing: Arc<RwLock<Option<Arc<BundleSigningKey>>>>,
        expiry_warn_days: u64,
        include_default: bool,
        issuer_keys: Option<Arc<IssuerKeyService>>,
    ) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let file = match fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str::<TrustFile>(&text)
                .map_err(|err| anyhow::anyhow!("parse trust anchors {}: {err}", path.display()))?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => TrustFile::default(),
            Err(err) => return Err(err.into()),
        };
        Ok(Self {
            path,
            signing,
            expiry_warn_days,
            include_default,
            issuer_keys,
            inner: Mutex::new(file),
        })
    }

    pub fn include_issuer_keys_in_bundle(&self) -> bool {
        let state = self.lock();
        state
            .include_issuer_keys_in_bundle
            .unwrap_or(self.include_default)
    }

    pub fn issuer_keys_available(&self) -> bool {
        self.issuer_keys.is_some()
    }

    pub fn issuer_keys_generation(&self) -> Option<u64> {
        self.issuer_keys
            .as_ref()
            .map(|service| service.generation())
    }

    /// 灰度开关：是否在 bundle 内嵌 root 签名的 keyset。变更会 bump revision。
    pub fn set_include_issuer_keys_in_bundle(
        &self,
        include: bool,
    ) -> Result<Option<u64>, TrustError> {
        let mut state = self.lock();
        let current = state
            .include_issuer_keys_in_bundle
            .unwrap_or(self.include_default);
        if current == include {
            return Ok(None);
        }
        state.include_issuer_keys_in_bundle = Some(include);
        let revision = bump(&mut state);
        self.persist(&state)?;
        log::info!(
            "event=TrustBundleSettingsChanged include_issuer_keys_in_bundle={} revision={}",
            include,
            revision
        );
        Ok(Some(revision))
    }

    pub fn signer_slot(&self) -> Arc<RwLock<Option<Arc<BundleSigningKey>>>> {
        self.signing.clone()
    }

    fn signer(&self) -> Option<Arc<BundleSigningKey>> {
        self.signing
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    pub fn signing_public_hex(&self) -> Option<String> {
        self.signer().map(|key| key.public_hex().to_string())
    }

    pub fn signing_alg(&self) -> Option<SignatureAlgorithm> {
        self.signer().map(|key| key.alg())
    }

    pub fn signing_kid(&self) -> Option<String> {
        self.signer().map(|key| key.kid().to_string())
    }

    /// 热切换 bundle 签名钥并 bump revision（让消费方重新拉取用新钥签的 bundle）。
    pub fn rotate_signing_key(&self, key: BundleSigningKey) -> Result<u64, TrustError> {
        let kid = key.kid().to_string();
        let alg = key.alg();
        let mut state = self.lock();
        let revision = bump(&mut state);
        self.persist(&state)?;
        *self.signing.write().unwrap_or_else(|err| err.into_inner()) = Some(Arc::new(key));
        log::info!(
            "event=TrustBundleSigningKeyRotated kid={} alg={} revision={}",
            kid,
            alg.as_str(),
            revision
        );
        Ok(revision)
    }

    pub fn list(&self) -> (u64, String, Vec<TrustAnchor>) {
        let state = self.lock();
        (
            state.revision,
            state.generated_at.clone(),
            state.anchors.clone(),
        )
    }

    pub fn get(&self, id: &str) -> Option<TrustAnchor> {
        self.lock()
            .anchors
            .iter()
            .find(|anchor| anchor.id == id)
            .cloned()
    }

    pub fn create(&self, input: AnchorInput, operator: &str) -> Result<AnchorMutation, TrustError> {
        let (mut anchor, _) = self.validate(input, operator, None)?;
        let mut state = self.lock();
        if let Some(existing) = state.anchors.iter().find(|item| item.id == anchor.id) {
            if same_content(existing, &anchor) {
                return Ok(AnchorMutation {
                    anchor: existing.clone(),
                    revision: state.revision,
                    created: false,
                    deduplicated: false,
                    warnings: vec![],
                });
            }
            return Err(TrustError::Conflict(format!(
                "trust anchor {:?} already exists with different content; use PUT /api/v1/trust-anchors/{} to replace it",
                anchor.id, anchor.id
            )));
        }
        if let Some(existing) = state
            .anchors
            .iter()
            .find(|item| item.sha256 == anchor.sha256 && item.service == anchor.service)
        {
            return Ok(AnchorMutation {
                anchor: existing.clone(),
                revision: state.revision,
                created: false,
                deduplicated: true,
                warnings: vec![],
            });
        }
        let now = now_secs();
        anchor.created_at = now;
        anchor.updated_at = now;
        state.anchors.push(anchor.clone());
        let revision = bump(&mut state);
        self.persist(&state)?;
        log::info!(
            "event=TrustAnchorChanged action=create id={} service={} sha256={} operator={} revision={}",
            anchor.id,
            anchor.service,
            anchor.sha256,
            operator,
            revision
        );
        Ok(AnchorMutation {
            anchor,
            revision,
            created: true,
            deduplicated: false,
            warnings: vec![],
        })
    }

    /// 自动候选 / 服务侧上报用：按 id upsert；一律落候选 `enabled=false`（保留
    /// 已有 enabled 也不会因为上报而自动启用）。内容（除 enabled 外）相同不 bump。
    pub fn upsert_candidate(
        &self,
        id: &str,
        mut input: AnchorInput,
        source: AnchorSource,
        operator: &str,
    ) -> Result<AnchorMutation, TrustError> {
        input.id = id.to_string();
        input.enabled = false;
        let mut state = self.lock();
        let existing_index = state.anchors.iter().position(|item| item.id == id);
        let existing = existing_index.map(|index| state.anchors[index].clone());
        if let Some(existing) = &existing
            && existing.source != source
        {
            return Err(TrustError::Conflict(format!(
                "trust anchor {:?} already exists with source {}; refusing to overwrite it as {}",
                id,
                existing.source.as_str(),
                source.as_str()
            )));
        }
        let (mut anchor, _) = self.validate(input, operator, existing.as_ref())?;
        anchor.source = source;
        if let Some(existing) = existing {
            if same_content_except_enabled(&existing, &anchor) {
                return Ok(AnchorMutation {
                    anchor: existing,
                    revision: state.revision,
                    created: false,
                    deduplicated: false,
                    warnings: vec![],
                });
            }
            if let Some(other) = state.anchors.iter().find(|item| {
                item.id != id && item.sha256 == anchor.sha256 && item.service == anchor.service
            }) {
                return Ok(AnchorMutation {
                    anchor: other.clone(),
                    revision: state.revision,
                    created: false,
                    deduplicated: true,
                    warnings: vec![],
                });
            }
            let index = existing_index.expect("existing index");
            anchor.created_at = existing.created_at;
            anchor.updated_at = now_secs();
            state.anchors[index] = anchor.clone();
            let revision = bump(&mut state);
            self.persist(&state)?;
            log::info!(
                "event=TrustAnchorChanged action=candidate-update id={} service={} source={} sha256={} operator={} revision={}",
                anchor.id,
                anchor.service,
                anchor.source.as_str(),
                anchor.sha256,
                operator,
                revision
            );
            return Ok(AnchorMutation {
                anchor,
                revision,
                created: false,
                deduplicated: false,
                warnings: vec![],
            });
        }
        if let Some(other) = state
            .anchors
            .iter()
            .find(|item| item.sha256 == anchor.sha256 && item.service == anchor.service)
        {
            return Ok(AnchorMutation {
                anchor: other.clone(),
                revision: state.revision,
                created: false,
                deduplicated: true,
                warnings: vec![],
            });
        }
        let now = now_secs();
        anchor.created_at = now;
        anchor.updated_at = now;
        state.anchors.push(anchor.clone());
        let revision = bump(&mut state);
        self.persist(&state)?;
        log::info!(
            "event=TrustAnchorChanged action=candidate-create id={} service={} source={} sha256={} operator={} revision={}",
            anchor.id,
            anchor.service,
            anchor.source.as_str(),
            anchor.sha256,
            operator,
            revision
        );
        Ok(AnchorMutation {
            anchor,
            revision,
            created: true,
            deduplicated: false,
            warnings: vec![],
        })
    }

    pub fn replace(
        &self,
        id: &str,
        input: AnchorInput,
        operator_or_reason: &str,
    ) -> Result<AnchorMutation, TrustError> {
        let mut state = self.lock();
        let Some(index) = state.anchors.iter().position(|item| item.id == id) else {
            return Err(TrustError::NotFound);
        };
        let (mut anchor, _) =
            self.validate(input, operator_or_reason, Some(&state.anchors[index]))?;
        anchor.id = id.to_string();
        let existing = &state.anchors[index];
        if same_content(existing, &anchor) {
            return Ok(AnchorMutation {
                anchor: existing.clone(),
                revision: state.revision,
                created: false,
                deduplicated: false,
                warnings: vec![],
            });
        }
        anchor.created_at = existing.created_at;
        anchor.source = existing.source;
        anchor.updated_at = now_secs();
        state.anchors[index] = anchor.clone();
        let revision = bump(&mut state);
        self.persist(&state)?;
        log::info!(
            "event=TrustAnchorChanged action=update id={} service={} sha256={} operator={} revision={}",
            anchor.id,
            anchor.service,
            anchor.sha256,
            operator_or_reason,
            revision
        );
        Ok(AnchorMutation {
            anchor,
            revision,
            created: false,
            deduplicated: false,
            warnings: vec![],
        })
    }

    pub fn set_enabled(
        &self,
        id: &str,
        enabled: bool,
        operator_reason: &str,
    ) -> Result<AnchorMutation, TrustError> {
        let mut state = self.lock();
        let Some(index) = state.anchors.iter().position(|item| item.id == id) else {
            return Err(TrustError::NotFound);
        };
        if state.anchors[index].enabled == enabled {
            return Ok(AnchorMutation {
                anchor: state.anchors[index].clone(),
                revision: state.revision,
                created: false,
                deduplicated: false,
                warnings: warnings_for(&state, &state.anchors[index].service),
            });
        }
        state.anchors[index].enabled = enabled;
        state.anchors[index].updated_at = now_secs();
        state.anchors[index].updated_by = operator_reason.to_string();
        let anchor = state.anchors[index].clone();
        let revision = bump(&mut state);
        self.persist(&state)?;
        log::info!(
            "event=TrustAnchorChanged action={} id={} service={} sha256={} operator={} revision={}",
            if enabled { "enable" } else { "disable" },
            anchor.id,
            anchor.service,
            anchor.sha256,
            operator_reason,
            revision
        );
        Ok(AnchorMutation {
            anchor: anchor.clone(),
            revision,
            created: false,
            deduplicated: false,
            warnings: warnings_for(&state, &anchor.service),
        })
    }

    pub fn delete(&self, id: &str, operator_reason: &str) -> Result<AnchorMutation, TrustError> {
        let mut state = self.lock();
        let Some(index) = state.anchors.iter().position(|item| item.id == id) else {
            return Err(TrustError::NotFound);
        };
        let anchor = state.anchors.remove(index);
        let service = anchor.service.clone();
        let revision = bump(&mut state);
        self.persist(&state)?;
        log::info!(
            "event=TrustAnchorChanged action=delete id={} service={} sha256={} operator={} revision={}",
            anchor.id,
            anchor.service,
            anchor.sha256,
            operator_reason,
            revision
        );
        Ok(AnchorMutation {
            anchor,
            revision,
            created: false,
            deduplicated: false,
            warnings: warnings_for(&state, &service),
        })
    }

    pub fn bundle(
        &self,
        service: Option<&str>,
        now: i64,
    ) -> Result<(TrustBundle, String), TrustError> {
        let signing = self.signer().ok_or(TrustError::SigningUnavailable)?;
        let mut state = self.lock();
        self.expire_locked(&mut state, now)?;
        let mut anchors: Vec<BundleAnchor> = state
            .anchors
            .iter()
            .filter(|anchor| anchor.enabled)
            .filter(|anchor| !timestamp_expired(&anchor.not_after, now))
            .filter(|anchor| service.is_none_or(|service| anchor.service == service))
            .map(|anchor| BundleAnchor {
                id: anchor.id.clone(),
                kind: anchor.kind,
                service: anchor.service.clone(),
                hosts: anchor.hosts.clone(),
                pem: anchor.pem.clone(),
                sha256: anchor.sha256.clone(),
                subject: anchor.subject.clone(),
                issuer: anchor.issuer.clone(),
                not_before: anchor.not_before.clone(),
                not_after: anchor.not_after.clone(),
                source: anchor.source,
            })
            .collect();
        anchors.sort_by(|left, right| left.id.cmp(&right.id));
        let include_keyset = state
            .include_issuer_keys_in_bundle
            .unwrap_or(self.include_default);
        let issuer_keys = if include_keyset {
            self.issuer_keys.as_ref().map(|service| service.keyset())
        } else {
            None
        };
        let mut bundle = TrustBundle {
            bundle_version: BUNDLE_VERSION,
            revision: state.revision,
            generated_at: state.generated_at.clone(),
            issuer: BUNDLE_ISSUER.to_string(),
            anchors,
            issuer_keys,
            signatures: Vec::new(),
        };
        let value = sign_bundle(&bundle, signing.alg, &signing.kid, &signing.pkcs8)
            .map_err(|err| TrustError::Malformed(format!("sign trust bundle: {err}")))?;
        bundle.signatures.push(SignatureEntry {
            alg: signing.alg,
            kid: signing.kid.clone(),
            value,
        });
        let etag = match service {
            Some(service) => format!("\"t{}-{}\"", state.revision, service),
            None => format!("\"t{}\"", state.revision),
        };
        Ok((bundle, etag))
    }

    pub fn warnings_now(&self) -> Vec<String> {
        let state = self.lock();
        warnings_for(&state, "")
    }

    /// 将已过期的启用锚迁移为禁用并 bump 一次（无过期锚时不 bump）。
    /// 供推送任务主动调用，避免所有 peer 都追平 revision 后新到期锚无人触发迁移。
    pub fn expire_anchors(&self, now: i64) -> Result<bool, TrustError> {
        let mut state = self.lock();
        self.expire_locked(&mut state, now)
    }

    fn expire_locked(&self, state: &mut TrustFile, now: i64) -> Result<bool, TrustError> {
        let expired: Vec<String> = state
            .anchors
            .iter()
            .filter(|anchor| anchor.enabled && timestamp_expired(&anchor.not_after, now))
            .map(|anchor| anchor.id.clone())
            .collect();
        if expired.is_empty() {
            return Ok(false);
        }
        // 过期的启用锚迁移为禁用（防止每次 GET/push 都重复 bump），然后移出 bundle。
        for anchor in state.anchors.iter_mut() {
            if anchor.enabled && timestamp_expired(&anchor.not_after, now) {
                anchor.enabled = false;
                anchor.updated_at = now;
            }
        }
        log::warn!(
            "event=TrustAnchorExpired ids={} revision={}",
            expired.join(","),
            state.revision + 1
        );
        bump(state);
        self.persist(state)?;
        Ok(true)
    }

    fn validate(
        &self,
        input: AnchorInput,
        operator: &str,
        existing: Option<&TrustAnchor>,
    ) -> Result<(TrustAnchor, bool), TrustError> {
        validate_id(&input.id, "id")?;
        validate_id(&input.service, "service")?;
        if input.pem.len() > 64 * 1024 {
            return Err(TrustError::Malformed("anchor PEM exceeds 64 KiB".into()));
        }
        let mut hosts = Vec::new();
        if input.hosts.len() > 64 {
            return Err(TrustError::Malformed("too many hosts".into()));
        }
        for host in &input.hosts {
            let host = host.trim().to_ascii_lowercase();
            if host.is_empty()
                || host.contains('*')
                || host.chars().any(char::is_whitespace)
                || host.len() > 253
            {
                return Err(TrustError::Malformed(format!("invalid host {host:?}")));
            }
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
        hosts.sort();
        let (sha256, subject, issuer, not_before, not_after, is_ca) =
            inspect_bundle_pem(&input.pem)?;
        if (input.kind == AnchorKind::Ca) != is_ca {
            return Err(TrustError::KindMismatch);
        }
        if timestamp_expired(&not_after, now_secs()) {
            log::warn!(
                "event=TrustAnchorExpiredOnRegister id={} not_after={}",
                input.id,
                not_after
            );
        }
        if let Some(warn) = expiry_warning(&not_after, self.expiry_warn_days) {
            log::warn!(
                "event=TrustAnchorExpiringSoon id={} not_after={} days={warn}",
                input.id,
                not_after
            );
        }
        let anchor = TrustAnchor {
            id: input.id,
            kind: input.kind,
            service: input.service,
            hosts,
            pem: input.pem.trim().to_string(),
            sha256,
            subject,
            issuer,
            not_before,
            not_after,
            source: existing
                .map(|item| item.source)
                .unwrap_or(AnchorSource::Manual),
            enabled: input.enabled,
            created_at: now_secs(),
            updated_at: now_secs(),
            updated_by: operator.to_string(),
        };
        Ok((anchor, false))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, TrustFile> {
        self.inner.lock().unwrap_or_else(|err| err.into_inner())
    }

    fn persist(&self, state: &TrustFile) -> Result<(), TrustError> {
        let text = serde_json::to_string_pretty(state)
            .map_err(|err| TrustError::Store(format!("serialize: {err}")))?;
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)
            .map_err(|err| TrustError::Store(format!("mkdir {}: {err}", parent.display())))?;
        let tmp = self.path.with_extension("tmp");
        {
            let mut options = fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            let mut file = options
                .open(&tmp)
                .map_err(|err| TrustError::Store(format!("write {}: {err}", tmp.display())))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
            }
            file.write_all(text.as_bytes())
                .map_err(|err| TrustError::Store(format!("write {}: {err}", tmp.display())))?;
            file.sync_all()
                .map_err(|err| TrustError::Store(format!("fsync {}: {err}", tmp.display())))?;
        }
        fs::rename(&tmp, &self.path)
            .map_err(|err| TrustError::Store(format!("rename {}: {err}", self.path.display())))?;
        Ok(())
    }
}

fn bump(state: &mut TrustFile) -> u64 {
    state.revision += 1;
    state.generated_at = now_rfc3339();
    state.revision
}

fn now_rfc3339() -> String {
    chrono::DateTime::from_timestamp(now_secs(), 0)
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_else(|| now_secs().to_string())
}

pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

/// `id` 与 `service` 共用同一套名字规则（见 §6.1）。
pub fn is_valid_name(value: &str) -> bool {
    validate_id(value, "name").is_ok()
}

fn validate_id(value: &str, label: &str) -> Result<(), TrustError> {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return Err(TrustError::Malformed(format!("{label} must not be empty")));
    };
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err(TrustError::Malformed(format!("{label} is invalid")));
    }
    if value.len() > 64
        || !chars.all(|ch| {
            ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '.' | '_' | '-')
        })
    {
        return Err(TrustError::Malformed(format!("{label} is invalid")));
    }
    Ok(())
}

fn same_content(left: &TrustAnchor, right: &TrustAnchor) -> bool {
    left.id == right.id
        && left.kind == right.kind
        && left.service == right.service
        && left.hosts == right.hosts
        && left.sha256 == right.sha256
        && left.enabled == right.enabled
}

fn same_content_except_enabled(left: &TrustAnchor, right: &TrustAnchor) -> bool {
    left.id == right.id
        && left.kind == right.kind
        && left.service == right.service
        && left.hosts == right.hosts
        && left.sha256 == right.sha256
}

fn warnings_for(state: &TrustFile, service: &str) -> Vec<String> {
    let mut warnings = Vec::new();
    if !service.is_empty()
        && !state
            .anchors
            .iter()
            .any(|anchor| anchor.enabled && anchor.service == service)
    {
        warnings.push(format!("service '{service}' now has no enabled anchors"));
    }
    warnings
}

fn expiry_warning(not_after: &str, days: u64) -> Option<i64> {
    let expires = chrono::DateTime::parse_from_rfc3339(not_after)
        .ok()?
        .timestamp();
    let remaining = expires - now_secs();
    let threshold = (days as i64) * 86_400;
    if remaining > 0 && remaining <= threshold {
        Some(remaining / 86_400)
    } else {
        None
    }
}

pub fn anchor_view(anchor: &TrustAnchor, now: i64, include_pem: bool) -> Value {
    let days = chrono::DateTime::parse_from_rfc3339(&anchor.not_after)
        .map(|dt| (dt.timestamp() - now) / 86_400)
        .unwrap_or(0);
    let mut view = json!({
        "id": anchor.id,
        "kind": anchor.kind,
        "service": anchor.service,
        "hosts": anchor.hosts,
        "sha256": anchor.sha256,
        "subject": anchor.subject,
        "issuer": anchor.issuer,
        "not_before": anchor.not_before,
        "not_after": anchor.not_after,
        "expired": timestamp_expired(&anchor.not_after, now),
        "days_until_expiry": days,
        "enabled": anchor.enabled,
        "source": anchor.source,
        "scope": if anchor.hosts.is_empty() { "service-wide" } else { "hosts" },
        "created_at": anchor.created_at,
        "updated_at": anchor.updated_at,
        "updated_by": anchor.updated_by,
    });
    if include_pem && let Some(object) = view.as_object_mut() {
        object.insert("pem".to_string(), json!(anchor.pem));
    }
    view
}

fn decode_pem(raw: &[u8]) -> anyhow::Result<Vec<u8>> {
    let text = String::from_utf8(raw.to_vec())
        .map_err(|err| anyhow::anyhow!("PEM is not UTF-8: {err}"))?;
    let mut base64 = String::new();
    let mut inside = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN") {
            inside = true;
            continue;
        }
        if line.starts_with("-----END") {
            break;
        }
        if inside {
            base64.push_str(line);
        }
    }
    let mut out = Vec::with_capacity(base64.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for ch in base64.chars() {
        let value = match ch {
            'A'..='Z' => ch as u32 - 'A' as u32,
            'a'..='z' => ch as u32 - 'a' as u32 + 26,
            '0'..='9' => ch as u32 - '0' as u32 + 52,
            '+' => 62,
            '/' => 63,
            '=' => continue,
            other => anyhow::bail!("invalid base64 character {other:?}"),
        };
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("wist-cred-trust-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn signing_key(dir: &Path) -> BundleSigningKey {
        let (pkcs8, _public) =
            wist_auth::signing::generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384)
                .expect("key");
        let path = dir.join("trust-bundle.key");
        fs::write(&path, pkcs8).unwrap();
        BundleSigningKey::load(&BundleKeyConfig {
            path,
            alg: "ecdsa-p384-sha384".to_string(),
            kid: "trust-bundle-1".to_string(),
        })
        .expect("load")
    }

    fn ca_pem(cn: &str) -> String {
        let mut params = rcgen::CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().expect("key");
        params.self_signed(&key).expect("self signed").pem()
    }

    fn input(id: &str, pem: String, enabled: bool) -> AnchorInput {
        AnchorInput {
            id: id.to_string(),
            kind: AnchorKind::Ca,
            service: "wist-center".to_string(),
            hosts: vec!["center.internal".to_string()],
            pem,
            enabled,
        }
    }

    #[test]
    fn expired_enabled_anchor_bumps_once_and_is_removed_from_bundle() {
        let dir = temp_dir("expiry");
        let path = dir.join("trust-anchors.json");
        let service = TrustService::open(path, Some(signing_key(&dir)), 30).expect("open");
        let mutation = service
            .create(input("center-ca", ca_pem("Center CA"), true), "tester")
            .expect("create");
        assert_eq!(mutation.revision, 1);
        {
            let mut state = service.lock();
            state.anchors[0].not_after = "2000-01-01T00:00:00Z".to_string();
        }
        let (bundle, _) = service.bundle(None, now_secs()).expect("bundle");
        assert!(bundle.anchors.is_empty());
        assert_eq!(bundle.revision, 2);
        // 过期锚被迁移为禁用：后续 bundle 不再重复 bump。
        let (bundle2, _) = service.bundle(None, now_secs()).expect("bundle");
        assert_eq!(bundle2.revision, 2);
        assert!(!service.get("center-ca").expect("anchor").enabled);
        // 持久化也带上了 revision 2。
        let text = fs::read_to_string(&service.path).expect("read store");
        let stored: TrustFile = serde_json::from_str(&text).expect("parse store");
        assert_eq!(stored.revision, 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn delete_last_enabled_anchor_warns_and_upsert_refuses_foreign_source() {
        let dir = temp_dir("delete-warn");
        let service =
            TrustService::open(dir.join("trust-anchors.json"), Some(signing_key(&dir)), 30)
                .expect("open");
        let created = service
            .create(input("manual-ca", ca_pem("Manual CA"), true), "admin")
            .expect("create");
        assert!(created.warnings.is_empty());
        let deleted = service.delete("manual-ca", "admin").expect("delete");
        assert!(
            deleted
                .warnings
                .iter()
                .any(|warning| warning.contains("wist-center")),
            "deleting the last enabled anchor must warn: {:?}",
            deleted.warnings
        );

        service
            .create(input("manual-ca-2", ca_pem("Manual CA 2"), true), "admin")
            .expect("create");
        let error = service
            .upsert_candidate(
                "manual-ca-2",
                input("manual-ca-2", ca_pem("Peer CA"), true),
                AnchorSource::Peer,
                "peer:wist-center",
            )
            .expect_err("must refuse to overwrite a manual anchor");
        assert!(matches!(error, TrustError::Conflict(_)));
        assert_eq!(
            service.get("manual-ca-2").expect("anchor").source,
            AnchorSource::Manual
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn candidate_upsert_keeps_existing_enabled_state_and_idempotence() {
        let dir = temp_dir("candidate");
        let service =
            TrustService::open(dir.join("trust-anchors.json"), Some(signing_key(&dir)), 30)
                .expect("open");
        let pem = ca_pem("Center CA");
        let created = service
            .upsert_candidate(
                "peer-center",
                input("peer-center", pem.clone(), true),
                AnchorSource::Peer,
                "peer:wist-center",
            )
            .expect("create candidate");
        assert!(created.created);
        assert!(!created.anchor.enabled, "candidates always start disabled");
        assert_eq!(created.anchor.source, AnchorSource::Peer);
        let same = service
            .upsert_candidate(
                "peer-center",
                input("peer-center", pem.clone(), false),
                AnchorSource::Peer,
                "peer:wist-center",
            )
            .expect("idempotent");
        assert_eq!(same.revision, created.revision);
        assert!(!same.created);
        // 管理员启用后，同内容重报不会把它关掉、也不 bump。
        let enabled = service
            .set_enabled("peer-center", true, "admin")
            .expect("enable");
        let again = service
            .upsert_candidate(
                "peer-center",
                input("peer-center", pem, false),
                AnchorSource::Peer,
                "peer:wist-center",
            )
            .expect("re-report");
        assert_eq!(again.revision, enabled.revision);
        assert!(again.anchor.enabled);
        let _ = fs::remove_dir_all(&dir);
    }
}
