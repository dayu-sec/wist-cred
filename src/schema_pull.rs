//! 主动从认证系统拉取安全资源**集合定义表**（cred → peer 的内部 mTLS 接口）。
//!
//! 方向与 `trust_pull` 相同：cred 是发起方，peer 在已有的内部 listener 上暴露
//! `GET /api/v1/internal/secret-schema`（只接受 cred 的 CA-I 客户端证书）。
//!
//! 触发源：
//! - 启动后首轮；
//! - 心跳里 peer `/healthz` 的 `secret_schema_revision` 变化或 peer 恢复上线；
//! - 周期对账（`[secret_schema] pull_interval_seconds`，默认 300s，0 = 关闭自动）；
//! - 手动 API（`POST /api/v1/peers/{name}/secret-schema/pull`）。
//!
//! 定义表只是**期望状态**：拉取后只保存快照，不自动建集合、不写空条目、不删已有密钥。

use std::time::Duration;

use serde::Deserialize;

use crate::peers::{PeerRegistry, origin_of};
use crate::push::{PushError, Pusher};
use crate::secrets::{
    SECRET_SCHEMA_VERSION, SecretSchemaCollection, SecretSchemaSnapshot, SecretStore, now_secs,
};

const RETRY_BASE_SECS: i64 = 30;
const RETRY_MAX_SECS: i64 = 600;

#[derive(Debug, Clone)]
pub struct PullOutcome {
    pub collections: usize,
    pub changed: bool,
    pub revision: String,
    pub pending: usize,
}

#[derive(Debug, Clone)]
pub enum PullError {
    NoEndpoint,
    Forbidden(String),
    Unsupported(String),
    InvalidResponse(String),
    Failed(String),
}

impl std::fmt::Display for PullError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoEndpoint => write!(f, "peer has no registered endpoint"),
            Self::Forbidden(detail)
            | Self::Unsupported(detail)
            | Self::InvalidResponse(detail)
            | Self::Failed(detail) => {
                write!(f, "{detail}")
            }
        }
    }
}

impl std::error::Error for PullError {}

fn default_schema_version() -> u32 {
    SECRET_SCHEMA_VERSION
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PullResponse {
    revision: String,
    schema: SchemaBody,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SchemaBody {
    #[serde(default = "default_schema_version")]
    version: u32,
    #[serde(default)]
    generated_at: i64,
    #[serde(default)]
    collections: Vec<SchemaCollectionBody>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SchemaCollectionBody {
    key: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    items: Vec<String>,
}

/// 拉一次某个 peer 的定义表。手动 API 与后台 loop 共用。
pub async fn pull_peer(
    pusher: &Pusher,
    peers: &PeerRegistry,
    secrets: &SecretStore,
    name: &str,
    allowed_peers: &[String],
    trigger: &str,
) -> Result<PullOutcome, PullError> {
    let Some(peer) = peers.get(name) else {
        return Err(PullError::Failed(format!("unknown auth system {name:?}")));
    };
    if !allowed_peers.iter().any(|allowed| allowed == name) {
        return Err(PullError::Forbidden(format!(
            "auth system {name:?} is not an allowed secret schema source"
        )));
    }
    let Some(endpoint) = peer
        .endpoint
        .clone()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
    else {
        return Err(PullError::NoEndpoint);
    };
    let Some(origin) = origin_of(&endpoint) else {
        return Err(PullError::Failed(format!(
            "peer {name:?} has an unusable endpoint {endpoint:?}"
        )));
    };
    let url = format!("{origin}/api/v1/internal/secret-schema");
    let previous = peers.secret_schema_pull(name);
    if trigger != "manual" && previous.unsupported_endpoint.as_deref() == Some(url.as_str()) {
        return Err(PullError::Unsupported(format!(
            "peer {name:?} does not serve {url}; skipping until the endpoint changes"
        )));
    }

    let now = now_secs();
    peers.update_secret_schema_pull(name, |status| {
        status.last_attempt_at = Some(now);
        status.needs_pull = false;
        status.last_trigger = Some(trigger.to_string());
    });

    let response = match pusher.pull_secret_schema(name, &url).await {
        Ok(value) => value,
        Err(error) => {
            let detail = error.to_string();
            let unsupported = matches!(
                &error,
                PushError::Rejected {
                    status: 404 | 405,
                    ..
                }
            );
            let changed = previous.last_error.as_deref() != Some(detail.as_str());
            if unsupported {
                peers.update_secret_schema_pull(name, |status| {
                    status.supported = Some(false);
                    status.unsupported_endpoint = Some(url.clone());
                    status.last_error = Some(detail.clone());
                    status.next_retry_at = None;
                    status.consecutive_failures = 0;
                });
                if changed && trigger != "manual" {
                    log::warn!(
                        "event=SecretSchemaPullUnsupported peer={name} url={url}; \
                         suppressing automatic retries until the endpoint changes"
                    );
                }
                return Err(PullError::Unsupported(detail));
            }
            record_failure(peers, name, &detail, now);
            if changed {
                log::warn!(
                    "event=SecretSchemaPullFailed peer={name} url={url} trigger={trigger} error={detail}"
                );
            }
            return Err(PullError::Failed(detail));
        }
    };

    let parsed: PullResponse = match serde_json::from_value(response) {
        Ok(parsed) => parsed,
        Err(error) => {
            let detail = format!("invalid secret schema response from {url}: {error}");
            peers.update_secret_schema_pull(name, |status| {
                status.supported = Some(true);
                status.unsupported_endpoint = None;
            });
            record_failure(peers, name, &detail, now);
            if previous.last_error.as_deref() != Some(detail.as_str()) {
                log::warn!(
                    "event=SecretSchemaPullInvalid peer={name} url={url} trigger={trigger} error={detail}"
                );
            }
            return Err(PullError::InvalidResponse(detail));
        }
    };
    let collections: Vec<SecretSchemaCollection> = parsed
        .schema
        .collections
        .into_iter()
        .map(|collection| SecretSchemaCollection {
            key: collection.key,
            display_name: collection.display_name,
            items: collection.items,
        })
        .collect();
    let snapshot = SecretSchemaSnapshot {
        peer: name.to_string(),
        revision: parsed.revision.clone(),
        fetched_at: now,
        version: parsed.schema.version,
        generated_at: parsed.schema.generated_at,
        collections,
    };
    let outcome = match secrets.apply_schema(snapshot) {
        Ok(outcome) => outcome,
        Err(error) => {
            let detail = format!("rejected secret schema from {url}: {error}");
            peers.update_secret_schema_pull(name, |status| {
                status.supported = Some(true);
                status.unsupported_endpoint = None;
            });
            record_failure(peers, name, &detail, now);
            if previous.last_error.as_deref() != Some(detail.as_str()) {
                log::warn!(
                    "event=SecretSchemaPullInvalid peer={name} url={url} trigger={trigger} error={detail}"
                );
            }
            return Err(PullError::InvalidResponse(detail));
        }
    };

    // 统计定义里“尚未填值”的条目数（只做展示/日志，不影响状态）。
    let pending = secrets
        .list_schemas()
        .map(|schemas| {
            let declared: std::collections::BTreeSet<(String, String)> = schemas
                .iter()
                .flat_map(|schema| {
                    schema.collections.iter().flat_map(|collection| {
                        collection
                            .items
                            .iter()
                            .map(move |key| (collection.key.clone(), key.clone()))
                    })
                })
                .collect();
            let active: std::collections::BTreeSet<(String, String)> = secrets
                .item_refs()
                .unwrap_or_default()
                .into_iter()
                .collect();
            declared.difference(&active).count()
        })
        .unwrap_or(0);

    peers.update_secret_schema_pull(name, |status| {
        status.supported = Some(true);
        status.remote_revision = Some(parsed.revision.clone());
        status.last_applied_revision = Some(parsed.revision.clone());
        status.collections = outcome.collections;
        status.last_success_at = Some(now);
        status.last_error = None;
        status.next_retry_at = None;
        status.consecutive_failures = 0;
        status.unsupported_endpoint = None;
    });
    if outcome.changed || previous.supported != Some(true) {
        log::info!(
            "event=SecretSchemaPulled peer={name} collections={} pending={pending} revision={} changed={} trigger={trigger}",
            outcome.collections,
            parsed.revision,
            outcome.changed,
        );
    } else {
        log::debug!(
            "event=SecretSchemaPullUnchanged peer={name} collections={} pending={pending} revision={} trigger={trigger}",
            outcome.collections,
            parsed.revision,
        );
    }
    Ok(PullOutcome {
        collections: outcome.collections,
        changed: outcome.changed,
        revision: parsed.revision,
        pending,
    })
}

fn record_failure(peers: &PeerRegistry, name: &str, detail: &str, now: i64) {
    peers.update_secret_schema_pull(name, |status| {
        let backoff = next_backoff(status.consecutive_failures);
        status.last_error = Some(detail.to_string());
        status.consecutive_failures = status.consecutive_failures.saturating_add(1);
        status.next_retry_at = Some(now + backoff);
    });
}

fn next_backoff(previous_failures: u32) -> i64 {
    let exponent = previous_failures.min(8);
    let seconds = RETRY_BASE_SECS.saturating_mul(1i64 << exponent);
    seconds.min(RETRY_MAX_SECS)
}

/// 一轮扫描：只拉 “该拉” 的 peer（启动 / 心跳变化 / 周期到期 / 失败重试）。
pub async fn pull_once(
    pusher: &Pusher,
    peers: &PeerRegistry,
    secrets: &SecretStore,
    interval_seconds: u64,
    allowed_peers: &[String],
    now: i64,
) {
    if interval_seconds == 0 {
        return;
    }
    for peer in peers.list() {
        if !allowed_peers.iter().any(|allowed| allowed == &peer.name) {
            continue;
        }
        let Some(endpoint) = peer
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|endpoint| !endpoint.is_empty())
        else {
            continue;
        };
        let Some(origin) = origin_of(endpoint) else {
            continue;
        };
        let url = format!("{origin}/api/v1/internal/secret-schema");
        let status = peers.secret_schema_pull(&peer.name);
        if status.unsupported_endpoint.as_deref() == Some(url.as_str()) {
            continue;
        }
        let trigger = if status.needs_pull {
            "heartbeat"
        } else if status.last_attempt_at.is_none() {
            "startup"
        } else if status.last_error.is_some() {
            if now < status.next_retry_at.unwrap_or(0) {
                continue;
            }
            "retry"
        } else {
            let last_success = status.last_success_at.unwrap_or(0);
            if now.saturating_sub(last_success) < interval_seconds as i64 {
                continue;
            }
            "scheduled"
        };
        if let Err(error) =
            pull_peer(pusher, peers, secrets, &peer.name, allowed_peers, trigger).await
        {
            log::debug!(
                "secret schema pull for {} ({trigger}) did not apply: {error}",
                peer.name
            );
        }
    }
}

/// 周期循环：每 `tick_seconds` 扫一次，按 peer 的到期条件决定是否真拉。
pub async fn run(
    pusher: std::sync::Arc<Pusher>,
    peers: std::sync::Arc<PeerRegistry>,
    secrets: std::sync::Arc<SecretStore>,
    tick_seconds: u64,
    interval_seconds: u64,
    allowed_peers: Vec<String>,
) {
    let mut ticker = tokio::time::interval(Duration::from_secs(tick_seconds.max(2)));
    loop {
        ticker.tick().await;
        pull_once(
            &pusher,
            &peers,
            &secrets,
            interval_seconds,
            &allowed_peers,
            now_secs(),
        )
        .await;
    }
}

pub fn outcome_json(peer: &str, outcome: &PullOutcome) -> serde_json::Value {
    serde_json::json!({
        "peer": peer,
        "collections": outcome.collections,
        "changed": outcome.changed,
        "revision": outcome.revision,
        "pending": outcome.pending,
    })
}
