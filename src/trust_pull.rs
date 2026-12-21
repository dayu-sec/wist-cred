//! 主动从认证系统拉取信任锚（cred → peer 的内部 mTLS 接口）。
//!
//! 方向与 `trust_push` 相反：这里 cred 是发起方，peer 在已有的内部 listener 上暴露
//! `GET /api/v1/internal/trust-anchors`（只接受 cred 的 CA-I 客户端证书）。
//!
//! 触发源（详见 `pull_once` / 手动 API）：
//! - 启动后首轮；
//! - 心跳里 peer `/healthz` 的 `trust_anchors_revision` 变化或 peer 恢复上线；
//! - 周期对账（`[trust] pull_interval_seconds`，默认 300s，0 = 关闭自动）；
//! - 手动 API（`POST /api/v1/peers/{name}/trust-anchors/pull`）。
//!
//! 所有拉到的锚一律落候选 `enabled=false`（管理员确认才启用）。
//! - peer 不提供 id：按 `peer-<service>-<sha12>` 从内容生成，新证书是新候选、旧锚保留；
//! - peer 提供相同 id 但内容变化：更新该锚并退回候选（enabled=false），需要管理员重新启用；
//! - 已存在且归属不同（source/service 不同）的 id：跳过并报错，不覆盖别人的锚。

use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;
use wist_auth::trust_bundle::{AnchorKind, AnchorSource, inspect_bundle_pem};

use crate::peers::{PeerRegistry, origin_of};
use crate::push::{PushError, Pusher};
use crate::trust::{AnchorInput, TrustService, now_secs};

const RETRY_BASE_SECS: i64 = 30;
const RETRY_MAX_SECS: i64 = 600;
const MAX_ANCHORS_PER_PULL: usize = 64;

#[derive(Debug, Clone)]
pub struct PullOutcome {
    pub anchors: usize,
    pub created: usize,
    pub changed: bool,
    pub revision: Option<String>,
}

#[derive(Debug, Clone)]
pub enum PullError {
    /// peer 没登记收数地址（无法推导 origin）。
    NoEndpoint,
    /// peer 不支持该端点（旧版本）—— 对同一 endpoint 抑制自动重试。
    Unsupported(String),
    /// 响应格式不合法。
    InvalidResponse(String),
    /// 网络 / TLS / 校验 / 落库等失败。
    Failed(String),
}

impl std::fmt::Display for PullError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoEndpoint => write!(f, "peer has no registered endpoint"),
            Self::Unsupported(detail) | Self::InvalidResponse(detail) | Self::Failed(detail) => {
                write!(f, "{detail}")
            }
        }
    }
}

impl std::error::Error for PullError {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PullResponse {
    #[serde(default)]
    revision: Option<String>,
    anchors: Vec<PulledAnchor>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PulledAnchor {
    #[serde(default)]
    id: Option<String>,
    kind: AnchorKind,
    pem: String,
    #[serde(default)]
    hosts: Vec<String>,
}

/// 拉一次某个 peer 的信任锚。手动 API 与后台 loop 共用。
pub async fn pull_peer(
    pusher: &Pusher,
    peers: &PeerRegistry,
    trust: &TrustService,
    name: &str,
    trigger: &str,
) -> Result<PullOutcome, PullError> {
    let Some(peer) = peers.get(name) else {
        return Err(PullError::Failed(format!("unknown auth system {name:?}")));
    };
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
    let url = format!("{origin}/api/v1/internal/trust-anchors");
    let previous = peers.trust_anchor_pull(name);
    if trigger != "manual" && previous.unsupported_endpoint.as_deref() == Some(url.as_str()) {
        return Err(PullError::Unsupported(format!(
            "peer {name:?} does not serve {url}; skipping until the endpoint changes"
        )));
    }

    let now = now_secs();
    peers.update_trust_anchor_pull(name, |status| {
        status.last_attempt_at = Some(now);
        status.needs_pull = false;
        status.last_trigger = Some(trigger.to_string());
    });

    let response = match pusher.pull_trust_anchors(name, &url).await {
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
                peers.update_trust_anchor_pull(name, |status| {
                    status.supported = Some(false);
                    status.unsupported_endpoint = Some(url.clone());
                    status.last_error = Some(detail.clone());
                    status.next_retry_at = None;
                    status.consecutive_failures = 0;
                });
                if changed && trigger != "manual" {
                    log::warn!(
                        "event=TrustAnchorsPullUnsupported peer={} url={url}; \
                         suppressing automatic retries until the endpoint changes",
                        name
                    );
                }
                return Err(PullError::Unsupported(detail));
            }
            record_failure(peers, name, &detail, now);
            if changed {
                log::warn!(
                    "event=TrustAnchorsPullFailed peer={} url={url} trigger={trigger} error={detail}",
                    name
                );
            }
            return Err(PullError::Failed(detail));
        }
    };

    let parsed: PullResponse = match serde_json::from_value(response) {
        Ok(parsed) => parsed,
        Err(error) => {
            let detail = format!("invalid trust anchor response from {url}: {error}");
            peers.update_trust_anchor_pull(name, |status| {
                // 2xx 说明路由存在，只是响应形状不对：不算“不支持”。
                status.supported = Some(true);
                status.unsupported_endpoint = None;
            });
            record_failure(peers, name, &detail, now);
            if previous.last_error.as_deref() != Some(detail.as_str()) {
                log::warn!(
                    "event=TrustAnchorsPullInvalid peer={} url={url} trigger={trigger} error={detail}",
                    name
                );
            }
            return Err(PullError::InvalidResponse(detail));
        }
    };
    if parsed.anchors.len() > MAX_ANCHORS_PER_PULL {
        let detail = format!(
            "peer returned {} trust anchors (limit {MAX_ANCHORS_PER_PULL})",
            parsed.anchors.len()
        );
        peers.update_trust_anchor_pull(name, |status| {
            status.supported = Some(true);
            status.unsupported_endpoint = None;
        });
        record_failure(peers, name, &detail, now);
        return Err(PullError::InvalidResponse(detail));
    }

    let service = peer.name.to_ascii_lowercase();
    let default_hosts: Vec<String> = peer
        .host
        .as_deref()
        .map(|host| vec![host.to_ascii_lowercase()])
        .unwrap_or_default();
    let before_revision = trust.list().0;
    let mut succeeded = 0usize;
    let mut created = 0usize;
    let mut errors: Vec<String> = Vec::new();
    for item in parsed.anchors {
        let mut hosts = item.hosts;
        if hosts.is_empty() {
            hosts = default_hosts.clone();
        }
        let id = match item
            .id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(id) => id.to_string(),
            None => match inspect_bundle_pem(&item.pem) {
                Ok((sha256, _, _, _, _, _)) => {
                    let base: String = crate::api::candidate_id_for_peer(&service)
                        .chars()
                        .take(50)
                        .collect();
                    format!("{base}-{}", &sha256[..12.min(sha256.len())])
                }
                Err(error) => {
                    errors.push(format!("anchor without id is unreadable: {error}"));
                    continue;
                }
            },
        };
        if let Some(existing) = trust.get(&id)
            && (existing.source != AnchorSource::Peer || existing.service != service)
        {
            errors.push(format!(
                "anchor {id:?} belongs to another owner (source={}, service={}); skipped",
                existing.source.as_str(),
                existing.service
            ));
            continue;
        }
        let input = AnchorInput {
            id: id.clone(),
            kind: item.kind,
            service: service.clone(),
            hosts,
            pem: item.pem,
            enabled: false,
        };
        match trust.upsert_candidate(
            &id,
            input,
            AnchorSource::Peer,
            &format!("peer:{}", peer.name),
        ) {
            Ok(mutation) => {
                succeeded += 1;
                if mutation.created {
                    created += 1;
                }
            }
            Err(error) => errors.push(format!("{id}: {error}")),
        }
    }
    let after_revision = trust.list().0;
    let changed = after_revision != before_revision;

    if errors.is_empty() {
        peers.update_trust_anchor_pull(name, |status| {
            status.supported = Some(true);
            status.last_applied_revision = parsed.revision.clone();
            status.anchors = succeeded;
            status.last_success_at = Some(now);
            status.last_error = None;
            status.next_retry_at = None;
            status.consecutive_failures = 0;
            status.unsupported_endpoint = None;
        });
        if changed || created > 0 || previous.supported != Some(true) {
            log::info!(
                "event=TrustAnchorsPulled peer={} anchors={} created={} revision={:?} trigger={trigger}",
                name,
                succeeded,
                created,
                parsed.revision
            );
        } else {
            log::debug!(
                "event=TrustAnchorsPullUnchanged peer={} anchors={} revision={:?} trigger={trigger}",
                name,
                succeeded,
                parsed.revision
            );
        }
        Ok(PullOutcome {
            anchors: succeeded,
            created,
            changed,
            revision: parsed.revision,
        })
    } else {
        let detail = errors.join("; ");
        peers.update_trust_anchor_pull(name, |status| {
            status.supported = Some(true);
            status.anchors = succeeded;
            if succeeded > 0 {
                status.last_success_at = Some(now);
                status.last_applied_revision = parsed.revision.clone();
            }
        });
        record_failure(peers, name, &detail, now);
        if succeeded > 0 {
            log::warn!(
                "event=TrustAnchorsPullPartial peer={} anchors={} errors={detail} trigger={trigger}",
                name,
                succeeded
            );
        } else {
            let changed = previous.last_error.as_deref() != Some(detail.as_str());
            if changed {
                log::warn!(
                    "event=TrustAnchorsPullFailed peer={} url={url} trigger={trigger} error={detail}",
                    name
                );
            }
        }
        Err(PullError::Failed(detail))
    }
}

/// 记录一次失败：累加连续失败次数，并按**本次之前**的失败次数算下一次重试时间。
fn record_failure(peers: &PeerRegistry, name: &str, detail: &str, now: i64) {
    peers.update_trust_anchor_pull(name, |status| {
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
    trust: &TrustService,
    interval_seconds: u64,
    now: i64,
) {
    if interval_seconds == 0 {
        return;
    }
    for peer in peers.list() {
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
        let url = format!("{origin}/api/v1/internal/trust-anchors");
        let status = peers.trust_anchor_pull(&peer.name);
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
        if let Err(error) = pull_peer(pusher, peers, trust, &peer.name, trigger).await {
            log::debug!(
                "trust anchor pull for {} ({trigger}) did not apply: {error}",
                peer.name
            );
        }
    }
}

/// 周期循环：每 `tick_seconds` 扫一次，按 peer 的到期条件决定是否真拉。
pub async fn run(
    pusher: std::sync::Arc<Pusher>,
    peers: std::sync::Arc<PeerRegistry>,
    trust: std::sync::Arc<TrustService>,
    tick_seconds: u64,
    interval_seconds: u64,
) {
    let mut ticker = tokio::time::interval(Duration::from_secs(tick_seconds.max(2)));
    loop {
        ticker.tick().await;
        pull_once(&pusher, &peers, &trust, interval_seconds, now_secs()).await;
    }
}

/// 从响应 JSON 里取字段（测试/诊断用不直接暴露内部结构）。
pub fn outcome_json(peer: &str, outcome: &PullOutcome) -> Value {
    serde_json::json!({
        "peer": peer,
        "anchors": outcome.anchors,
        "created": outcome.created,
        "changed": outcome.changed,
        "revision": outcome.revision,
    })
}
