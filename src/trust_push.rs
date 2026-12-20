//! trust bundle 推送任务（cred → 认证系统内的 `wist-cred-peer`）。
//!
//! 拆成 [`push_once`]（单轮，可测）+ [`run`]（周期循环）：revision 变化立即推，
//! 失败 30s 后重试直到 revision 追平；对端返回 404（旧版 peer 无此路由）时
//! 记一次 warn，并在 endpoint 不变期间不再重试。

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use wist_auth::trust_bundle::TrustBundle;

use crate::issuer_keys::IssuerKeyService;
use crate::peers::{PeerRegistry, origin_of};
use crate::push::{PushError, Pusher};
use crate::trust::{TrustService, now_secs};

const RETRY_AFTER_SECS: i64 = 30;

/// 把当前 trust bundle / issuer keyset 推给每个有地址的认证系统（单轮）。
pub async fn push_once(
    pusher: &Pusher,
    peers: &PeerRegistry,
    trust: &TrustService,
    issuer_keys: Option<&IssuerKeyService>,
    now: i64,
) {
    // 主动迁移已过期的启用锚（否则所有 peer 追平 revision 后无人触发 bump）。
    if let Err(error) = trust.expire_anchors(now) {
        log::warn!("event=TrustAnchorExpireFailed error={error}");
    }
    let mut revision = trust.list().0;
    let mut cached_bundle: Option<TrustBundle> = None;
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
        let url = format!("{origin}/api/v1/internal/trust-bundle");
        let status = peers.trust_push(&peer.name);
        if status.unsupported_endpoint.as_deref() == Some(url.as_str()) {
            continue;
        }

        // issuer keyset 推送（generation 前进时；与 bundle 推送独立）。
        if let Some(service) = issuer_keys {
            let keyset = service.keyset();
            let generation = keyset.generation;
            let keyset_url = format!("{origin}/api/v1/internal/issuer-keys");
            let status = peers.trust_push(&peer.name);
            if status.issuer_keys_unsupported_endpoint.as_deref() == Some(keyset_url.as_str()) {
                // 旧 peer 无 keyset 路由：同 endpoint 下不再重试。
            } else {
                let needs = status
                    .issuer_keys_generation
                    .is_none_or(|applied| applied < generation);
                if needs {
                    let changed = status
                        .issuer_keys_last_attempt_generation
                        .is_none_or(|attempted| attempted != generation);
                    let retrying = status.issuer_keys_error.is_some()
                        && status
                            .issuer_keys_last_attempt_at
                            .is_none_or(|at| now - at >= RETRY_AFTER_SECS);
                    if changed || retrying {
                        peers.update_trust_push(&peer.name, |item| {
                            item.issuer_keys_last_attempt_generation = Some(generation);
                            item.issuer_keys_last_attempt_at = Some(now);
                        });
                        match pusher
                            .push_issuer_keys(&peer.name, &keyset_url, &keyset)
                            .await
                        {
                            Ok(response) => {
                                let applied_generation = response
                                    .get("generation")
                                    .and_then(Value::as_u64)
                                    .unwrap_or(generation);
                                peers.update_trust_push(&peer.name, |item| {
                                    item.issuer_keys_generation = Some(applied_generation);
                                    item.issuer_keys_error = None;
                                    item.issuer_keys_unsupported_endpoint = None;
                                });
                                log::info!(
                                    "event=IssuerKeysPushed peer={} generation={}",
                                    peer.name,
                                    generation
                                );
                            }
                            Err(error) => {
                                let detail = error.to_string();
                                let unsupported =
                                    matches!(&error, PushError::Rejected { status: 404, .. });
                                let changed_error =
                                    status.issuer_keys_error.as_deref() != Some(detail.as_str());
                                peers.update_trust_push(&peer.name, |item| {
                                    item.issuer_keys_error = Some(detail.clone());
                                    if unsupported {
                                        item.issuer_keys_unsupported_endpoint =
                                            Some(keyset_url.clone());
                                    }
                                });
                                if unsupported {
                                    log::warn!(
                                        "event=IssuerKeysPushUnsupported peer={} url={keyset_url}; suppressing retries until the endpoint changes",
                                        peer.name
                                    );
                                } else if changed_error {
                                    log::warn!(
                                        "event=IssuerKeysPushFailed peer={} generation={} error={detail}",
                                        peer.name,
                                        generation
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        let needs = status
            .last_applied_revision
            .is_none_or(|applied| applied < revision);
        let retrying = status.last_error.is_some()
            && status
                .last_attempt_at
                .is_none_or(|at| now - at >= RETRY_AFTER_SECS);
        if !needs && !retrying {
            continue;
        }
        let revision_changed = status
            .last_attempt_revision
            .is_none_or(|attempted| attempted != revision);
        if needs
            && !revision_changed
            && status
                .last_attempt_at
                .is_some_and(|at| now - at < RETRY_AFTER_SECS)
        {
            continue;
        }
        if cached_bundle.is_none() {
            match trust.bundle(None, now) {
                Ok((bundle, _)) => {
                    revision = bundle.revision;
                    cached_bundle = Some(bundle);
                }
                Err(error) => {
                    let detail = error.to_string();
                    if status.last_error.as_deref() != Some(detail.as_str()) {
                        log::warn!(
                            "event=TrustBundlePushFailed peer={} reason=signing_unavailable error={detail}",
                            peer.name
                        );
                    }
                    peers.update_trust_push(&peer.name, |item| {
                        item.last_error = Some(detail);
                        item.last_attempt_at = Some(now);
                        item.last_attempt_revision = Some(revision);
                    });
                    continue;
                }
            }
        }
        let bundle = cached_bundle.as_ref().expect("bundle built above");
        peers.update_trust_push(&peer.name, |item| {
            item.last_attempt_at = Some(now);
            item.last_attempt_revision = Some(revision);
        });
        match pusher.push_trust_bundle(&peer.name, &url, bundle).await {
            Ok(response) => {
                let applied_revision = response
                    .get("revision")
                    .and_then(Value::as_u64)
                    .unwrap_or(revision)
                    .max(revision);
                peers.update_trust_push(&peer.name, |item| {
                    item.supported = Some(true);
                    item.last_applied_revision = Some(applied_revision);
                    item.last_error = None;
                    item.unsupported_endpoint = None;
                });
                log::info!(
                    "event=TrustBundlePushed peer={} revision={} applied_revision={}",
                    peer.name,
                    revision,
                    applied_revision
                );
            }
            Err(error) => {
                let detail = error.to_string();
                let unsupported = matches!(&error, PushError::Rejected { status: 404, .. });
                let changed = status.last_error.as_deref() != Some(detail.as_str());
                peers.update_trust_push(&peer.name, |item| {
                    item.last_error = Some(detail.clone());
                    if unsupported {
                        item.supported = Some(false);
                        item.unsupported_endpoint = Some(url.clone());
                    }
                });
                if unsupported {
                    log::warn!(
                        "event=TrustBundlePushUnsupported peer={} url={url}; \
                         suppressing retries until the endpoint changes",
                        peer.name
                    );
                } else if changed {
                    log::warn!(
                        "event=TrustBundlePushFailed peer={} url={url} error={detail}",
                        peer.name
                    );
                }
            }
        }
    }
}

/// 周期任务：每 `tick_seconds`（至少 2s）跑一轮 [`push_once`]。
pub async fn run(
    pusher: Arc<Pusher>,
    peers: Arc<PeerRegistry>,
    trust: Arc<TrustService>,
    issuer_keys: Option<Arc<IssuerKeyService>>,
    tick_seconds: u64,
) {
    let mut ticker = tokio::time::interval(Duration::from_secs(tick_seconds.max(2)));
    loop {
        ticker.tick().await;
        push_once(&pusher, &peers, &trust, issuer_keys.as_deref(), now_secs()).await;
    }
}
