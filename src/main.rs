//! `wist-cred` 进程入口。

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use serde_json::Value;
use wist_cred::api::{self, AppState};
use wist_cred::config::{Config, SigningKey};
use wist_cred::issuer_keys::{IssuerKeyService, TrustKeyInfo};
use wist_cred::peers::{Health, PeerRegistry};
use wist_cred::push::Pusher;
use wist_cred::store::Store;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let config_path = std::env::args().nth(1);
    let config = Config::load(config_path.as_deref().map(Path::new))?;
    let store = Store::open(config.storage.path.clone())
        .with_context(|| format!("open store {}", config.storage.path.display()))?;
    let secrets = wist_cred::secrets::SecretStore::open(config.storage.secrets_path.clone())
        .with_context(|| {
            format!(
                "open secret store {}",
                config.storage.secrets_path.display()
            )
        })?;

    // 认证系统注册表：先读自己的表，再导入部署态种子（已有的不覆盖）。
    let peers = Arc::new(
        PeerRegistry::open(config.onboarding.store_path.clone()).with_context(|| {
            format!(
                "open peer registry {}",
                config.onboarding.store_path.display()
            )
        })?,
    );
    if let Some(dir) = &config.onboarding.dir {
        match peers.import_dir(dir) {
            Ok(imported) if !imported.is_empty() => {
                log::info!("imported {} peer(s) from {}", imported.len(), dir.display());
            }
            Ok(_) => {}
            Err(error) => log::warn!("peer import from {} failed: {error:#}", dir.display()),
        }
    }
    // 部署栈声明的材料目录（`CRED_PEER_DIRS`）：接入命令据此预填 `--dir`。
    match peers.seed_install_dirs(&config.onboarding.peer_dirs) {
        Ok(applied) if !applied.is_empty() => {
            log::info!("material dir seeded for: {}", applied.join(", "));
        }
        Ok(_) => {}
        Err(error) => log::warn!("seeding material dirs failed: {error:#}"),
    }

    let boarding = wist_cred::onboarding::TicketStore::new(config.onboarding.script_ttl_seconds);

    // 授权记录签名钥槽位：keyset 激活时热切换，Pusher 持有同一槽位。
    let signer_slot: Arc<RwLock<Option<Arc<SigningKey>>>> =
        Arc::new(RwLock::new(config.issue.signing_key.clone().map(Arc::new)));

    // 信任锚 + trust bundle 签名钥。未配签名钥时锚管理 API 仍可用，只有
    // bundle 生成/下发返回 503 trust_bundle_signing_unavailable。
    let bundle_signing = match &config.trust.signing_key {
        Some(key_config) => Some(
            wist_cred::trust::BundleSigningKey::load(key_config)
                .context("load trust bundle signing key")?,
        ),
        None => None,
    };
    let trust_key_info = bundle_signing.as_ref().map(|key| TrustKeyInfo {
        kid: key.kid().to_string(),
        alg: key.alg(),
        public_key: key.public_hex().to_string(),
    });
    // trust-bundle 签名钥槽：keyset 激活时热切换，TrustService 持有同一槽位。
    let bundle_signer_slot: Arc<RwLock<Option<Arc<wist_cred::trust::BundleSigningKey>>>> =
        Arc::new(RwLock::new(bundle_signing.map(Arc::new)));
    let issuer_keys = IssuerKeyService::open(
        &config.issue,
        trust_key_info,
        signer_slot.clone(),
        bundle_signer_slot.clone(),
    )
    .context("open issuer keyset")?;

    // 推送客户端：一套身份（cred-client）+ 一个信任锚（CA-S），所有认证系统共用。
    let push = match &config.push {
        Some(push) => Some(Arc::new(
            Pusher::new_with_signer_slot(
                &push.client_cert,
                &push.client_key,
                &push.ca,
                Duration::from_secs(push.timeout_seconds),
                signer_slot.clone(),
            )
            .context("build push client (mutual TLS)")?,
        )),
        None => None,
    };

    // 签发 CA：按 CSR 签认证系统的服务器证书。私钥只在这里用，且**不接收对方的私钥**。
    let signer = match (&config.onboarding.ca_cert, &config.onboarding.ca_key) {
        (Some(cert), Some(key)) => Some(
            wist_pki::CertificateAuthority::load(cert, key)
                .map_err(|err| anyhow::anyhow!("load onboarding signing CA: {err}"))?,
        ),
        _ => None,
    };

    let trust = Arc::new(
        wist_cred::trust::TrustService::open_with_signer_slot_and_settings(
            config.trust.store_path.clone(),
            bundle_signer_slot,
            config.trust.expiry_warn_days,
            config.trust.include_issuer_keys_in_bundle,
            issuer_keys.clone(),
        )
        .with_context(|| {
            format!(
                "open trust anchor store {}",
                config.trust.store_path.display()
            )
        })?,
    );
    // cred 自己签发的 CA（CA-S）自动登记为候选锚，管理员确认 scope 后再启用。
    if let Some(ca_cert) = &config.onboarding.ca_cert {
        match std::fs::read_to_string(ca_cert) {
            Ok(pem) => {
                let input = wist_cred::trust::AnchorInput {
                    id: "cred-ca-s".to_string(),
                    kind: wist_auth::trust_bundle::AnchorKind::Ca,
                    service: "cred".to_string(),
                    hosts: Vec::new(),
                    pem,
                    enabled: false,
                };
                match trust.upsert_candidate(
                    "cred-ca-s",
                    input,
                    wist_auth::trust_bundle::AnchorSource::CredIssued,
                    "cred-bootstrap",
                ) {
                    Ok(mutation) if mutation.created => {
                        log::info!(
                            "trust anchor candidate registered: id=cred-ca-s revision={}",
                            mutation.revision
                        );
                    }
                    Ok(_) => {}
                    Err(error) => log::warn!(
                        "could not register onboarding CA {} as trust candidate: {error}",
                        ca_cert.display()
                    ),
                }
            }
            Err(error) => log::warn!(
                "onboarding.ca_cert {} is unreadable: {error}",
                ca_cert.display()
            ),
        }
    }

    let peer_count = peers.list().len();
    log::info!(
        "wist-cred starting: listen={} mode={:?} storage={} secrets={} peers={} push={} peer_signing={} record_signing={} trust_anchors={} bundle_signing={} heartbeat={}s",
        config.server.listen_addr,
        config.server.mode,
        config.storage.path.display(),
        config.storage.secrets_path.display(),
        peer_count,
        push.is_some(),
        signer.is_some(),
        config.issue.signing_key.is_some(),
        trust.list().2.len(),
        trust.signing_public_hex().is_some(),
        config.onboarding.heartbeat_seconds
    );
    if push.is_some() && config.issue.signing_key.is_none() {
        log::warn!(
            "[issue].signing_key is not set: pushed authorization records are unsigned; \
             verifiers with require_signature = true will reject them"
        );
    }
    for peer in peers.list() {
        if peer
            .endpoint
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
        {
            // 这类 peer 会被心跳直接跳过，永远停在“未探测”。启动时就说出来，
            // 否则现场只会看到“注册成功了，可是什么都不动”。
            log::warn!(
                "auth system {} has no ingest endpoint: it will never be probed and \
                 will never receive pushed credentials until one is set",
                peer.name
            );
        }
        log::info!(
            "auth system: name={} host={:?} endpoint={:?}",
            peer.name,
            peer.host,
            peer.endpoint
        );
    }

    let secrets = Arc::new(secrets);
    let state = AppState {
        config: Arc::new(config.clone()),
        store: Arc::new(store),
        push: push.clone(),
        boarding: Arc::new(boarding),
        signer: signer.map(Arc::new),
        peers: peers.clone(),
        trust: Some(trust.clone()),
        issuer_keys: issuer_keys.clone(),
        secrets: secrets.clone(),
    };

    // issuer root 自动轮换：cred 内置定时任务（`issuer_root_rotate_days > 0` 时启用）。
    if let Some(service) = issuer_keys.as_ref()
        && service.root_rotation_interval_days() > 0
    {
        let scheduler_state = state.clone();
        let tick = Duration::from_secs(wist_cred::issuer_root_rotation::SCHEDULER_TICK_SECONDS);
        tokio::spawn(async move {
            wist_cred::issuer_root_rotation::run(scheduler_state, tick).await;
        });
        log::info!(
            "issuer root auto-rotation enabled: interval_days={} tick={}s",
            service.root_rotation_interval_days(),
            wist_cred::issuer_root_rotation::SCHEDULER_TICK_SECONDS
        );
    }

    // 安全资源投递 outbox：后台自动重试 + 订阅者离线后补推。
    {
        let delivery_state = state.clone();
        tokio::spawn(async move {
            wist_cred::delivery::run(delivery_state, Duration::from_secs(5)).await;
        });
        log::info!("secret delivery outbox worker enabled: tick=5s");
    }

    // 心跳：只有配了推送客户端（有 mTLS 身份）才有意义 ——
    // 「能握手」比「能 ping 通」有意义得多，证书过期/链不对/时间偏都会在这里暴露。
    if let (Some(pusher), 1..) = (push.clone(), config.onboarding.heartbeat_seconds) {
        let peers = peers.clone();
        let secrets = secrets.clone();
        let interval = config.onboarding.heartbeat_seconds;
        tokio::spawn(async move {
            heartbeat_loop(pusher, peers, secrets, interval).await;
        });
    } else if config.onboarding.heartbeat_seconds > 0 {
        log::warn!("heartbeat is enabled but [push] is not configured; skipping probes");
    }

    // trust bundle 推送：revision 变化立即推，失败退避重试；未配推送客户端时跳过。
    if let Some(pusher) = push.clone() {
        let peer_registry = peers.clone();
        let trust_for_push = trust.clone();
        let issuer_keys_for_push = issuer_keys.clone();
        tokio::spawn(async move {
            wist_cred::trust_push::run(
                pusher,
                peer_registry,
                trust_for_push,
                issuer_keys_for_push,
                5,
            )
            .await;
        });
    }

    // 信任锚主动拉取：启动首轮 / 心跳变化 / 周期对账 / 手动 API 共用一条执行路径。
    if let Some(pusher) = push.clone() {
        let pull_interval = config.trust.pull_interval_seconds;
        if pull_interval > 0 {
            let peers_for_pull = peers.clone();
            let trust_for_pull = trust.clone();
            tokio::spawn(async move {
                wist_cred::trust_pull::run(
                    pusher,
                    peers_for_pull,
                    trust_for_pull,
                    5,
                    pull_interval,
                )
                .await;
            });
            log::info!(
                "trust anchor pull enabled: interval={pull_interval}s (heartbeat/startup on demand)"
            );
        } else {
            log::info!(
                "trust anchor automatic pull disabled (trust.pull_interval_seconds = 0); manual API remains available"
            );
        }
    }

    // 集合定义表主动拉取：与信任锚同一条路径（启动 / 心跳变化 / 周期 / 手动 API）。
    if let Some(pusher) = push.clone() {
        let schema_interval = config.secret_schema.pull_interval_seconds;
        if schema_interval > 0 {
            let peers_for_pull = peers.clone();
            let secrets_for_pull = secrets.clone();
            let allowed_schema_peers = config.secret_schema.allowed_peers.clone();
            tokio::spawn(async move {
                wist_cred::schema_pull::run(
                    pusher,
                    peers_for_pull,
                    secrets_for_pull,
                    5,
                    schema_interval,
                    allowed_schema_peers,
                )
                .await;
            });
            log::info!(
                "secret schema pull enabled: interval={schema_interval}s (heartbeat/startup on demand)"
            );
        } else {
            log::info!(
                "secret schema automatic pull disabled (secret_schema.pull_interval_seconds = 0); manual API remains available"
            );
        }
    }

    let app = api::router(state);

    let listener = tokio::net::TcpListener::bind(&config.server.listen_addr)
        .await
        .with_context(|| format!("bind {}", config.server.listen_addr))?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    Ok(())
}

/// 周期性探测每个认证系统。状态只留在内存里：重启后先显示"未知"，等第一次探测。
async fn heartbeat_loop(
    pusher: Arc<Pusher>,
    peers: Arc<PeerRegistry>,
    secrets: Arc<wist_cred::secrets::SecretStore>,
    seconds: u64,
) {
    let mut ticker = tokio::time::interval(Duration::from_secs(seconds));
    // 只提醒一次的集合：没地址的 peer 每个周期都会被跳过，逐轮打 warn 只会淹掉日志。
    // 地址补上之后从集合里移除，将来再被清空还能重新提醒。
    let mut warned: std::collections::HashSet<String> = std::collections::HashSet::new();
    // 同样只提醒一次：可达但 /healthz 没上报 secret_public_key，且它被某个集合订阅。
    // 典型原因是订阅者还在跑不支持安全资源的旧版本（或没启用秘密存储）。
    let mut missing_key_warned: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    loop {
        ticker.tick().await;
        for peer in peers.list() {
            let Some(url) = peer.probe_url() else {
                // 没地址（已撤销）就不探。但这**不是正常状态**：
                // 它意味着永远收不到推送，所以要显式警告一次。
                if warned.insert(peer.name.clone()) {
                    log::warn!(
                        "auth system {} has no ingest endpoint: skipping probes until one is set",
                        peer.name
                    );
                }
                continue;
            };
            warned.remove(&peer.name);
            let previous = peers.health(&peer.name);
            // 探一次可能要等到超时；这期间地址可能被人改过。结论只对“探的那个地址”有效，
            // 所以写回前再确认一次，否则会把旧地址的结论盖到新地址头上。
            let still_current = |peers: &PeerRegistry| {
                peers.get(&peer.name).and_then(|item| item.probe_url()) == Some(url.clone())
            };
            match pusher.probe_health(&url).await {
                Ok((latency_ms, health)) => {
                    if !still_current(&peers) {
                        log::debug!("skip stale heartbeat for {} ({url} changed)", peer.name);
                        continue;
                    }
                    let now = now_secs();
                    if !previous.is_up() {
                        log::info!(
                            "auth system {} is reachable again ({url}, {latency_ms}ms)",
                            peer.name
                        );
                    }
                    if let Some(health) = health {
                        // 订阅者上线后会上报自己的安全资源公钥：首次见到就自动登记，
                        // 页面不必再人工粘贴（手动登记仍保留作兜底）。
                        if let Some(public_key) =
                            health.get("secret_public_key").and_then(Value::as_str)
                        {
                            missing_key_warned.remove(&peer.name);
                            match secrets.ensure_key(&peer.name, public_key, now) {
                                Ok(Some(key)) => log::info!(
                                    "subscriber secret key auto-registered from heartbeat: peer={} kid={}",
                                    key.peer,
                                    key.kid
                                ),
                                Ok(None) => {}
                                Err(error) => log::warn!(
                                    "subscriber secret key from heartbeat rejected: peer={} error={error}",
                                    peer.name
                                ),
                            }
                        } else if secrets.is_subscribed(&peer.name).unwrap_or(false)
                            && missing_key_warned.insert(peer.name.clone())
                        {
                            log::warn!(
                                "auth system {} is reachable but its /healthz reports no secret_public_key while it is subscribed to a secret collection: upgrade it to a version with resource-secret support and enable its secret store",
                                peer.name
                            );
                        }
                        let algs: Vec<String> = health
                            .get("supported_sig_algs")
                            .and_then(Value::as_array)
                            .map(|items| {
                                items
                                    .iter()
                                    .filter_map(|value| value.as_str().map(str::to_string))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let bundle_issuer_keys =
                            health.get("bundle_issuer_keys").and_then(Value::as_bool);
                        let root_rotation = health.get("root_rotation").and_then(Value::as_bool);
                        peers.update_trust_push(&peer.name, |item| {
                            item.supported_algs = algs;
                            item.bundle_issuer_keys = bundle_issuer_keys;
                            item.root_rotation = root_rotation;
                        });
                        let trust_anchors_supported = health
                            .get("trust_anchors_supported")
                            .and_then(Value::as_bool);
                        let trust_anchors_revision = health
                            .get("trust_anchors_revision")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        let recovered = !previous.is_up();
                        peers.update_trust_anchor_pull(&peer.name, |item| {
                            item.note_health(
                                trust_anchors_supported,
                                trust_anchors_revision,
                                recovered,
                            );
                        });
                        let schema_supported = health
                            .get("secret_schema_supported")
                            .and_then(Value::as_bool);
                        let schema_revision = health
                            .get("secret_schema_revision")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        peers.update_secret_schema_pull(&peer.name, |item| {
                            item.note_health(schema_supported, schema_revision, recovered);
                        });
                    }
                    peers.set_health(
                        &peer.name,
                        Health::Up {
                            at: now,
                            latency_ms,
                        },
                    );
                }
                Err(error) => {
                    if !still_current(&peers) {
                        log::debug!("skip stale heartbeat for {} ({url} changed)", peer.name);
                        continue;
                    }
                    let detail = format!("{error:#}");
                    if previous.is_up() || matches!(previous, Health::Unknown) {
                        log::warn!("auth system {} is unreachable: {detail}", peer.name);
                    }
                    peers.update_trust_push(&peer.name, |item| {
                        // 不可达时清空能力上报：避免拿旧的 supported_algs 去批准密钥切算法。
                        item.supported_algs.clear();
                        item.bundle_issuer_keys = None;
                        item.root_rotation = None;
                    });
                    peers.set_health(
                        &peer.name,
                        Health::Down {
                            at: now_secs(),
                            error: detail,
                        },
                    );
                }
            }
        }
    }
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
