//! HTTP 面。
//!
//! 端点：
//!
//! | 端点 | 语义 |
//! |---|---|
//! | `POST /api/v1/credentials` | 为程序创建凭据；**明文只在响应里出现一次** |
//! | `GET  /api/v1/credentials` | 列出已发放凭据（**永不含摘要与明文**） |
//! | `GET  /api/v1/credentials/{id}` | 单条 |
//! | `POST /api/v1/credentials/{id}/revoke` | 撤销（幂等） |
//! | `GET  /api/v1/policy` | 签发上限（页面拿它标出超限选项） |
//! | `GET  /api/v1/peers` | 列出认证系统 + **心跳状态** |
//! | `POST /api/v1/peers` | 新建认证系统（名称 / 主机名 / 收数地址） |
//! | `POST /api/v1/peers/{name}/enrollment-tickets` | 签一张**一次性**接入券 |
//! | `DELETE /api/v1/peers/{name}` | 删除一个认证系统（**不吊销**它已签发的凭据；名字进墓碑） |
//! | `GET  /enroll/{token}/join.sh` | 取出接入脚本（只有公开材料 + 券） |
//! | `GET  /enroll/{token}/peer` | 只读的认证系统登记信息（收数地址 / 角色 / 证书名；**不消耗**券） |
//! | `GET  /enroll/{token}/bundle` | 自注册所需的公开材料（client CA / 验签公钥；**不消耗**券） |
//! | `POST /enroll/{token}/certificate` | X 交 CSR 换自己的服务器证书（**兑现券**） |
//! | `GET  /healthz` / `GET /version` | 探针 |
//!
//! 人身份由**本服务自己验**（`server.mode`），**永不从请求头取身份**：
//!
//!   - `token`（发布态）：页面输口令 → `Authorization: Bearer <口令>`，配置里只存口令的 sha256；
//!   - `oidc`：留给用户中心 / 钉钉（本期未实现，写出来会拒启）。
//!
//! 人机面与接入面都可以再用 `trusted_peers` 收窄对端（空 = 不限）。
//! **两条不走人机认证**：取脚本、交 CSR。取它们的是 X（机器），它没有操作者；
//! 授权依据是 URL 里那张一次性券，且在兑现（`certificate`）时作废。
//!
//! 名字的划法：`/api/v1/peers*` 是**人在管理面**对资源做的事；`/enroll/{token}/*` 是
//! **机器拿着券**兑换的具体产物（`join.sh` / `certificate`）。两套鉴权不同，路径上也分得开。
//!
//! 私钥永远不上送：X 在本机生成密钥对，只交 CSR（只含公钥），本服务按 CSR 签。

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{ConnectInfo, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wist_auth::signing::SignatureAlgorithm;
use wist_auth::trust_bundle::{
    AnchorKind, AnchorSource, KeyPurpose, KeyStatus, certificate_dns_names, inspect_bundle_pem,
    timestamp_expired,
};

use crate::config::{AuthMode, Config};
use crate::error::ApiError;
use crate::issuer_keys::{IssuerKeyService, KeyError};
use crate::issuer_root_rotation::{RootRotationError, has_endpoint, rotate_root};
use crate::peers::{Health, NewPeer, Peer, PeerError, PeerRegistry};
use crate::store::{CredentialRecord, Store};
use crate::trust::{
    AnchorInput, AnchorMutation, BundleSigningKey, TrustError, TrustService, anchor_view,
};

const TOKEN_PREFIX: &str = "wcr_";

/// 请求里没给 `subject` 时用它（`wist-auth` 侧要求非空，而页面上不问）。
const DEFAULT_SUBJECT: &str = "default";

// 长度上限：都是人填的短文本，卡住它们只是不让一次请求往表/日志/推送体里塞兆级内容。
const MAX_PURPOSE_CHARS: usize = 200;
const MAX_SUBJECT_CHARS: usize = 128;
/// 与认证系统名（DNS label，≤ 63）对齐。
const MAX_AUDIENCE_CHARS: usize = 63;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub store: Arc<Store>,
    /// 推送（X）；未配置 `[push]` 时为 `None`（P2 人工分发）。
    pub push: Option<Arc<crate::push::Pusher>>,
    /// 一次性接入券（只活在内存里）。
    pub boarding: Arc<crate::onboarding::TicketStore>,
    /// 签 X 服务器证书的 CA（CA-S）；未配置接入时为 `None`。
    pub signer: Option<Arc<wist_pki::CertificateAuthority>>,
    /// 认证系统注册表（`state/peers.json`，运行期可变）。
    pub peers: Arc<PeerRegistry>,
    /// 信任锚 + trust bundle；启动时未配签名钥/存储仍可运行锚 API。
    pub trust: Option<Arc<TrustService>>,
    /// issuer keyset（配了 root key + signing_dir 时存在）。
    pub issuer_keys: Option<Arc<IssuerKeyService>>,
    /// 安全资源（集合 / 订阅者公钥 / 条目密文）。
    pub secrets: Arc<crate::secrets::SecretStore>,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(landing))
        .route("/healthz", get(healthz))
        .route("/version", get(version))
        // 页面右上角的三个版本号（页面 / 凭据服务 / 部署栈）：公开、无鉴权，
        // 与 /version 同一条口径；stack_version 由栈把 version.txt 挂进来。
        .route("/api/v1/version", get(crate::version::cred_version))
        .route(
            "/api/v1/credentials",
            get(list_credentials).post(create_credential),
        )
        .route("/api/v1/credentials/{id}", get(get_credential))
        .route("/api/v1/credentials/{id}/revoke", post(revoke_credential))
        // 重新投递：签发那一步推送失败（或 X 落盘丢了）时，人重新推一次。
        // 不是“续期”、也不改任何字段：同一摘要、同一 revision。
        .route(
            "/api/v1/credentials/{id}/redeliver",
            post(redeliver_credential),
        )
        // 签发上限：页面要用它把“1 年”这类超出上限的选项标出来，
        // 而不是选完被服务端静默压到 30 天。
        .route("/api/v1/policy", get(issue_policy))
        // 认证系统（peer）是资源；旧前缀 `/api/v1/onboarding/peers` 把资源藏在了过程词后面，
        // v0.4.1 起统一到 `/api/v1/peers`。旧路径保留**一版别名**：cred 与 cred-web 是两个
        // 镜像，灰度期页面可能还在调旧的；下个版本删。
        .route("/api/v1/peers", get(list_peers).post(create_peer))
        .route("/api/v1/peers/{name}/enrollment-tickets", post(mint_script))
        // 删除认证系统：只从注册表里去掉（不再推、不再探），它已签发的凭据**不**跟着吊销。
        .route("/api/v1/peers/{name}", delete(delete_peer))
        .route("/api/v1/peers/{name}/endpoint", post(set_peer_endpoint))
        // 安全资源（订阅者秘密）：集合 / 订阅者公钥 / 条目密文。
        .route("/api/v1/secret-collections", get(list_secret_collections))
        .route(
            "/api/v1/secret-collections/{name}",
            put(put_secret_collection).delete(delete_secret_collection),
        )
        .route(
            "/api/v1/secret-collections/{name}/items",
            get(list_secret_items),
        )
        .route(
            "/api/v1/secret-collections/{name}/items/{key}",
            get(get_secret_item)
                .put(put_secret_item)
                .delete(delete_secret_item),
        )
        .route(
            "/api/v1/secret-collections/{name}/items/{key}/redeliver",
            post(redeliver_secret_item),
        )
        .route("/api/v1/secret-keys", get(list_secret_keys))
        .route(
            "/api/v1/peers/{name}/secret-key",
            put(register_peer_secret_key),
        )
        // 手动拉取信任锚（与后台自动拉取共用同一执行路径；同步返回本轮结果）。
        .route(
            "/api/v1/peers/{name}/trust-anchors/pull",
            post(pull_peer_trust_anchors),
        )
        .route("/api/v1/secret-schemas", get(list_secret_schemas))
        .route(
            "/api/v1/peers/{name}/secret-schema/pull",
            post(pull_peer_secret_schema),
        )
        .route(
            "/api/v1/trust-anchors",
            get(list_trust_anchors).post(create_trust_anchor),
        )
        .route(
            "/api/v1/trust-anchors/{id}",
            get(get_trust_anchor)
                .put(replace_trust_anchor)
                .delete(delete_trust_anchor),
        )
        .route(
            "/api/v1/trust-anchors/{id}/enable",
            post(enable_trust_anchor),
        )
        .route(
            "/api/v1/trust-anchors/{id}/disable",
            post(disable_trust_anchor),
        )
        .route("/api/v1/trust-bundle", get(get_trust_bundle))
        .route(
            "/api/v1/trust-bundle/settings",
            get(get_trust_bundle_settings).put(put_trust_bundle_settings),
        )
        .route(
            "/api/v1/issuer-keys",
            get(list_issuer_keys).post(create_issuer_key),
        )
        .route(
            "/api/v1/issuer-keys/{kid}/activate",
            post(activate_issuer_key),
        )
        .route(
            "/api/v1/issuer-keys/rotate-trust-bundle",
            post(rotate_trust_bundle_key),
        )
        // 只加新 root（双签 keyset）：不检查 peer、不等确认。
        .route("/api/v1/issuer-keys/roots", post(add_issuer_root))
        .route("/api/v1/issuer-keys/rotate-root", post(rotate_issuer_root))
        .route("/api/v1/issuer-keys/{kid}/retire", post(retire_issuer_key))
        .route(
            "/api/v1/onboarding/peers",
            get(list_peers).post(create_peer),
        )
        .route("/api/v1/onboarding/peers/{name}/script", post(mint_script))
        .route(
            "/api/v1/onboarding/peers/{name}/endpoint",
            post(set_peer_endpoint),
        )
        // 机器面：券自证。`join.sh` 可重复取（只有公开材料），真正的一次性在 `certificate`。
        // 注意：**不在 /api 下**，入口 nginx 对这一层关掉 basic auth（取它们的是机器）。
        // 券寿命 ≤ 1h 且一次即废，所以换名字不需要兼容别名。
        .route("/enroll/{token}/join.sh", get(fetch_script))
        // 自注册（`cred-peer` 初始化）所需的公开材料：与 `join.sh` 同权（券授权、不消耗）。
        .route("/enroll/{token}/bundle", get(enroll_bundle))
        // 服务侧上报自己的证书/CA（券授权、不消耗；一律落候选 enabled=false）。
        .route(
            "/enroll/{token}/trust-anchors",
            post(report_enroll_trust_anchor),
        )
        // 只读的登记事实：接入前确认 cred 侧的收数地址 / 角色 / 证书名，不烧券。
        .route("/enroll/{token}/peer", get(enroll_peer_info))
        .route("/enroll/{token}/certificate", post(enroll_peer))
        // 未匹配路由 / 方法不对也走同一个信封：页面只认 `error.code`，不该为它们开分支。
        .fallback(unknown_route)
        .method_not_allowed_fallback(method_not_allowed)
        .with_state(state)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRequest {
    /// 调用方身份（X 验完之后记录的就是它）。
    ///
    /// **可选**：页面上不问；不给时用 `audience` 填 —— `wist-auth` 侧要求非空。
    #[serde(default)]
    subject: String,
    /// 为什么要这把钥匙；会进审计。
    purpose: String,
    roles: Vec<String>,
    #[serde(default)]
    resources: BTreeMap<String, Vec<String>>,
    /// 这条凭据只对哪个 X 有效。
    audience: String,
    /// 应急凭据：上限按 `break_glass_max_ttl_seconds` 算。
    #[serde(default)]
    break_glass: bool,
    #[serde(default)]
    ttl_seconds: Option<u64>,
}

async fn healthz() -> impl IntoResponse {
    Json(json!({ "status": "ok" }))
}

/// 根路径自述：本服务只有 API，没有页面（避免“浏览器打开一片空白”被当成挂了）。
async fn landing() -> impl IntoResponse {
    Json(json!({
        "service": "wist-cred",
        "version": env!("CARGO_PKG_VERSION"),
        "note": "API only; the management page is served by wist-cred-web",
        "endpoints": [
            "GET  /healthz",
            "GET  /version",
            "GET  /api/v1/version",
            "GET  /api/v1/credentials",
            "POST /api/v1/credentials",
            "GET  /api/v1/credentials/{id}",
            "POST /api/v1/credentials/{id}/revoke",
            "POST /api/v1/credentials/{id}/redeliver",
            "GET  /api/v1/policy",
            "GET  /api/v1/peers",
            "POST /api/v1/peers",
            "POST /api/v1/peers/{name}/endpoint",
            "POST /api/v1/peers/{name}/trust-anchors/pull",
            "DELETE /api/v1/peers/{name}",
            "POST /api/v1/peers/{name}/enrollment-tickets",
            "GET  /api/v1/trust-anchors",
            "POST /api/v1/trust-anchors",
            "GET  /api/v1/trust-anchors/{id}",
            "PUT  /api/v1/trust-anchors/{id}",
            "DELETE /api/v1/trust-anchors/{id}",
            "POST /api/v1/trust-anchors/{id}/enable",
            "POST /api/v1/trust-anchors/{id}/disable",
            "GET  /api/v1/trust-bundle",
            "GET  /api/v1/issuer-keys",
            "POST /api/v1/issuer-keys",
            "POST /api/v1/issuer-keys/{kid}/activate",
            "POST /api/v1/issuer-keys/rotate-trust-bundle",
            "POST /api/v1/issuer-keys/roots",
            "POST /api/v1/issuer-keys/rotate-root",
            "POST /api/v1/issuer-keys/{kid}/retire",
            "GET  /enroll/{token}/join.sh",
            "GET  /enroll/{token}/peer",
            "GET  /enroll/{token}/bundle",
            "POST /enroll/{token}/trust-anchors",
            "POST /enroll/{token}/certificate",
        ],
        "auth": "requests under /api/v1 need `Authorization: Bearer <password>` in token mode \
                 (the page asks for it) \
                 — except GET /api/v1/version (probe: no credentials) and the /enroll/{token}/… family, \
                 which is authorised by the one-time ticket itself \
                 (join.sh / peer / bundle: re-fetchable, certificate: single use)",
    }))
}

async fn version(State(state): State<AppState>) -> impl IntoResponse {
    Json(json!({
        "name": "wist-cred",
        "version": env!("CARGO_PKG_VERSION"),
        "mode": mode_name(state.config.server.mode),
        "push": state.push.is_some(),
        "peers": state.peers.list().len(),
        "onboarding_signing": state.signer.is_some(),
        "heartbeat_enabled": state.config.onboarding.heartbeat_seconds > 0,
    }))
}

// ── 认证系统（onboarding）────────────────────────────────────────────────

/// 列出认证系统。**只有元数据与心跳状态**，材料一概不出。
async fn list_peers(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(denied) = authorize(&state.config, peer, &headers) {
        return denied.into_response();
    }
    let peers: Vec<Value> = state
        .peers
        .list()
        .iter()
        .map(|item| {
            peer_view(
                item,
                &state.peers.health(&item.name),
                &state.peers.trust_push(&item.name),
                &state.peers.trust_anchor_pull(&item.name),
                &state.peers.secret_schema_pull(&item.name),
            )
        })
        .collect();
    Json(json!({
        "peers": peers,
        "script_ttl_seconds": state.config.onboarding.script_ttl_seconds,
        "heartbeat_seconds": state.config.onboarding.heartbeat_seconds,
        // 能不能接入，看前面两件事备齐了没有。
        "enabled": state.signer.is_some() && state.config.onboarding.client_ca.is_some(),
        "push_enabled": state.push.is_some(),
    }))
    .into_response()
}

fn peer_view(
    peer: &Peer,
    health: &Health,
    trust_push: &crate::peers::TrustPushStatus,
    trust_anchor_pull: &crate::peers::TrustAnchorPullStatus,
    secret_schema_pull: &crate::peers::SecretSchemaPullStatus,
) -> Value {
    let (state, last_seen_at, latency_ms, last_error) = match health {
        // 不是“还没探过”，而是**永远探不到**：没有地址就没法探、也没法推。
        // 必须说成一条可处理的错误 —— 否则它会安静地停在“未探测”，
        // 和“刚建好、等第一次心跳”长得一模一样（这正是之前藏起来的那个问题）。
        Health::NoEndpoint => (
            "no_endpoint",
            None,
            None,
            Some(
                "没有收数地址：cred 不会探它、也不会给它推送，凭据签发后不会送达。\
                 补上地址后下一轮心跳才会开始。"
                    .to_string(),
            ),
        ),
        Health::Unknown => ("unknown", None, None, None),
        Health::Up { at, latency_ms } => ("up", Some(*at), Some(*latency_ms), None),
        Health::Down { at, error } => ("down", Some(*at), None, Some(error.clone())),
    };
    json!({
        "name": peer.name,
        "host": peer.host,
        "endpoint": peer.endpoint,
        "probe_url": peer.probe_url(),
        "roles": peer.roles,
        "install_dir": peer.install_dir,
        "config_path": peer.config_path,
        "restart_cmd": peer.restart_cmd,
        "created_at": peer.created_at,
        "created_by": peer.created_by,
        "health": state,
        "last_seen_at": last_seen_at,
        "latency_ms": latency_ms,
        "last_error": last_error,
        "trust_bundle": {
            "supported": trust_push.supported,
            "bundle_issuer_keys": trust_push.bundle_issuer_keys,
            "last_applied_revision": trust_push.last_applied_revision,
            "last_error": trust_push.last_error,
            "last_attempt_at": trust_push.last_attempt_at,
        },
        "issuer_keys": {
            "generation": trust_push.issuer_keys_generation,
            "supported_algs": trust_push.supported_algs,
            "root_rotation": trust_push.root_rotation,
            "last_error": trust_push.issuer_keys_error,
        },
        "trust_anchors": {
            "supported": trust_anchor_pull.supported,
            "remote_revision": trust_anchor_pull.remote_revision,
            "last_applied_revision": trust_anchor_pull.last_applied_revision,
            "anchors": trust_anchor_pull.anchors,
            "last_attempt_at": trust_anchor_pull.last_attempt_at,
            "last_success_at": trust_anchor_pull.last_success_at,
            "last_error": trust_anchor_pull.last_error,
            "last_trigger": trust_anchor_pull.last_trigger,
        },
        "secret_schema": {
            "supported": secret_schema_pull.supported,
            "remote_revision": secret_schema_pull.remote_revision,
            "last_applied_revision": secret_schema_pull.last_applied_revision,
            "collections": secret_schema_pull.collections,
            "last_attempt_at": secret_schema_pull.last_attempt_at,
            "last_success_at": secret_schema_pull.last_success_at,
            "last_error": secret_schema_pull.last_error,
            "last_trigger": secret_schema_pull.last_trigger,
        },
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreatePeerRequest {
    /// 名称：页面显示、凭证的 audience、推数时的对端标识。
    name: String,
    /// 可选：收数地址（`https://…`）。自注册（`cred-peer` 初始化）会带着它进来；
    /// 也可以直接在这里给（种子 / 迁移）。
    #[serde(default)]
    endpoint: Option<String>,
    /// 可选：主机名（证书 SAN）。不给就从地址里取。
    #[serde(default)]
    host: Option<String>,
    /// 可选：心跳探测地址；缺省由 endpoint 推到同源 `/healthz`。
    #[serde(default)]
    healthz: Option<String>,
    /// 可选：这个系统能验的角色。平常由它登记时上报。
    #[serde(default)]
    roles: Vec<String>,
}

/// 新建一个认证系统。落 `state/peers.json`，**不需要改配置、不需要重启**。
async fn create_peer(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CreatePeerRequest>,
) -> Response {
    let operator = match authorize(&state.config, peer, &headers) {
        Ok(operator) => operator,
        Err(denied) => return denied.into_response(),
    };

    // 没有签发 CA 就没有接入能力：建一个永远登记不了的系统只会误导人。
    if state.signer.is_none() || state.config.onboarding.client_ca.is_none() {
        return enrollment_disabled("this deployment has no signing CA / client CA configured");
    }

    let input = NewPeer {
        name: body.name,
        host: body.host,
        endpoint: body.endpoint,
        healthz: body.healthz,
        roles: body.roles,
        // 建的时候不填：接入落点是后续在页面上改的（与“只填名称”同一取向）。
        config_path: None,
        install_dir: None,
        restart_cmd: None,
    };
    match state.peers.create(input, &operator) {
        Ok(created) => {
            log::info!(
                "peer created: name={} host={:?} endpoint={:?} by={operator}",
                created.name,
                created.host,
                created.endpoint
            );
            (
                StatusCode::CREATED,
                // 建完就按注册表算一次状态：没给地址的新 peer 应立刻显示 no_endpoint，
                // 而不是先报告一个乐观的 unknown。
                Json(peer_view(
                    &created,
                    &state.peers.health(&created.name),
                    &state.peers.trust_push(&created.name),
                    &state.peers.trust_anchor_pull(&created.name),
                    &state.peers.secret_schema_pull(&created.name),
                )),
            )
                .into_response()
        }
        Err(PeerError::BadRequest(message)) => {
            err(StatusCode::BAD_REQUEST, "invalid_peer", message)
        }
        // `create` 不会返回 NotFound（它正在建），保持穷举。
        Err(PeerError::NotFound(_)) => err(
            StatusCode::NOT_FOUND,
            "unknown_peer",
            "no auth system named by this request",
        ),
        Err(PeerError::Conflict(message)) => err(StatusCode::CONFLICT, "peer_conflict", message),
        Err(PeerError::Store(message)) => {
            log::error!("peer store failed: {message}");
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "store_unavailable",
                "failed to persist the peer",
            )
        }
    }
}

/// 手动触发一次信任锚拉取（同步返回本轮结果；与后台自动拉取走同一条 `trust_pull::pull_peer`）。
async fn pull_peer_trust_anchors(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Response {
    if let Err(denied) = authorize(&state.config, peer, &headers) {
        return denied.into_response();
    }
    if !state.peers.contains(&name) {
        return err(
            StatusCode::NOT_FOUND,
            "unknown_peer",
            format!("no auth system named {name:?}"),
        );
    }
    let Some(trust) = state.trust.as_ref() else {
        return trust_unavailable();
    };
    let Some(pusher) = state.push.as_ref() else {
        return err(
            StatusCode::SERVICE_UNAVAILABLE,
            "push_not_configured",
            "pulling trust anchors needs the mTLS client ([push]) configured",
        );
    };
    match crate::trust_pull::pull_peer(pusher, &state.peers, trust, &name, "manual").await {
        Ok(outcome) => Json(crate::trust_pull::outcome_json(&name, &outcome)).into_response(),
        Err(crate::trust_pull::PullError::NoEndpoint) => err(
            StatusCode::CONFLICT,
            "peer_has_no_endpoint",
            format!("auth system {name:?} has no registered endpoint to pull from"),
        ),
        Err(crate::trust_pull::PullError::Unsupported(detail)) => err(
            StatusCode::CONFLICT,
            "trust_anchors_pull_unsupported",
            detail,
        ),
        Err(
            crate::trust_pull::PullError::InvalidResponse(detail)
            | crate::trust_pull::PullError::Failed(detail),
        ) => err(StatusCode::BAD_GATEWAY, "trust_anchors_pull_failed", detail),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetEndpointRequest {
    /// `null` / 空串 = **撤销地址**（随后不探、不推，也不能接入）。
    #[serde(default)]
    endpoint: Option<String>,
}

/// 改收数地址（或清空 = 撤销）。改完下一轮心跳就会去探新地址。
async fn set_peer_endpoint(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
    Json(body): Json<SetEndpointRequest>,
) -> Response {
    let operator = match authorize(&state.config, peer, &headers) {
        Ok(operator) => operator,
        Err(denied) => return denied.into_response(),
    };
    match state.peers.set_endpoint(&name, body.endpoint.as_deref()) {
        Ok(updated) => {
            log::info!(
                "peer endpoint updated: name={} endpoint={:?} by={operator}",
                updated.name,
                updated.endpoint
            );
            if updated.endpoint.is_some() {
                // 换地址 = 换了一个拉取对象：旧错误 / 支持结论 / 抑制记录全部作废。
                state.peers.update_trust_anchor_pull(&updated.name, |item| {
                    *item = crate::peers::TrustAnchorPullStatus::default();
                    item.needs_pull = true;
                });
            }
            Json(peer_view(
                &updated,
                &state.peers.health(&updated.name),
                &state.peers.trust_push(&updated.name),
                &state.peers.trust_anchor_pull(&updated.name),
                &state.peers.secret_schema_pull(&updated.name),
            ))
            .into_response()
        }
        Err(PeerError::BadRequest(message)) => {
            err(StatusCode::BAD_REQUEST, "invalid_peer", message)
        }
        Err(PeerError::NotFound(_)) => err(
            StatusCode::NOT_FOUND,
            "unknown_peer",
            format!("no auth system named {name:?}"),
        ),
        Err(PeerError::Conflict(message)) => err(StatusCode::CONFLICT, "peer_conflict", message),
        Err(PeerError::Store(message)) => {
            log::error!("peer store failed: {message}");
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "store_unavailable",
                "failed to persist the peer",
            )
        }
    }
}

/// 删除一个认证系统（`DELETE /api/v1/peers/{name}`）。
///
/// 只从注册表里去掉：它不再被推送、不再被探活；**已签发的凭据不撤销** ——
/// cred 不持有"吊销整套系统"的概念，要停用请逐条撤销。名字会进墓碑，
/// 这样同名的部署种子在重启后不会把它"复活"（见 `peers::FileData::removed`）。
async fn delete_peer(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Response {
    let operator = match authorize(&state.config, peer, &headers) {
        Ok(operator) => operator,
        Err(denied) => return denied.into_response(),
    };
    match state.peers.remove(&name) {
        Ok(removed) => {
            log::info!("peer deleted: name={} by={operator}", removed.name);
            Json(json!({ "removed": removed.name })).into_response()
        }
        Err(PeerError::NotFound(_)) => err(
            StatusCode::NOT_FOUND,
            "unknown_peer",
            format!("no auth system named {name:?}"),
        ),
        Err(PeerError::Store(message)) => {
            log::error!("peer store failed: {message}");
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "store_unavailable",
                "failed to remove the auth system",
            )
        }
        Err(other) => err(StatusCode::BAD_REQUEST, "invalid_peer", other.to_string()),
    }
}

// ── 信任锚与 trust bundle ────────────────────────────────────────────────

const MAX_REASON_CHARS: usize = 200;

fn default_enabled() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnchorRequest {
    /// POST 必填；PUT 可省（以路径 id 为准）。
    #[serde(default)]
    id: String,
    kind: AnchorKind,
    service: String,
    #[serde(default)]
    hosts: Vec<String>,
    pem: String,
    #[serde(default = "default_enabled")]
    enabled: bool,
}

#[derive(Debug, Deserialize)]
struct AnchorQuery {
    #[serde(default)]
    include_pem: Option<bool>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ReasonQuery {
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BundleQuery {
    #[serde(default)]
    service: Option<String>,
    #[serde(default)]
    format: Option<String>,
}

fn reason_from(value: Option<String>) -> Result<String, Denied> {
    let reason = value.unwrap_or_default().trim().to_string();
    if reason.chars().count() > MAX_REASON_CHARS {
        return Err(Denied::new(
            StatusCode::BAD_REQUEST,
            "invalid_reason",
            format!("reason must be at most {MAX_REASON_CHARS} characters"),
        ));
    }
    Ok(reason)
}

/// trust bundle 签名钥未配置 / 信任锚服务未启用：**配置问题**，重试不会变好。
fn trust_unavailable() -> Response {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "trust_bundle_signing_unavailable",
        "trust bundle signing key is not configured; set [issue] trust_bundle_signing_key",
    )
    .with_retryable(false)
    .into_response()
}

fn trust_error_response(error: TrustError, anchor_id: Option<&str>) -> Response {
    let status = StatusCode::from_u16(error.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut api = ApiError::new(status, error.code(), error.to_string());
    if let Some(id) = anchor_id {
        api = api.with_field("id", id);
    }
    match &error {
        TrustError::PrivateKeyRejected => {
            api = api.with_field(
                "hint",
                "only certificate PEM is accepted; export it with `openssl x509 -in server.crt -out pub.pem`",
            );
        }
        TrustError::Conflict(_) => {
            api = api.with_field(
                "hint",
                "use PUT /api/v1/trust-anchors/{id} to explicitly replace an anchor",
            );
        }
        TrustError::SigningUnavailable | TrustError::Store(_) => {
            api = api.with_retryable(false);
        }
        _ => {}
    }
    if let TrustError::Store(detail) = &error {
        api = api.with_cause(detail.clone());
    }
    api.into_response()
}

fn anchor_mutation_response(
    mutation: AnchorMutation,
    now: i64,
    include_pem: bool,
    status: StatusCode,
) -> Response {
    let mut view = anchor_view(&mutation.anchor, now, include_pem);
    if let Some(object) = view.as_object_mut() {
        object.insert("revision".to_string(), json!(mutation.revision));
        object.insert("created".to_string(), json!(mutation.created));
        object.insert("deduplicated".to_string(), json!(mutation.deduplicated));
        if !mutation.warnings.is_empty() {
            object.insert("warnings".to_string(), json!(mutation.warnings));
        }
    }
    (status, Json(view)).into_response()
}

async fn list_trust_anchors(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<AnchorQuery>,
) -> Response {
    if let Err(denied) = authorize(&state.config, peer, &headers) {
        return denied.into_response();
    }
    let Some(trust) = state.trust.as_ref() else {
        return trust_unavailable();
    };
    let now = crate::trust::now_secs();
    let include_pem = query.include_pem.unwrap_or(false);
    let (revision, generated_at, anchors) = trust.list();
    let views: Vec<Value> = anchors
        .iter()
        .map(|anchor| anchor_view(anchor, now, include_pem))
        .collect();
    Json(json!({
        "revision": revision,
        "generated_at": generated_at,
        "anchors": views,
        "warnings": trust.warnings_now(),
    }))
    .into_response()
}

async fn get_trust_anchor(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(denied) = authorize(&state.config, peer, &headers) {
        return denied.into_response();
    }
    let Some(trust) = state.trust.as_ref() else {
        return trust_unavailable();
    };
    let Some(anchor) = trust.get(&id) else {
        return trust_error_response(TrustError::NotFound, Some(&id));
    };
    let (revision, _generated_at, _) = trust.list();
    let now = crate::trust::now_secs();
    let mut view = anchor_view(&anchor, now, true);
    if let Some(object) = view.as_object_mut() {
        object.insert("revision".to_string(), json!(revision));
    }
    Json(view).into_response()
}

async fn create_trust_anchor(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<AnchorQuery>,
    Json(body): Json<AnchorRequest>,
) -> Response {
    let operator = match authorize(&state.config, peer, &headers) {
        Ok(operator) => operator,
        Err(denied) => return denied.into_response(),
    };
    let reason = match reason_from(query.reason) {
        Ok(reason) => reason,
        Err(denied) => return denied.into_response(),
    };
    let Some(trust) = state.trust.as_ref() else {
        return trust_unavailable();
    };
    let id = body.id.clone();
    let input = AnchorInput {
        id: body.id,
        kind: body.kind,
        service: body.service,
        hosts: body.hosts,
        pem: body.pem,
        enabled: body.enabled,
    };
    match trust.create(input, &operator) {
        Ok(mutation) => {
            let status = if mutation.created {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            };
            log::info!(
                "event=TrustAnchorChanged action=create id={} created={} deduplicated={} operator={operator} reason={reason:?} revision={}",
                mutation.anchor.id,
                mutation.created,
                mutation.deduplicated,
                mutation.revision
            );
            anchor_mutation_response(mutation, crate::trust::now_secs(), false, status)
        }
        Err(error) => trust_error_response(error, Some(&id)),
    }
}

async fn replace_trust_anchor(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<AnchorQuery>,
    Json(body): Json<AnchorRequest>,
) -> Response {
    let operator = match authorize(&state.config, peer, &headers) {
        Ok(operator) => operator,
        Err(denied) => return denied.into_response(),
    };
    let reason = match reason_from(query.reason) {
        Ok(reason) => reason,
        Err(denied) => return denied.into_response(),
    };
    if !body.id.is_empty() && body.id != id {
        return err(
            StatusCode::BAD_REQUEST,
            "trust_anchor_invalid_pem",
            format!("body id {:?} does not match path id {id:?}", body.id),
        );
    }
    let Some(trust) = state.trust.as_ref() else {
        return trust_unavailable();
    };
    let input = AnchorInput {
        id: id.clone(),
        kind: body.kind,
        service: body.service,
        hosts: body.hosts,
        pem: body.pem,
        enabled: body.enabled,
    };
    match trust.replace(&id, input, &operator) {
        Ok(mutation) => {
            log::info!(
                "event=TrustAnchorChanged action=update id={} operator={operator} reason={reason:?} revision={}",
                mutation.anchor.id,
                mutation.revision
            );
            anchor_mutation_response(mutation, crate::trust::now_secs(), false, StatusCode::OK)
        }
        Err(error) => trust_error_response(error, Some(&id)),
    }
}

async fn toggle_trust_anchor(
    state: AppState,
    peer: SocketAddr,
    headers: HeaderMap,
    id: String,
    query: ReasonQuery,
    body: axum::body::Bytes,
    enabled: bool,
) -> Response {
    let operator = match authorize(&state.config, peer, &headers) {
        Ok(operator) => operator,
        Err(denied) => return denied.into_response(),
    };
    let mut reason = match reason_from(query.reason) {
        Ok(reason) => reason,
        Err(denied) => return denied.into_response(),
    };
    if reason.is_empty() && !body.is_empty() {
        #[derive(Deserialize)]
        struct ToggleBody {
            #[serde(default)]
            reason: Option<String>,
        }
        match serde_json::from_slice::<ToggleBody>(&body) {
            Ok(parsed) => match reason_from(parsed.reason) {
                Ok(parsed) => reason = parsed,
                Err(denied) => return denied.into_response(),
            },
            Err(error) => {
                return err(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    format!("invalid JSON body: {error}"),
                );
            }
        }
    }
    let Some(trust) = state.trust.as_ref() else {
        return trust_unavailable();
    };
    match trust.set_enabled(&id, enabled, &operator) {
        Ok(mutation) => {
            log::info!(
                "event=TrustAnchorChanged action={} id={} operator={operator} reason={reason:?} revision={}",
                if enabled { "enable" } else { "disable" },
                mutation.anchor.id,
                mutation.revision
            );
            anchor_mutation_response(mutation, crate::trust::now_secs(), false, StatusCode::OK)
        }
        Err(error) => trust_error_response(error, Some(&id)),
    }
}

async fn enable_trust_anchor(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<ReasonQuery>,
    body: axum::body::Bytes,
) -> Response {
    toggle_trust_anchor(state, peer, headers, id, query, body, true).await
}

async fn disable_trust_anchor(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<ReasonQuery>,
    body: axum::body::Bytes,
) -> Response {
    toggle_trust_anchor(state, peer, headers, id, query, body, false).await
}

async fn delete_trust_anchor(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<ReasonQuery>,
) -> Response {
    let operator = match authorize(&state.config, peer, &headers) {
        Ok(operator) => operator,
        Err(denied) => return denied.into_response(),
    };
    let reason = match reason_from(query.reason) {
        Ok(reason) => reason,
        Err(denied) => return denied.into_response(),
    };
    let Some(trust) = state.trust.as_ref() else {
        return trust_unavailable();
    };
    match trust.delete(&id, &operator) {
        Ok(mutation) => {
            log::info!(
                "event=TrustAnchorChanged action=delete id={} operator={operator} reason={reason:?} revision={}",
                mutation.anchor.id,
                mutation.revision
            );
            Json(json!({
                "id": mutation.anchor.id,
                "deleted": true,
                "revision": mutation.revision,
                "warnings": mutation.warnings,
            }))
            .into_response()
        }
        Err(error) => trust_error_response(error, Some(&id)),
    }
}

async fn list_issuer_keys(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(denied) = authorize(&state.config, peer, &headers) {
        return denied.into_response();
    }
    if let Some(service) = state.issuer_keys.as_ref() {
        return Json(service.view()).into_response();
    }
    let mut keys = Vec::new();
    if let Some(signing) = state.config.issue.signing_key.as_ref() {
        keys.push(json!({
            "kid": signing.kid(),
            "alg": signing.alg().as_str(),
            "purpose": ["credential"],
            "status": "active",
            "public_key": signing.public_hex(),
            "public_key_line": signing.public_line(),
        }));
    }
    if let Some(trust) = state.trust.as_ref()
        && let (Some(hex), Some(alg), Some(kid)) = (
            trust.signing_public_hex(),
            trust.signing_alg(),
            trust.signing_kid(),
        )
    {
        keys.push(json!({
            "kid": kid,
            "alg": alg.as_str(),
            "purpose": ["trust-bundle"],
            "status": "active",
            "public_key": hex,
            "public_key_line": format!("{}:{hex}", alg.as_str()),
        }));
    }
    Json(json!({ "generation": 0, "keys": keys })).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateIssuerKeyRequest {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    ttl_seconds: Option<u64>,
    #[serde(default)]
    purpose: Option<String>,
}

fn issuer_keys_unavailable() -> Response {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "issuer_keys_unavailable",
        "issuer keyset is not configured; set [issue] signing_dir and issuer_root_key",
    )
    .with_retryable(false)
    .into_response()
}

fn issuer_key_error(error: KeyError) -> Response {
    let status = StatusCode::from_u16(error.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut api = ApiError::new(status, error.code(), error.to_string());
    if matches!(error, KeyError::Store(_)) {
        api = api.with_retryable(false);
    }
    api.into_response()
}

fn issuer_key_view(key: &wist_auth::trust_bundle::IssuerPublicKey) -> Value {
    let mut value = serde_json::to_value(key).unwrap_or_else(|_| json!({}));
    if let Some(object) = value.as_object_mut() {
        let line = if key.alg == SignatureAlgorithm::Ed25519 {
            key.public_key.clone()
        } else {
            format!("{}:{}", key.alg.as_str(), key.public_key)
        };
        object.insert("public_key_line".to_string(), json!(line));
    }
    value
}

async fn create_issuer_key(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CreateIssuerKeyRequest>,
) -> Response {
    let operator = match authorize(&state.config, peer, &headers) {
        Ok(operator) => operator,
        Err(denied) => return denied.into_response(),
    };
    let Some(service) = state.issuer_keys.as_ref() else {
        return issuer_keys_unavailable();
    };
    let purpose = match body
        .purpose
        .as_deref()
        .map(str::trim)
        .filter(|purpose| !purpose.is_empty())
    {
        None | Some("credential") => KeyPurpose::Credential,
        Some("trust-bundle") => KeyPurpose::TrustBundle,
        Some(other) => {
            return err(
                StatusCode::BAD_REQUEST,
                "invalid_key_purpose",
                format!(
                    "purpose {other:?} is not supported; use \"credential\" or \"trust-bundle\""
                ),
            );
        }
    };
    let alg = match SignatureAlgorithm::parse(&body.alg) {
        Ok(alg) => alg,
        Err(error) => return err(StatusCode::BAD_REQUEST, "invalid_key_algorithm", error),
    };
    match service.create_key(alg, purpose, body.kid.as_deref(), body.ttl_seconds) {
        Ok(key) => {
            log::info!(
                "event=IssuerKeyCreated kid={} alg={} purpose={} operator={operator}",
                key.kid,
                alg.as_str(),
                purpose.as_str()
            );
            (
                StatusCode::CREATED,
                Json(json!({
                    "key": issuer_key_view(&key),
                    "generation": service.generation(),
                })),
            )
                .into_response()
        }
        Err(error) => issuer_key_error(error),
    }
}

async fn activate_issuer_key(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(kid): AxumPath<String>,
) -> Response {
    let operator = match authorize(&state.config, peer, &headers) {
        Ok(operator) => operator,
        Err(denied) => return denied.into_response(),
    };
    let Some(service) = state.issuer_keys.as_ref() else {
        return issuer_keys_unavailable();
    };
    let Some(target) = service.keyset().keys.into_iter().find(|key| key.kid == kid) else {
        return issuer_key_error(KeyError::NotFound);
    };
    let alg = target.alg;
    let purpose = if target.purpose.contains(&KeyPurpose::Credential) {
        KeyPurpose::Credential
    } else {
        KeyPurpose::TrustBundle
    };
    if alg != SignatureAlgorithm::Ed25519 {
        let unsupported: Vec<String> = state
            .peers
            .list()
            .into_iter()
            .filter(|item| {
                item.endpoint
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|endpoint| !endpoint.is_empty())
            })
            .filter(|item| {
                let status = state.peers.trust_push(&item.name);
                !status
                    .supported_algs
                    .iter()
                    .any(|reported| reported == alg.as_str())
            })
            .map(|item| item.name)
            .collect();
        if !unsupported.is_empty() {
            return ApiError::new(
                StatusCode::CONFLICT,
                "issuer_key_alg_unsupported_by_peer",
                format!(
                    "cannot activate {kid:?}: peers have not reported support for {}: {}",
                    alg.as_str(),
                    unsupported.join(", ")
                ),
            )
            .with_field("alg", alg.as_str())
            .with_field("peers", unsupported.join(","))
            .into_response();
        }
    }
    if purpose == KeyPurpose::TrustBundle && target.status == KeyStatus::Next {
        // 先确认所有在线 peer 已接受含新 next 钥的 keyset：旧版 peer 无法通过
        // keyset 热更新信任钥，切钥后会让它验不了新 bundle。
        let required_generation = service.generation();
        let pending: Vec<String> = state
            .peers
            .list()
            .into_iter()
            .filter(|item| {
                item.endpoint
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|endpoint| !endpoint.is_empty())
            })
            .filter(|item| {
                let status = state.peers.trust_push(&item.name);
                status.issuer_keys_unsupported_endpoint.is_some()
                    || status
                        .issuer_keys_generation
                        .is_none_or(|generation| generation < required_generation)
            })
            .map(|item| item.name)
            .collect();
        if !pending.is_empty() {
            return ApiError::new(
                StatusCode::CONFLICT,
                "issuer_keys_generation_not_acknowledged",
                format!(
                    "cannot activate trust-bundle key {kid:?}: peers have not acknowledged keyset generation {required_generation}: {}",
                    pending.join(", ")
                ),
            )
            .with_field("generation", required_generation.to_string())
            .with_field("peers", pending.join(","))
            .into_response();
        }
        let Some(material) = service.key_material(&kid) else {
            return issuer_key_error(KeyError::Conflict(format!(
                "private key for issuer key {kid:?} is not available on this node"
            )));
        };
        if let Some(trust) = state.trust.as_ref()
            && let Err(error) =
                trust.rotate_signing_key(BundleSigningKey::from_signing_key(&material))
        {
            return trust_error_response(error, None);
        }
    }
    match service.activate_key(&kid) {
        Ok(key) => {
            log::info!(
                "event=IssuerKeyActivated kid={} alg={} purpose={} operator={operator}",
                key.kid,
                alg.as_str(),
                purpose.as_str()
            );
            Json(json!({
                "key": issuer_key_view(&key),
                "generation": service.generation(),
            }))
            .into_response()
        }
        Err(error) => issuer_key_error(error),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RotateTrustBundleKeyRequest {
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    timeout_seconds: Option<u64>,
}

/// 一键轮换 trust-bundle 签名钥：生成 next → 等各 peer 确认 keyset 与算法支持 →
/// 热切换 bundle 签名钥并递增 trust revision → 激活 keyset（旧钥 retired）。
async fn rotate_trust_bundle_key(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<RotateTrustBundleKeyRequest>,
) -> Response {
    let operator = match authorize(&state.config, peer, &headers) {
        Ok(operator) => operator,
        Err(denied) => return denied.into_response(),
    };
    let Some(service) = state.issuer_keys.as_ref() else {
        return issuer_keys_unavailable();
    };
    if state.trust.is_none() {
        return trust_unavailable();
    }

    let requested_kid = body
        .kid
        .as_deref()
        .map(str::trim)
        .filter(|kid| !kid.is_empty());
    let key = if let Some(kid) = requested_kid
        && let Some(existing) = service
            .keyset()
            .keys
            .into_iter()
            .find(|item| item.kid == kid)
    {
        if !existing.purpose.contains(&KeyPurpose::TrustBundle)
            || existing.status != KeyStatus::Next
        {
            return issuer_key_error(KeyError::Conflict(format!(
                "issuer key {kid:?} exists but is not a next trust-bundle key"
            )));
        }
        existing
    } else {
        match service.create_key(
            SignatureAlgorithm::EcdsaP384Sha384,
            KeyPurpose::TrustBundle,
            requested_kid,
            None,
        ) {
            Ok(key) => key,
            Err(error) => return issuer_key_error(error),
        }
    };
    let kid = key.kid.clone();
    let required_generation = service.generation();
    let timeout = Duration::from_secs(body.timeout_seconds.unwrap_or(180).clamp(1, 900));
    let started = std::time::Instant::now();
    loop {
        let pending: Vec<String> = state
            .peers
            .list()
            .into_iter()
            .filter(has_endpoint)
            .filter(|item| {
                let status = state.peers.trust_push(&item.name);
                status.issuer_keys_unsupported_endpoint.is_some()
                    || status
                        .issuer_keys_generation
                        .is_none_or(|generation| generation < required_generation)
            })
            .map(|item| item.name)
            .collect();
        if pending.is_empty() {
            break;
        }
        if started.elapsed() >= timeout {
            return ApiError::new(
                StatusCode::CONFLICT,
                "issuer_key_rotation_timeout",
                format!(
                    "cannot rotate trust-bundle key {kid:?}: peers have not acknowledged keyset generation {required_generation}: {}",
                    pending.join(", ")
                ),
            )
            .with_field("kid", kid.clone())
            .with_field("generation", required_generation.to_string())
            .with_field("peers", pending.join(","))
            .into_response();
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    let Some(material) = service.key_material(&kid) else {
        return issuer_key_error(KeyError::Conflict(format!(
            "private key for issuer key {kid:?} is not available on this node"
        )));
    };
    if let Some(trust) = state.trust.as_ref()
        && let Err(error) = trust.rotate_signing_key(BundleSigningKey::from_signing_key(&material))
    {
        return trust_error_response(error, None);
    }
    match service.activate_key(&kid) {
        Ok(activated) => {
            log::info!(
                "event=IssuerKeyRotated kid={} purpose=trust-bundle operator={operator} generation={}",
                activated.kid,
                service.generation()
            );
            Json(json!({
                "rotated": true,
                "key": issuer_key_view(&activated),
                "generation": service.generation(),
            }))
            .into_response()
        }
        Err(error) => issuer_key_error(error),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AddIssuerRootRequest {
    #[serde(default)]
    kid: Option<String>,
}

/// 增加一个新的 issuer root（旧+新双签 keyset，并在 roots 元数据里带上新公钥）。
///
/// 这一步**不检查 peer、不等确认**：旧 root 仍在 active 集合，正在验签的验证方不受影响。
/// 「收缩到只信新 root」才需要 peer 确认（`POST /api/v1/issuer-keys/rotate-root`）。
/// 已有 pending 的新 root 时幂等返回它（HTTP 200；新加返回 201）。
async fn add_issuer_root(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<AddIssuerRootRequest>,
) -> Response {
    let operator = match authorize(&state.config, peer, &headers) {
        Ok(operator) => operator,
        Err(denied) => return denied.into_response(),
    };
    let Some(service) = state.issuer_keys.as_ref() else {
        return issuer_keys_unavailable();
    };
    let was_pending = service.pending_root_rotation();
    match service.ensure_root_rotation(body.kid.as_deref()) {
        Ok(rotation) => {
            let added = was_pending.as_deref() != Some(rotation.kid.as_str());
            log::info!(
                "event=IssuerRootAdded kid={} generation={} added={} operator={operator}",
                rotation.kid,
                rotation.generation,
                added
            );
            let status = if added {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            };
            (
                status,
                Json(json!({
                    "kid": rotation.kid,
                    "added": added,
                    "generation": rotation.generation,
                    "roots": rotation.roots,
                    "public_key_line": rotation.public_line,
                    "root_kids": service.root_kids(),
                    "root_rotation_pending": rotation.pending_new_kid,
                    "root_rotation_phase": service.root_rotation_phase(),
                })),
            )
                .into_response()
        }
        Err(error) => issuer_key_error(error),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RotateIssuerRootRequest {
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    timeout_seconds: Option<u64>,
}

/// 手动触发 issuer root 轮换（异步任务）。
///
/// 立即返回 202（`started=true`），后台任务继续：先把新 root 加上（双签 keyset），
/// 再等依赖 keyset 的认证系统确认，然后收缩旧 root。进度/结果从
/// `GET /api/v1/issuer-keys` 读（`root_rotation_running` / `root_rotation_phase` /
/// `root_rotation_pending` / `root_rotation_last_error` / `root_rotations`）。
async fn rotate_issuer_root(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<RotateIssuerRootRequest>,
) -> Response {
    let operator = match authorize(&state.config, peer, &headers) {
        Ok(operator) => operator,
        Err(denied) => return denied.into_response(),
    };
    let Some(service) = state.issuer_keys.as_ref() else {
        return issuer_keys_unavailable();
    };
    let timeout = Duration::from_secs(body.timeout_seconds.unwrap_or(180).clamp(1, 900));
    let Some(guard) = service.try_start_rotation() else {
        return ApiError::new(
            StatusCode::CONFLICT,
            "root_rotation_in_progress",
            "an issuer root rotation is already running; wait for it to finish and retry",
        )
        .with_field("phase", service.root_rotation_phase())
        .with_field(
            "pending",
            service.pending_root_rotation().unwrap_or_default(),
        )
        .into_response();
    };
    let kid = body.kid;
    let state_bg = state.clone();
    let operator_bg = operator.clone();
    let kid_bg = kid.clone();
    let timeout_secs = timeout.as_secs();
    tokio::spawn(async move {
        let _running = guard;
        match rotate_root(
            &state_bg,
            kid_bg.as_deref(),
            timeout,
            "manual",
            Some(&operator_bg),
        )
        .await
        {
            Ok(done) => log::info!(
                "event=IssuerRootRotated kid={} generation={} removed={:?} operator={operator_bg}",
                done.kid,
                done.generation,
                done.removed_roots
            ),
            Err(RootRotationError::Unavailable) => {
                log::warn!("event=IssuerRootRotationSkipped reason=issuer_keys_unavailable");
            }
            Err(error) => {
                log::warn!(
                    "event=IssuerRootRotationFailed error={} operator={operator_bg}",
                    error.summary()
                );
            }
        }
    });
    (
        StatusCode::ACCEPTED,
        Json(json!({
            "started": true,
            "status": "running",
            "kid": kid,
            "timeout_seconds": timeout_secs,
            "root_rotation_running": true,
            "root_rotation_pending": service.pending_root_rotation(),
            "root_rotation_phase": service.root_rotation_phase(),
        })),
    )
        .into_response()
}

async fn retire_issuer_key(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(kid): AxumPath<String>,
) -> Response {
    let operator = match authorize(&state.config, peer, &headers) {
        Ok(operator) => operator,
        Err(denied) => return denied.into_response(),
    };
    let Some(service) = state.issuer_keys.as_ref() else {
        return issuer_keys_unavailable();
    };
    match service.retire_key(&kid) {
        Ok(key) => {
            log::info!("event=IssuerKeyRetired kid={} operator={operator}", key.kid);
            Json(json!({
                "key": issuer_key_view(&key),
                "generation": service.generation(),
            }))
            .into_response()
        }
        Err(error) => issuer_key_error(error),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustBundleSettingsRequest {
    include_issuer_keys_in_bundle: bool,
}

async fn get_trust_bundle_settings(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(denied) = authorize(&state.config, peer, &headers) {
        return denied.into_response();
    }
    let Some(trust) = state.trust.as_ref() else {
        return trust_unavailable();
    };
    Json(json!({
        "include_issuer_keys_in_bundle": trust.include_issuer_keys_in_bundle(),
        "issuer_keys_available": trust.issuer_keys_available(),
        "issuer_keys_generation": trust.issuer_keys_generation(),
        "revision": trust.list().0,
    }))
    .into_response()
}

async fn put_trust_bundle_settings(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<TrustBundleSettingsRequest>,
) -> Response {
    let operator = match authorize(&state.config, peer, &headers) {
        Ok(operator) => operator,
        Err(denied) => return denied.into_response(),
    };
    let Some(trust) = state.trust.as_ref() else {
        return trust_unavailable();
    };
    match trust.set_include_issuer_keys_in_bundle(body.include_issuer_keys_in_bundle) {
        Ok(revision) => {
            log::info!(
                "event=TrustBundleSettingsChanged operator={operator} include_issuer_keys_in_bundle={} revision={:?}",
                body.include_issuer_keys_in_bundle,
                revision
            );
            Json(json!({
                "include_issuer_keys_in_bundle": trust.include_issuer_keys_in_bundle(),
                "changed": revision.is_some(),
                "revision": revision.unwrap_or_else(|| trust.list().0),
            }))
            .into_response()
        }
        Err(error) => trust_error_response(error, None),
    }
}

async fn get_trust_bundle(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<BundleQuery>,
) -> Response {
    if let Err(denied) = authorize(&state.config, peer, &headers) {
        return denied.into_response();
    }
    let service = match query
        .service
        .as_deref()
        .map(str::trim)
        .filter(|service| !service.is_empty())
    {
        Some(service) => {
            if !crate::trust::is_valid_name(service) {
                return err(
                    StatusCode::BAD_REQUEST,
                    "invalid_service",
                    format!("service {service:?} is invalid"),
                );
            }
            Some(service.to_string())
        }
        None => None,
    };
    let format = query.format.as_deref().unwrap_or("").trim();
    let summary = match format {
        "" | "full" | "bundle" => false,
        "summary" => true,
        other => {
            return err(
                StatusCode::BAD_REQUEST,
                "invalid_format",
                format!("unknown format {other:?}; use summary"),
            );
        }
    };
    let Some(trust) = state.trust.as_ref() else {
        return trust_unavailable();
    };
    let now = crate::trust::now_secs();
    match trust.bundle(service.as_deref(), now) {
        Ok((bundle, etag)) => {
            let mut out = HeaderMap::new();
            if let Ok(value) = HeaderValue::from_str(&etag) {
                out.insert(header::ETAG, value);
            }
            out.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            let matched = headers
                .get(header::IF_NONE_MATCH)
                .and_then(|value| value.to_str().ok())
                .map(|value| {
                    let value = value.trim();
                    value == "*" || value.trim_start_matches("W/") == etag
                })
                .unwrap_or(false);
            if matched {
                return (StatusCode::NOT_MODIFIED, out).into_response();
            }
            if summary {
                let anchors: Vec<Value> = bundle
                    .anchors
                    .iter()
                    .map(|anchor| {
                        json!({
                            "id": anchor.id,
                            "kind": anchor.kind,
                            "service": anchor.service,
                            "hosts": anchor.hosts,
                            "sha256": anchor.sha256,
                            "subject": anchor.subject,
                            "not_after": anchor.not_after,
                            "expired": timestamp_expired(&anchor.not_after, now),
                        })
                    })
                    .collect();
                let issuer_key = json!({
                    "kid": trust.signing_kid(),
                    "alg": trust.signing_alg().map(|alg| alg.as_str()),
                });
                let issuer_keys = bundle.issuer_keys.as_ref().map(|keyset| {
                    let keys: Vec<Value> = keyset
                        .keys
                        .iter()
                        .map(|key| {
                            json!({
                                "kid": key.kid,
                                "alg": key.alg,
                                "purpose": key.purpose,
                                "status": key.status,
                                "not_after": key.not_after,
                            })
                        })
                        .collect();
                    json!({
                        "generation": keyset.generation,
                        "keys": keys,
                        "signatures": keyset.signatures.len(),
                    })
                });
                return (
                    StatusCode::OK,
                    out,
                    Json(json!({
                        "revision": bundle.revision,
                        "generated_at": bundle.generated_at,
                        "issuer": bundle.issuer,
                        "service": service,
                        "issuer_key": issuer_key,
                        "include_issuer_keys_in_bundle": trust.include_issuer_keys_in_bundle(),
                        "issuer_keys": issuer_keys,
                        "anchors": anchors,
                    })),
                )
                    .into_response();
            }
            (StatusCode::OK, out, Json(bundle)).into_response()
        }
        Err(error) => trust_error_response(error, None),
    }
}

pub(crate) fn candidate_id_for_peer(service: &str) -> String {
    let mut out = String::from("peer-");
    for ch in service.chars() {
        let ch = ch.to_ascii_lowercase();
        out.push(
            if ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '.' | '_' | '-') {
                ch
            } else {
                '-'
            },
        );
    }
    out.truncate(64);
    out
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportAnchorRequest {
    #[serde(default)]
    id: Option<String>,
    kind: AnchorKind,
    pem: String,
}

/// 服务侧持券上报证书/CA：**不消耗券**，一律落候选 `enabled=false`；
/// 只能报自己的身份（`service = ticket.peer`、`hosts = [peer.host]`），
/// `peer.host` 必须已登记且出现在证书 SAN 里（禁止从 SAN 回填）。
async fn report_enroll_trust_anchor(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    AxumPath(token): AxumPath<String>,
    Json(body): Json<ReportAnchorRequest>,
) -> Response {
    if peer_denied(&state.config, peer.ip()) {
        log::warn!("untrusted peer tried to report a trust anchor: {peer}");
        return err(
            StatusCode::UNAUTHORIZED,
            "untrusted_peer",
            "peer is not in server.trusted_peers",
        );
    }
    let Some(ticket) = state.boarding.peek(&token) else {
        return err(
            StatusCode::GONE,
            "script_link_expired",
            "this onboarding link is unknown, expired, or already used; mint a new one",
        );
    };
    let Some(target) = state.peers.get(&ticket.peer) else {
        return err(
            StatusCode::GONE,
            "script_link_expired",
            "this onboarding link is no longer usable",
        );
    };
    let Some(trust) = state.trust.as_ref() else {
        return trust_unavailable();
    };
    let Some(host) = target
        .host
        .as_deref()
        .map(str::trim)
        .filter(|host| !host.is_empty())
    else {
        return err(
            StatusCode::CONFLICT,
            "trust_anchor_host_unregistered",
            format!(
                "auth system {:?} has no registered host; register its host before reporting trust anchors",
                target.name
            ),
        );
    };
    let host = host.to_ascii_lowercase();
    // 叶子证书必须确实是给这台已登记主机的（SAN 必须包含 peer.host）。
    // CA 证书（如站点私有 Control Center CA）通常没有 SAN，不能拿这条卡它：
    // CA 仍只能落候选 `enabled=false`（管理员启用才进 trust bundle），归属由
    // `service = ticket.peer` + `hosts = [peer.host]` 绑定。
    if body.kind == AnchorKind::Leaf {
        let san_names = match certificate_dns_names(&body.pem) {
            Ok(names) => names,
            Err(error) => {
                return trust_error_response(TrustError::from(error), body.id.as_deref());
            }
        };
        if !san_names.iter().any(|name| name == &host) {
            return err(
                StatusCode::CONFLICT,
                "trust_anchor_host_unregistered",
                format!(
                    "reported certificate SAN {san_names:?} does not include the registered host {host:?}"
                ),
            );
        }
    }
    let (sha256, _, _, _, _, _) = match inspect_bundle_pem(&body.pem) {
        Ok(values) => values,
        Err(error) => return trust_error_response(TrustError::from(error), body.id.as_deref()),
    };
    let service = target.name.to_ascii_lowercase();
    let base: String = candidate_id_for_peer(&service).chars().take(50).collect();
    let id = match body
        .id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
    {
        Some(id) => id.to_string(),
        None => format!("{base}-{}", &sha256[..12]),
    };
    if let Some(existing) = trust.get(&id)
        && (existing.source != AnchorSource::Peer || existing.service != service)
    {
        return err(
            StatusCode::FORBIDDEN,
            "trust_anchor_scope_forbidden",
            format!(
                "trust anchor {id:?} belongs to another owner (source={}, service={}); \
                 choose a different id",
                existing.source.as_str(),
                existing.service
            ),
        );
    }
    let input = AnchorInput {
        id: id.clone(),
        kind: body.kind,
        service,
        hosts: vec![host],
        pem: body.pem,
        enabled: false,
    };
    match trust.upsert_candidate(
        &id,
        input,
        AnchorSource::Peer,
        &format!("peer:{}", target.name),
    ) {
        Ok(mutation) => {
            let status = if mutation.created {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            };
            log::info!(
                "event=TrustAnchorReported peer={} id={} created={} deduplicated={} revision={}",
                target.name,
                mutation.anchor.id,
                mutation.created,
                mutation.deduplicated,
                mutation.revision
            );
            anchor_mutation_response(mutation, crate::trust::now_secs(), false, status)
        }
        Err(error) => trust_error_response(error, Some(&id)),
    }
}

/// 签一张一次性接入券。返回的是**相对路径**，绝对地址由页面按自己的 origin 拼。
async fn mint_script(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Response {
    let operator = match authorize(&state.config, peer, &headers) {
        Ok(operator) => operator,
        Err(denied) => return denied.into_response(),
    };

    let Some(target) = state.peers.get(&name) else {
        return err(
            StatusCode::NOT_FOUND,
            "unknown_peer",
            format!("no auth system named {name:?}"),
        );
    };

    // 未配置签发 CA / 客户端 CA 时直接拒：否则发出去的券在 enroll 那一步必然失败。
    if state.signer.is_none() || state.config.onboarding.client_ca.is_none() {
        return enrollment_disabled("this deployment has no signing CA / client CA configured");
    }

    let (token, expires_in) = state.boarding.mint(&target.name);
    log::info!(
        "onboarding ticket minted: peer={} host={:?} operator={operator} ttl={expires_in}s",
        target.name,
        target.host
    );
    Json(json!({
        "peer": target.name,
        "host": target.host,
        // 一次性券本身：**自注册页（`/__init`）要的就是它**。不再让前端从 `path`
        // 里抠字符串 —— 那是把展示格式当契约用。按钮权限不变（还是操作者认证后的接口）。
        "ticket": token,
        "path": format!("/enroll/{token}/join.sh"),
        "expires_in": expires_in,
    }))
    .into_response()
}

/// 取出接入脚本。
///
/// 这条**不做操作者认证**：取脚本的是机器（X），它没有操作者身份。
/// 授权依据是 URL 里的券，且仍然要求请求来自 `trusted_peers`。
///
/// **券在这里不消费**：脚本里只有公开材料（客户端 CA）+ 自己的券，重取无害；
/// 真正的一次性发生在 `enroll`。兑现后这条自然失效（券状态已不是 pending）。
async fn fetch_script(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(token): AxumPath<String>,
) -> Response {
    if peer_denied(&state.config, peer.ip()) {
        log::warn!("untrusted peer tried to fetch an onboarding script: {peer}");
        return err(
            StatusCode::UNAUTHORIZED,
            "untrusted_peer",
            "peer is not in server.trusted_peers",
        );
    }

    let Some(ticket) = state.boarding.peek(&token) else {
        return err(
            StatusCode::GONE,
            "script_link_expired",
            "this onboarding link is unknown, expired, or already used; mint a new one",
        );
    };

    let Some(target) = state.peers.get(&ticket.peer) else {
        return err(
            StatusCode::GONE,
            "script_link_expired",
            "this onboarding link is no longer usable",
        );
    };

    let Some(client_ca) = client_ca_pem(&state.config) else {
        return enrollment_disabled("this deployment has no client CA configured");
    };

    let enroll_url = format!(
        "{}/enroll/{token}/certificate",
        public_base(&state.config.server, &headers).unwrap_or_default()
    );
    let issuer_public = issuer_signing_pub_line(&state);
    let trust_bundle_public = trust_bundle_signing_pub_line(&state);
    let issuer_root_public = issuer_root_pub_line(&state);
    match crate::onboarding::render_script_with_trust(
        &target,
        &client_ca,
        &enroll_url,
        issuer_public.as_deref(),
        trust_bundle_public.as_deref(),
        issuer_root_public.as_deref(),
        target.config_path.as_deref(),
        target.restart_cmd.as_deref(),
    ) {
        Ok(script) => {
            log::info!(
                "onboarding script served: peer={} peer_addr={peer}",
                target.name
            );
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8"),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                script,
            )
                .into_response()
        }
        Err(error) => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "onboarding_material_unreadable",
            "the onboarding material for this peer could not be rendered; \
             check the deployment's CA and template files",
        )
        .with_cause(format!(
            "onboarding script for {:?} is unusable: {error:#}",
            target.name
        ))
        .into_response(),
    }
}

/// 自注册需要的公开材料：**券授权、不消耗、可重复取**（与 `join.sh` 同权）。
///
/// 为什么要单独一条：自注册（`cred-peer` 的初始化页）没有脚本可以内嵌
/// `client-ca.pem` 与 `issuer-signing.pub`，而这两样都是验 cred 推送所需。
/// 取它 **不等于兑换券** —— 真正的一次性在 `POST …/certificate`。
async fn enroll_bundle(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    AxumPath(token): AxumPath<String>,
) -> Response {
    if peer_denied(&state.config, peer.ip()) {
        log::warn!("untrusted peer tried to fetch the enrollment bundle: {peer}");
        return err(
            StatusCode::UNAUTHORIZED,
            "untrusted_peer",
            "peer is not in server.trusted_peers",
        );
    }
    let Some(ticket) = state.boarding.peek(&token) else {
        return err(
            StatusCode::GONE,
            "script_link_expired",
            "this onboarding link is unknown, expired, or already used; mint a new one",
        );
    };
    let Some(target) = state.peers.get(&ticket.peer) else {
        return err(
            StatusCode::GONE,
            "script_link_expired",
            "this onboarding link is no longer usable",
        );
    };
    let Some(client_ca) = client_ca_pem(&state.config) else {
        return err(
            StatusCode::SERVICE_UNAVAILABLE,
            "enrollment_disabled",
            "this deployment has no client CA configured",
        );
    };
    log::info!(
        "onboarding bundle served: peer={} peer_addr={peer}",
        target.name
    );
    let mut out = HeaderMap::new();
    out.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let trust_bundle_pub = trust_bundle_signing_pub_line(&state);
    (
        StatusCode::OK,
        out,
        Json(json!({
            "peer": target.name,
            "client_ca_pem": client_ca,
            "issuer_signing_pub": issuer_signing_pub_line(&state),
            "trust_bundle_signing_pub": trust_bundle_pub,
            "issuer_root_pub": issuer_root_pub_line(&state),
            "enroll_path": format!("/enroll/{token}/certificate"),
        })),
    )
        .into_response()
}

/// 只读的认证系统登记信息：**券授权、不消耗、可重复取**。
///
/// 用途：接入前确认 cred 侧的登记事实（收数地址 / 角色 / 证书名），不必先拿到管理面
/// 口令，也不会因为“看一眼”把券烧掉。只回非敏感字段 —— 摘要表、私钥、签发公钥都
/// 不在里面（公钥走 `/bundle`）。
///
/// 为什么地址可以给：收数地址是部署登记的事实（可由 DNS 推出来），不是秘密；真正的
/// 秘密是券本身。把它藏在管理面之后，运维就得为了对一下地址先去要口令。
async fn enroll_peer_info(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    AxumPath(token): AxumPath<String>,
) -> Response {
    if peer_denied(&state.config, peer.ip()) {
        log::warn!("untrusted peer tried to read enrollment peer info: {peer}");
        return err(
            StatusCode::UNAUTHORIZED,
            "untrusted_peer",
            "peer is not in server.trusted_peers",
        );
    }
    let Some(ticket) = state.boarding.peek(&token) else {
        return err(
            StatusCode::GONE,
            "script_link_expired",
            "this onboarding link is unknown, expired, or already used; mint a new one",
        );
    };
    let Some(target) = state.peers.get(&ticket.peer) else {
        return err(
            StatusCode::GONE,
            "script_link_expired",
            "this onboarding link is no longer usable",
        );
    };
    let mut out = HeaderMap::new();
    out.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (
        StatusCode::OK,
        out,
        Json(json!({
            "peer": target.name,
            "host": target.host,
            "endpoint": target.endpoint,
            "healthz": target.probe_url(),
            "roles": target.roles,
            "install_dir": target.install_dir,
            "enroll_path": format!("/enroll/{token}/certificate"),
        })),
    )
        .into_response()
}

fn issuer_signing_pub_line(state: &AppState) -> Option<String> {
    state
        .issuer_keys
        .as_ref()
        .and_then(|service| service.active_credential_public_line())
        .or_else(|| {
            state
                .config
                .issue
                .signing_key
                .as_ref()
                .map(|key| key.public_line())
        })
}

fn issuer_root_pub_line(state: &AppState) -> Option<String> {
    state
        .issuer_keys
        .as_ref()
        .map(|service| service.root_public_line())
}

fn trust_bundle_signing_pub_line(state: &AppState) -> Option<String> {
    state.trust.as_ref().and_then(|trust| {
        trust
            .signing_public_hex()
            .zip(trust.signing_alg())
            .map(|(hex, alg)| format!("{}:{hex}", alg.as_str()))
    })
}

fn client_ca_pem(config: &Config) -> Option<String> {
    let path = config.onboarding.client_ca.as_ref()?;
    match std::fs::read_to_string(path) {
        Ok(pem) => Some(pem),
        Err(error) => {
            log::error!(
                "onboarding.client_ca {} is unreadable: {error}",
                path.display()
            );
            None
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollRequest {
    /// X 本机生成的 CSR（PEM）。**只含公钥**，私钥永不上送。
    certificate_signing_request: String,
    /// X 上报的证书 SAN（通常就是它的主机名）。不给就用注册表里已登记的那个。
    #[serde(default)]
    host: Option<String>,
    /// X **自报的**收数地址（`wist-cred-peer` 初始化时上报）。
    ///
    /// 只**补空**：注册表里那条已有地址时，以已登记的为准（人工 / 种子优先），
    /// 但会打一行 warn —— 那通常意味着“对端以为它在另一个地址上”。
    ///
    /// 注意与已删除的接入脚本参数 `--advertise` 区分：那个是**人**在命令行随手指定，
    /// 已经永久删除；这里是**对端自己的部署事实**，而且要过两道校验
    /// （地址主机名 = 证书 SAN，见下）。
    #[serde(default)]
    endpoint: Option<String>,
    /// X 上报的**自己能验的角色**。上报非空就覆盖（重跑接入命令 = 改角色）；
    /// 上报空值只是“这次没说”，不会清空已登记的集合。
    #[serde(default)]
    roles: Vec<String>,
}

/// X 凭券登记：交 CSR，换自己的服务器证书。
///
/// 顺序是刻意的，与 center 的 `register_gateway` 同口径：
///
/// 1. 对端白名单（S3）；
/// 2. **先验 CSR（无状态）** —— 坏 CSR 不白白烧掉一张一次性券；
/// 3. **先 peek 看券与上报值**（主机名与已登记的不一致也属于坏输入，不烧券）；
/// 4. **原子兑现券** —— 两个并发请求不会都拿到证书；
/// 5. peer 从**券里**取，不信任请求方声称的任何**身份**（主机名只是它的地址，不是权限）；
/// 6. 按 CSR 签，主体（CN / DNS SAN）由本服务填 —— 用**对方上报、且与地址一致**的那个。
///
/// 券不存在 / 过期 / 已兑现 / peer 消失，对外**同一个响应**：
/// 公开端点不该变成券的枚举接口。
async fn enroll_peer(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(token): AxumPath<String>,
    Json(body): Json<EnrollRequest>,
) -> Response {
    if peer_denied(&state.config, peer.ip()) {
        log::warn!("untrusted peer tried to enroll: {peer}");
        return err(
            StatusCode::UNAUTHORIZED,
            "untrusted_peer",
            "peer is not in server.trusted_peers",
        );
    }

    // ② 先验 CSR：无状态、便宜，而且坏输入不应该消耗一次性券。
    if let Err(reason) = wist_pki::ca::validate_csr(&body.certificate_signing_request) {
        return err(
            StatusCode::BAD_REQUEST,
            "invalid_csr",
            format!("invalid certificate signing request: {reason}"),
        );
    }

    let Some(signer) = state.signer.as_ref() else {
        return enrollment_disabled("this deployment has no signing CA configured");
    };

    // ③ peek（不消费）：先算清“要签给谁”，有问题就当场拒，别烧券。
    let Some(peeked) = state.boarding.peek(&token) else {
        return err(
            StatusCode::UNAUTHORIZED,
            "enrollment_rejected",
            "this onboarding ticket is unknown, expired, or already used",
        );
    };
    let Some(target) = state.peers.get(&peeked.peer) else {
        return err(
            StatusCode::UNAUTHORIZED,
            "enrollment_rejected",
            "this onboarding ticket is unknown, expired, or already used",
        );
    };

    let reported_host = body
        .host
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let reported_endpoint = body
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());

    // 登记完仍然没有地址的系统不允许接入：证书发出去也永远收不到推送，
    // 而且接入之后人看到的是“接好了”，真正的错要等好久才露头。
    if target
        .endpoint
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
        && reported_endpoint.is_none()
    {
        return err(
            StatusCode::BAD_REQUEST,
            "endpoint_required",
            format!(
                "auth system {:?} has no ingest address yet; let the peer report its own \
                 (cred-peer initialization) or register one first — the ticket is not consumed",
                target.name
            ),
        );
    }

    // ③′ 上报值本身是否合法（主机名 / 地址 / 角色）：**在兑现券之前**查，
    // 否则一个拼错的主机名就把一整张一次性券烧掉了。
    if let Err(reason) =
        crate::peers::validate_report(reported_host, reported_endpoint, &body.roles)
    {
        return err(StatusCode::BAD_REQUEST, "invalid_enrollment", reason);
    }

    // 证书 SAN：上报的 > 已登记的。
    let san = reported_host
        .map(str::to_string)
        .or_else(|| target.host.clone());
    let Some(san) = san else {
        return err(
            StatusCode::BAD_REQUEST,
            "host_required",
            "enrollment needs the host the certificate is for; \
             pass --host, or set the host on the auth system",
        );
    };

    // 已登记的主机名与上报的不一致：拒绝（不烧券），因为签出来的证书必然对不上。
    if let Some(known) = target.host.as_deref()
        && known != san
    {
        return err(
            StatusCode::BAD_REQUEST,
            "host_mismatch",
            format!("this auth system is registered for {known:?}, but {san:?} was reported"),
        );
    }

    // 上报的地址主机名必须等于证书 SAN：cred 以后就是往这个地址推、往这里探，
    // 名字对不上就是握手必然失败。
    if let Some(endpoint) = reported_endpoint
        && let Some(url_host) = crate::peers::host_of(endpoint)
        && url_host != san
    {
        return err(
            StatusCode::BAD_REQUEST,
            "invalid_enrollment",
            format!(
                "reported endpoint host {url_host:?} does not match the certificate SAN {san:?}"
            ),
        );
    }

    // ④ 兑现券（原子）。失败原因对外不可区分。
    let Some(ticket) = state.boarding.consume(&token) else {
        return err(
            StatusCode::UNAUTHORIZED,
            "enrollment_rejected",
            "this onboarding ticket is unknown, expired, or already used",
        );
    };
    // ⑤ peer 来自券本身（peek 与 consume 之间可能被并发改过，重新取一次）。
    let target = state.peers.get(&ticket.peer).unwrap_or(target);

    // ⑥ 按 CSR 签：主体由我们填（CSR 里的 subject / 扩展一律忽略）。
    let ttl = state.config.onboarding.peer_cert_ttl_seconds as i64;
    let issued = match signer.issue_server_certificate(
        &body.certificate_signing_request,
        std::slice::from_ref(&san),
        ttl,
    ) {
        Ok(issued) => issued,
        Err(reason) => {
            log::error!(
                "signing a peer certificate for {:?} failed: {reason}",
                target.name
            );
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "signing_failed",
                "failed to sign the certificate",
            );
        }
    };

    // ⑦ 落对方上报的身份（地址只补空；角色非空即覆盖）。失败不影响签发 —— 证书已经给出去了。
    if let Err(error) = state
        .peers
        .report(&target.name, Some(&san), reported_endpoint, &body.roles)
    {
        log::warn!(
            "peer {:?} reported values were not persisted: {error:#}",
            target.name
        );
    }
    // 日志里的地址取**实际生效**的那个（上报可能只补空、也可能没动）。
    let effective_endpoint = state
        .peers
        .get(&target.name)
        .and_then(|item| item.endpoint.clone())
        .or_else(|| reported_endpoint.map(str::to_string));
    // 上报值与已登记值不一致：以已登记为准（人工/种子优先），但要说出来——
    // 这通常意味着“对端以为它在另一个地址上”，心跳马上会红。
    if let (Some(reported), Some(stored)) = (reported_endpoint, effective_endpoint.as_deref())
        && stored != reported
    {
        log::warn!(
            "peer {} reported endpoint {reported:?} but keeps the registered {stored:?}",
            target.name
        );
    }

    // ⑦′ 把 cred 自己签出的证书登记为候选锚（enabled=false，管理员批准才启用）。
    if let Some(trust) = state.trust.as_ref() {
        let service = target.name.to_ascii_lowercase();
        let id = candidate_id_for_peer(&service);
        let input = AnchorInput {
            id: id.clone(),
            kind: AnchorKind::Leaf,
            service,
            hosts: vec![san.to_ascii_lowercase()],
            pem: issued.certificate_pem.clone(),
            enabled: false,
        };
        match trust.upsert_candidate(&id, input, AnchorSource::Peer, "cred-enroll") {
            Ok(mutation) if mutation.created => log::info!(
                "trust anchor candidate registered: id={} revision={}",
                mutation.anchor.id,
                mutation.revision
            ),
            Ok(_) => {}
            Err(error) => log::warn!(
                "could not register enrolled certificate of {} as trust candidate: {error}",
                target.name
            ),
        }
    }

    log::info!(
        "onboarding enrolled: peer={} host={} endpoint={:?} serial={} fingerprint={} not_after={} source={peer}",
        target.name,
        san,
        effective_endpoint,
        issued.serial_hex,
        issued.fingerprint_sha256_hex,
        issued.not_after
    );

    // `Accept: application/x-pem-file` → 直接回 PEM 正文（接入脚本用）。
    // 否则回 JSON（程序用）。两者元数据一致。
    let mut out = HeaderMap::new();
    out.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(value) = HeaderValue::from_str(&target.name) {
        out.insert(axum::http::HeaderName::from_static("x-wist-peer"), value);
    }
    if let Ok(value) = HeaderValue::from_str(&issued.serial_hex) {
        out.insert(axum::http::HeaderName::from_static("x-wist-serial"), value);
    }
    if let Ok(value) = HeaderValue::from_str(&issued.fingerprint_sha256_hex) {
        out.insert(
            axum::http::HeaderName::from_static("x-wist-fingerprint-sha256"),
            value,
        );
    }
    if let Ok(value) = HeaderValue::from_str(&issued.not_after) {
        out.insert(
            axum::http::HeaderName::from_static("x-wist-not-after"),
            value,
        );
    }

    let wants_pem = headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.contains("application/x-pem-file"));
    if wants_pem {
        out.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-pem-file"),
        );
        return (StatusCode::OK, out, issued.certificate_pem).into_response();
    }

    (
        StatusCode::OK,
        out,
        Json(json!({
            "peer": target.name,
            "certificate": issued.certificate_pem,
            "serial": issued.serial_hex,
            "fingerprint_sha256": issued.fingerprint_sha256_hex,
            "not_before": issued.not_before,
            "not_after": issued.not_after,
        })),
    )
        .into_response()
}

/// 从请求头还原对外基址（脚本里的 `ENROLL_URL` 要用）。
///
/// 取不到或格式不对时返回 `None`，脚本自己会用 `--endpoint` 补。
/// **不对它做任何信任假设**：它只决定「往哪里回连」，而回连的目标由执行命令的人确认。
fn public_base(server: &crate::config::ServerConfig, headers: &HeaderMap) -> Option<String> {
    // 配了就以配置为准：反代默认的 `$host` 不带端口，靠请求头会把 `:4444` 弄丢。
    if let Some(base) = &server.public_base_url {
        return Some(base.clone());
    }
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|host| {
            !host.is_empty()
                && host.chars().all(|character| {
                    character.is_ascii_alphanumeric()
                        || matches!(character, '.' | '-' | ':' | '[' | ']')
                })
        })?;
    let scheme = match headers
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
    {
        Some("http") => "http",
        Some("https") => "https",
        _ if host.starts_with("127.0.0.1") || host.starts_with("localhost") => "http",
        _ => "https",
    };
    Some(format!("{scheme}://{host}"))
}

async fn create_credential(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CreateRequest>,
) -> Response {
    let owner = match authorize(&state.config, peer, &headers) {
        Ok(operator) => operator,
        Err(denied) => return denied.into_response(),
    };

    let purpose = body.purpose.trim().to_string();
    if purpose.is_empty() {
        return err(
            StatusCode::BAD_REQUEST,
            "purpose_required",
            "purpose must not be empty (it goes into the audit trail)",
        );
    }
    if purpose.chars().count() > MAX_PURPOSE_CHARS {
        return err(
            StatusCode::BAD_REQUEST,
            "purpose_too_long",
            format!("purpose must be at most {MAX_PURPOSE_CHARS} characters"),
        );
    }

    // 角色：先归一化（去空白 / 去空项 / 去重 / 限字符集），再用归一化后的值做
    // “对方认不认识”的判断。顺序不能反：`" read "` 能过白名单、到了 X 那边却会被
    // `known_roles` 裁掉 —— 那等于发了一把静默少权限的钥匙。
    let roles = match crate::peers::normalize_roles(body.roles) {
        Ok(roles) => roles,
        Err(reason) => return err(StatusCode::BAD_REQUEST, "invalid_roles", reason),
    };
    if roles.is_empty() {
        return err(
            StatusCode::BAD_REQUEST,
            "roles_required",
            "roles must list at least one role",
        );
    }

    let audience = body.audience.trim().to_string();
    if audience.is_empty() {
        return err(
            StatusCode::BAD_REQUEST,
            "audience_required",
            "audience must name the target service",
        );
    }
    if audience.chars().count() > MAX_AUDIENCE_CHARS {
        return err(
            StatusCode::BAD_REQUEST,
            "audience_too_long",
            format!("audience must be at most {MAX_AUDIENCE_CHARS} characters"),
        );
    }
    // 有登记过认证系统时，受众（= 系统名）必须是其中之一 —— 否则这把钥匙没人能验。
    if !state.peers.is_empty() && !state.peers.contains(&audience) {
        return err(
            StatusCode::BAD_REQUEST,
            "audience_not_configured",
            format!("audience {audience:?} is not a registered auth system"),
        );
    }

    // 调用方身份：页面上不问。不给就用 `default` —— `wist-auth` 侧要求非空。
    let subject = match body.subject.trim() {
        "" => DEFAULT_SUBJECT.to_string(),
        given => given.to_string(),
    };
    if !subject.chars().all(is_subject_char) {
        return err(
            StatusCode::BAD_REQUEST,
            "invalid_subject",
            "subject must use [A-Za-z0-9._-] only",
        );
    }
    if subject.chars().count() > MAX_SUBJECT_CHARS {
        return err(
            StatusCode::BAD_REQUEST,
            "subject_too_long",
            format!("subject must be at most {MAX_SUBJECT_CHARS} characters"),
        );
    }

    // 角色只认注册表：X 接入时用 `--roles` 登记了它能验什么，这里就只能从那张表里挑。
    // 一个都没登记 = 它没说自己认什么，签出去也永远验不过，直接拒。
    if let Some(peer) = state.peers.get(&audience) {
        if peer.roles.is_empty() {
            return err(
                StatusCode::BAD_REQUEST,
                "roles_not_registered",
                format!(
                    "{audience} has not registered which roles it can verify; \
                     enroll it with `--roles a,b,c` before issuing credentials"
                ),
            );
        }

        let unknown: Vec<&str> = roles
            .iter()
            .filter(|role| !peer.roles.iter().any(|known| known == *role))
            .map(String::as_str)
            .collect();
        if !unknown.is_empty() {
            return err(
                StatusCode::BAD_REQUEST,
                "role_not_supported",
                format!(
                    "{} does not accept role(s) {}; it registered: {}",
                    audience,
                    unknown.join(", "),
                    peer.roles.join(", ")
                ),
            );
        }
    }

    let cap = if body.break_glass {
        state.config.issue.break_glass_max_ttl_seconds
    } else {
        state.config.issue.max_ttl_seconds
    };
    let ttl = body.ttl_seconds.unwrap_or(cap).min(cap);
    if ttl == 0 {
        return err(
            StatusCode::BAD_REQUEST,
            "ttl_out_of_range",
            "ttl_seconds must be > 0",
        );
    }

    let token = generate_token();
    let now = now_secs();
    let record = CredentialRecord {
        credential_id: format!("cred_{}", random_hex(8)),
        digest: sha256_hex(&token),
        subject,
        owner,
        purpose,
        roles,
        resources: body.resources,
        audience,
        break_glass: body.break_glass,
        issued_at: now,
        expires_at: now + ttl as i64,
        revision: 1,
        revoked_at: None,
        last_used_at: None,
    };

    // **先登记、后交付**（D7）：对端不认，就不把明文交出去。
    //
    // 没有 endpoint 的认证系统 = 人工分发模式（P2）：不推，但凭据照常签发。
    // 有 endpoint 就必须推成功 —— 而本部署没配 `[push]` 时根本推不了，
    // 这种情况**在落库之前**就拒：否则会存一条“看起来发了”的凭据。
    let delivery = state.peers.get(&record.audience).and_then(|target| {
        target
            .endpoint
            .clone()
            .map(|endpoint| (target.name, endpoint))
    });
    if delivery.is_some() && state.push.is_none() {
        return err(
            StatusCode::CONFLICT,
            "push_disabled",
            format!(
                "{} has a push endpoint, but this deployment has no [push] client; \
                 nothing was issued",
                record.audience
            ),
        );
    }

    if let Err(error) = state.store.insert(record.clone()) {
        log::error!("insert credential failed: {error:#}");
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "store_unavailable",
            "failed to persist credential",
        );
    }

    log::info!(
        "credential issued: id={} subject={} owner={} audience={} ttl={}s break_glass={}",
        record.credential_id,
        record.subject,
        record.owner,
        record.audience,
        ttl,
        record.break_glass
    );

    if let (Some((name, endpoint)), Some(push)) = (delivery, &state.push)
        && let Err(error) = push.register(&name, &endpoint, &record).await
    {
        // 凭据已经落库，**明文只在这一刻存在**：推送失败时若照旧"不给明文"，
        // 这条凭据就永远没法用了（重推能补送达，但没有令牌的人拿着也没用）。
        // 所以仍然把 `credential` + `token` 放在错误响应里，让页面能显示出来，
        // 并提示"已签发、未送达，可在列表里重推"。
        let mut body = summary(&record);
        body["token"] = json!(token);
        body["delivery"] = json!("pending");
        return verifier_failure(&error)
            .with_extra("credential", body)
            .into_response();
    }

    let mut body = summary(&record);
    body["token"] = json!(token);
    // 明文令牌只出现这一次：任何缓存都会多留一份副本。
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (StatusCode::CREATED, headers, Json(body)).into_response()
}

/// 签发策略：页面拿它渲染有效期选项（超出上限的要标出来，而不是静默被压）。
async fn issue_policy(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(denied) = authorize(&state.config, peer, &headers) {
        return denied.into_response();
    }
    Json(json!({
        "max_ttl_seconds": state.config.issue.max_ttl_seconds,
        "break_glass_max_ttl_seconds": state.config.issue.break_glass_max_ttl_seconds,
        "overlap_seconds": state.config.issue.overlap_seconds,
        "digest": state.config.issue.digest,
    }))
    .into_response()
}

async fn list_credentials(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(denied) = authorize(&state.config, peer, &headers) {
        return denied.into_response();
    }
    match state.store.list() {
        Ok(items) => {
            let items: Vec<Value> = items.iter().map(summary).collect();
            Json(json!({ "credentials": items })).into_response()
        }
        Err(error) => {
            log::error!("list credentials failed: {error:#}");
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "store_unavailable",
                "failed to read credential store",
            )
        }
    }
}

async fn get_credential(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(credential_id): AxumPath<String>,
) -> Response {
    if let Err(denied) = authorize(&state.config, peer, &headers) {
        return denied.into_response();
    }
    match state.store.get(&credential_id) {
        Ok(Some(record)) => Json(summary(&record)).into_response(),
        Ok(None) => err(
            StatusCode::NOT_FOUND,
            "credential_not_found",
            "credential not found",
        ),
        Err(error) => {
            log::error!("get credential failed: {error:#}");
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "store_unavailable",
                "failed to read credential store",
            )
        }
    }
}

async fn revoke_credential(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(credential_id): AxumPath<String>,
) -> Response {
    let operator = match authorize(&state.config, peer, &headers) {
        Ok(operator) => operator,
        Err(denied) => return denied.into_response(),
    };
    match state.store.revoke(&credential_id, now_secs()) {
        Ok(Some(record)) => {
            log::info!(
                "credential revoked: id={} by={} revision={}",
                record.credential_id,
                operator,
                record.revision
            );
            // 推送失败不回滚本地状态：本地已撤销，对端最迟在 TTL 到期时失效（D12）。
            // **广播给所有有地址的认证系统**，并发发：一个慢系统不该把整次撤销
            // 拖成 N 倍的握手超时。
            if let Some(push) = &state.push {
                let mut tasks = tokio::task::JoinSet::new();
                for (name, endpoint) in state.peers.by_endpoint() {
                    let push = push.clone();
                    // 推送的签名必须覆盖“已撤销”的完整记录，所以整条记录一起带进任务。
                    let record = record.clone();
                    tasks.spawn(async move {
                        let outcome = push.revoke(&name, &endpoint, &record).await;
                        (name, outcome)
                    });
                }
                while let Some(joined) = tasks.join_next().await {
                    match joined {
                        Ok((name, Err(error))) => log::warn!(
                            "credential {} revoked locally, but push to {name} failed: {error:#}",
                            record.credential_id
                        ),
                        Ok((_, Ok(()))) => {}
                        Err(error) => log::warn!("revoke broadcast task failed: {error}"),
                    }
                }
            }
            Json(summary(&record)).into_response()
        }
        Ok(None) => err(
            StatusCode::NOT_FOUND,
            "credential_not_found",
            "credential not found",
        ),
        Err(error) => {
            log::error!("revoke credential failed: {error:#}");
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "store_unavailable",
                "failed to persist revocation",
            )
        }
    }
}

/// 重新把**已存在**的凭据摘要推给它的受众。
///
/// 用途：签发时推送失败（`credential_delivery_pending`），或对端落盘丢了、重启后表空了。
/// 语义刻意做窄：
///
/// - **不改任何字段**（改范围 = 换新凭据，D10）；
/// - 已撤销的不推（墓碑由 `revoke` 的广播负责，重推没有意义）；
/// - 只推给 `audience` 那**一个**系统，不广播。
async fn redeliver_credential(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(credential_id): AxumPath<String>,
) -> Response {
    let operator = match authorize(&state.config, peer, &headers) {
        Ok(operator) => operator,
        Err(denied) => return denied.into_response(),
    };

    let record = match state.store.get(&credential_id) {
        Ok(Some(record)) => record,
        Ok(None) => {
            return err(
                StatusCode::NOT_FOUND,
                "credential_not_found",
                "credential not found",
            );
        }
        Err(error) => {
            log::error!("redeliver: read credential failed: {error:#}");
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "store_unavailable",
                "failed to read credential store",
            );
        }
    };

    if record.is_revoked() {
        return err(
            StatusCode::BAD_REQUEST,
            "credential_revoked",
            "this credential is revoked; there is nothing to deliver \
             (revocation is already broadcast to every verifier)",
        );
    }

    let target = state.peers.get(&record.audience);
    let endpoint = target.as_ref().and_then(|item| item.endpoint.clone());
    // 没有地址（已撤销）：先回答“往哪儿推”，再回答“能不能推”。
    let (Some(target), Some(endpoint)) = (target, endpoint) else {
        return err(
            StatusCode::CONFLICT,
            "no_delivery_target",
            format!(
                "{} has no push endpoint; this credential is distributed by hand",
                record.audience
            ),
        );
    };

    let Some(push) = &state.push else {
        return err(
            StatusCode::CONFLICT,
            "push_disabled",
            "this deployment has no [push] client; credentials are distributed by hand",
        );
    };

    match push.register(&target.name, &endpoint, &record).await {
        Ok(()) => {
            log::info!(
                "credential redelivered: id={} audience={} operator={operator} revision={}",
                record.credential_id,
                record.audience,
                record.revision
            );
            Json(json!({
                "credential_id": record.credential_id,
                "audience": record.audience,
                "delivered_to": endpoint,
                "revision": record.revision,
            }))
            .into_response()
        }
        Err(error) => verifier_failure(&error)
            .with_field("credential_id", record.credential_id.clone())
            .with_field("audience", record.audience.clone())
            .into_response(),
    }
}

/// 人机面的授权失败：小结构，避免 `Result<_, Response>` 触发 `result_large_err`。
struct Denied {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl Denied {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    fn into_response(self) -> Response {
        err(self.status, self.code, self.message)
    }
}

/// 人机面的授权。两条路（见 `mode`）：
///
/// - `token`：验 `Authorization: Bearer <口令>`（sha256 常量时间），返回 `admin:<指纹>`；
/// - `oidc`：未实现（写出来就拒启，走到这里也只会 401）。
///
/// `trusted_peers` 非空时先过这一道（S3）。
fn authorize(config: &Config, peer: SocketAddr, headers: &HeaderMap) -> Result<String, Denied> {
    if peer_denied(config, peer.ip()) {
        log::warn!("untrusted peer rejected: {peer}");
        return Err(Denied::new(
            StatusCode::UNAUTHORIZED,
            "untrusted_peer",
            "peer is not in server.trusted_peers",
        ));
    }
    match config.server.mode {
        AuthMode::Token => authorize_password(config, peer, headers),
        AuthMode::Oidc => Err(Denied::new(
            StatusCode::UNAUTHORIZED,
            "unsupported_auth_mode",
            "oidc mode is not implemented",
        )),
    }
}

/// `mode = token`：页面口令的 Bearer。
///
/// 错误码与 gateway 的管理面逐字一致（`missing_admin_bearer_token` /
/// `invalid_admin_bearer_token`），这样页面一套 401 处理能用两处：
/// 收到 `invalid_*` 就把本地口令清掉，而不是拿错的密码每 10s 轮询一次。
///
/// 为什么这里**没有**像 gateway 那样做失败限流：那把口令是部署方设置的 24 hex（≥ 96 bit），
/// 在线猜测不可行；而 401 风暴的来源（页面拿错口令轮询）已经在协议上麦掉
/// （页面收到 `invalid_*` 就地清掉）。将来若接人工设置的弱口令，再补 `FailureLimiter`。
fn authorize_password(
    config: &Config,
    peer: SocketAddr,
    headers: &HeaderMap,
) -> Result<String, Denied> {
    let Some(password) = wist_auth::bearer_token(headers) else {
        return Err(Denied::new(
            StatusCode::UNAUTHORIZED,
            "missing_admin_bearer_token",
            "missing admin bearer token",
        ));
    };
    if !wist_auth::token_matches(password, &config.server.admin_password_hash) {
        // 只记对端，不记口令（也不能记）：口令多落一处就是多一个泄露面。
        log::warn!("invalid admin password presented: peer={peer}");
        return Err(Denied::new(
            StatusCode::UNAUTHORIZED,
            "invalid_admin_bearer_token",
            "invalid admin bearer token",
        ));
    }
    Ok(admin_actor(&config.server.admin_password_hash))
}

/// 令牌模式下，审计里的“发起人”。
///
/// 为什么不写口令、也不写 `admin` 一个词：
///
///   - 写口令就是让凭据又多落一处（日志）；
///   - 只写 `admin` 就分不出“换过口令前后”的操作。
///
/// 取 `sha256(口令)` 的前 12 个 hex 当**指纹**：能区分、不能反推。字段形状与 gateway 的
/// `admin_actor()` 一致（那边将来有用户体系就换成 `user:<id>`，这里同）。
fn admin_actor(password_hash: &str) -> String {
    let fingerprint: String = password_hash.chars().take(12).collect();
    if fingerprint.is_empty() {
        "admin:unknown".to_string()
    } else {
        format!("admin:{fingerprint}")
    }
}

/// `trusted_peers`：CIDR / 单个 IP。`unix:` 条目对 TCP 对端不适用，跳过。
///
/// **空列表 = 不做来源限制**（只写一处，人机面与接入面共用同一个口径）：
/// 以前接入面按“空 = 全拒”处理，会变成“人机面能用、取接入脚本全 401”的隐形故障。
fn peer_denied(config: &Config, ip: IpAddr) -> bool {
    !config.server.trusted_peers.is_empty() && !peer_allowed(config, ip)
}

/// 逐条判断（不处理“空列表”的语义，那在 `peer_denied` 里）。
fn peer_allowed(config: &Config, ip: IpAddr) -> bool {
    config.server.trusted_peers.iter().any(|rule| {
        let rule = rule.trim();
        if rule.is_empty() || rule.starts_with("unix:") {
            return false;
        }
        match parse_rule(rule) {
            Some(parsed) => parsed.matches(ip),
            None => {
                log::warn!("ignoring unparseable trusted_peers entry: {rule}");
                false
            }
        }
    })
}

enum PeerRule {
    Exact(IpAddr),
    V4([u8; 4], u8),
    V6([u8; 16], u8),
}

impl PeerRule {
    fn matches(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (PeerRule::Exact(expected), actual) => *expected == actual,
            (PeerRule::V4(network, prefix), IpAddr::V4(actual)) => {
                prefix_eq(&network[..], &actual.octets()[..], *prefix as usize)
            }
            (PeerRule::V6(network, prefix), IpAddr::V6(actual)) => {
                prefix_eq(&network[..], &actual.octets()[..], *prefix as usize)
            }
            _ => false,
        }
    }
}

fn prefix_eq(network: &[u8], actual: &[u8], prefix: usize) -> bool {
    let full = prefix / 8;
    let rest = prefix % 8;
    if network[..full] != actual[..full] {
        return false;
    }
    if rest == 0 {
        return true;
    }
    let mask = 0xffu8 << (8 - rest);
    network[full] & mask == actual[full] & mask
}

/// 配置加载期用：这条 `trusted_peers` 规则能不能用。
///
/// `unix:` 条目在 TCP 监听器上用不上，但允许写（同一份配置给多种入口），不在这里报错。
pub(crate) fn trusted_peer_rule_is_valid(rule: &str) -> bool {
    rule.starts_with("unix:") || parse_rule(rule).is_some()
}

fn parse_rule(rule: &str) -> Option<PeerRule> {
    match rule.split_once('/') {
        None => rule.parse::<IpAddr>().ok().map(PeerRule::Exact),
        Some((addr, prefix)) => {
            let prefix: u8 = prefix.parse().ok()?;
            match addr.parse::<IpAddr>().ok()? {
                IpAddr::V4(ip) if prefix <= 32 => Some(PeerRule::V4(ip.octets(), prefix)),
                IpAddr::V6(ip) if prefix <= 128 => Some(PeerRule::V6(ip.octets(), prefix)),
                _ => None,
            }
        }
    }
}

fn is_subject_char(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-')
}

// ── 安全资源（订阅者秘密）────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpsertSecretCollectionRequest {
    subscribers: Vec<String>,
    /// 可选展示名（来自定义表或人工填写）；纯展示用途。
    #[serde(default)]
    display_name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PutSecretItemRequest {
    value: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterSecretKeyRequest {
    public_key: String,
}

fn secret_error(error: crate::secrets::SecretError) -> Response {
    let status = StatusCode::from_u16(error.status()).unwrap_or(StatusCode::BAD_REQUEST);
    err(status, error.code(), error.to_string())
}

fn secret_item_view(item: &crate::secrets::SecretItem) -> Value {
    json!({
        "collection": item.collection,
        "key": item.key,
        "revision": item.revision,
        "cek_id": item.cek_id,
        "updated_at": item.updated_at,
        "updated_by": item.updated_by,
        "subscribers": item.deliveries.keys().collect::<Vec<_>>(),
        "deliveries": item.deliveries,
    })
}

#[derive(Debug, Clone)]
struct DeclaredCollection {
    key: String,
    display_name: Option<String>,
    items: Vec<String>,
    declared_by: Vec<String>,
    conflict: Option<String>,
}

/// 合并各声明方（订阅者）的定义表；同一个集合 key 被多方声明且内容不一致时标记冲突。
fn merged_declarations(
    secrets: &crate::secrets::SecretStore,
) -> Result<Vec<DeclaredCollection>, crate::secrets::SecretError> {
    let schemas = secrets.list_schemas()?;
    let mut merged: BTreeMap<String, DeclaredCollection> = BTreeMap::new();
    for schema in schemas {
        for collection in schema.collections {
            match merged.get_mut(&collection.key) {
                None => {
                    merged.insert(
                        collection.key.clone(),
                        DeclaredCollection {
                            key: collection.key,
                            display_name: collection.display_name,
                            items: collection.items,
                            declared_by: vec![schema.peer.clone()],
                            conflict: None,
                        },
                    );
                }
                Some(existing) => {
                    if !existing.declared_by.iter().any(|peer| peer == &schema.peer) {
                        existing.declared_by.push(schema.peer.clone());
                    }
                    let same_items = existing.items.len() == collection.items.len()
                        && existing
                            .items
                            .iter()
                            .all(|item| collection.items.iter().any(|other| other == item));
                    let same_display = existing.display_name == collection.display_name;
                    if (!same_items || !same_display) && existing.conflict.is_none() {
                        existing.conflict = Some(format!(
                            "declarations from {} disagree on collection {:?}",
                            existing.declared_by.join(", "),
                            collection.key
                        ));
                    }
                    if existing.display_name.is_none() {
                        existing.display_name = collection.display_name;
                    }
                }
            }
        }
    }
    Ok(merged.into_values().collect())
}

fn schema_pending_views(
    secrets: &crate::secrets::SecretStore,
    declaration: &DeclaredCollection,
    active_keys: &BTreeSet<String>,
) -> Result<Vec<Value>, crate::secrets::SecretError> {
    let mut pending = Vec::new();
    for key in &declaration.items {
        if active_keys.contains(key) {
            continue;
        }
        let deleted = secrets.tombstone_revision(&declaration.key, key)?.is_some();
        pending.push(json!({
            "key": key,
            "deleted": deleted,
        }));
    }
    Ok(pending)
}

fn collection_view(collection: &crate::secrets::SecretCollection, items: usize) -> Value {
    json!({
        "name": collection.name,
        "display_name": collection.display_name,
        "subscribers": collection.subscribers,
        "created_at": collection.created_at,
        "updated_at": collection.updated_at,
        "items": items,
    })
}

async fn list_secret_collections(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(denied) = authorize(&state.config, peer, &headers) {
        return denied.into_response();
    }
    match state.secrets.list_collections() {
        Ok(collections) => {
            let views: Vec<Value> = collections
                .into_iter()
                .map(|collection| {
                    let items = state
                        .secrets
                        .list_items(&collection.name)
                        .map(|items| items.len())
                        .unwrap_or(0);
                    collection_view(&collection, items)
                })
                .collect();
            Json(json!({ "collections": views })).into_response()
        }
        Err(error) => secret_error(error),
    }
}

async fn put_secret_collection(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
    Json(body): Json<UpsertSecretCollectionRequest>,
) -> Response {
    let operator = match authorize(&state.config, peer, &headers) {
        Ok(operator) => operator,
        Err(denied) => return denied.into_response(),
    };
    match state.secrets.upsert_collection_named(
        &name,
        body.display_name.as_deref(),
        &body.subscribers,
        now_secs(),
    ) {
        Ok(collection) => {
            log::info!(
                "secret collection saved: name={} display_name={:?} subscribers={:?} by={}",
                collection.name,
                collection.display_name,
                collection.subscribers,
                operator
            );
            Json(json!({
                "name": collection.name,
                "display_name": collection.display_name,
                "subscribers": collection.subscribers,
                "created_at": collection.created_at,
                "updated_at": collection.updated_at,
            }))
            .into_response()
        }
        Err(error) => secret_error(error),
    }
}

async fn delete_secret_collection(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Response {
    if let Err(denied) = authorize(&state.config, peer, &headers) {
        return denied.into_response();
    }
    match state.secrets.delete_collection(&name) {
        Ok(removed) => Json(json!({
            "deleted": true,
            "collection": removed.name,
        }))
        .into_response(),
        Err(error) => secret_error(error),
    }
}

async fn list_secret_items(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Response {
    if let Err(denied) = authorize(&state.config, peer, &headers) {
        return denied.into_response();
    }
    let declarations = match merged_declarations(&state.secrets) {
        Ok(declarations) => declarations,
        Err(error) => return secret_error(error),
    };
    match state.secrets.list_items(&name) {
        Ok(items) => {
            let views: Vec<Value> = items.iter().map(secret_item_view).collect();
            let active_keys: BTreeSet<String> = items.iter().map(|item| item.key.clone()).collect();
            let declaration = declarations.iter().find(|item| item.key == name);
            let mut pending = Vec::new();
            let mut undeclared = Vec::new();
            if let Some(declaration) = declaration {
                pending = match schema_pending_views(&state.secrets, declaration, &active_keys) {
                    Ok(pending) => pending,
                    Err(error) => return secret_error(error),
                };
                undeclared = items
                    .iter()
                    .filter(|item| !declaration.items.iter().any(|key| key == &item.key))
                    .map(|item| item.key.clone())
                    .collect();
            }
            let collection = match state.secrets.get_collection(&name) {
                Ok(collection) => collection,
                Err(error) => return secret_error(error),
            };
            let display_name = collection
                .as_ref()
                .and_then(|item| item.display_name.clone())
                .or_else(|| declaration.and_then(|item| item.display_name.clone()));
            Json(json!({
                "collection": name,
                "display_name": display_name,
                "declared": declaration.is_some(),
                "declared_by": declaration.map(|item| item.declared_by.clone()).unwrap_or_default(),
                "conflict": declaration.and_then(|item| item.conflict.clone()),
                "items": views,
                "pending": pending,
                "undeclared": undeclared,
            }))
            .into_response()
        }
        Err(error) => secret_error(error),
    }
}

/// `GET /api/v1/secret-schemas`：已拉到的定义表快照 + 对账视图（待创建集合 / 待填值条目）。
async fn list_secret_schemas(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(denied) = authorize(&state.config, peer, &headers) {
        return denied.into_response();
    }
    let schemas = match state.secrets.list_schemas() {
        Ok(schemas) => schemas,
        Err(error) => return secret_error(error),
    };
    let declarations = match merged_declarations(&state.secrets) {
        Ok(declarations) => declarations,
        Err(error) => return secret_error(error),
    };
    let sources: Vec<Value> = schemas
        .iter()
        .map(|snapshot| {
            let status = state.peers.secret_schema_pull(&snapshot.peer);
            json!({
                "peer": snapshot.peer,
                "revision": snapshot.revision,
                // 内容没变时 apply_schema 不重写快照（fetched_at 保留首次拉取），
                // 页面上的“同步于”应以最近一次成功拉取为准。
                "fetched_at": status.last_success_at.unwrap_or(snapshot.fetched_at),
                "generated_at": snapshot.generated_at,
                "collections": snapshot.collections.len(),
                "supported": status.supported,
                "last_attempt_at": status.last_attempt_at,
                "last_success_at": status.last_success_at,
                "last_error": status.last_error,
                "last_trigger": status.last_trigger,
            })
        })
        .collect();
    let mut collections = Vec::with_capacity(declarations.len());
    for declaration in &declarations {
        let existing = match state.secrets.get_collection(&declaration.key) {
            Ok(existing) => existing,
            Err(error) => return secret_error(error),
        };
        let items = match state.secrets.list_items(&declaration.key) {
            Ok(items) => items,
            Err(crate::secrets::SecretError::CollectionNotFound(_)) => Vec::new(),
            Err(error) => return secret_error(error),
        };
        let active_keys: BTreeSet<String> = items.iter().map(|item| item.key.clone()).collect();
        let pending = match schema_pending_views(&state.secrets, declaration, &active_keys) {
            Ok(pending) => pending,
            Err(error) => return secret_error(error),
        };
        let missing_subscribers = existing
            .as_ref()
            .map(|collection| {
                declaration
                    .declared_by
                    .iter()
                    .filter(|peer| !collection.subscribers.iter().any(|item| item == *peer))
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        collections.push(json!({
            "key": declaration.key,
            "display_name": declaration.display_name,
            "items": declaration.items,
            "declared_by": declaration.declared_by,
            "conflict": declaration.conflict,
            "exists": existing.is_some(),
            "subscribers": existing.as_ref().map(|item| item.subscribers.clone()).unwrap_or_default(),
            "missing_subscribers": missing_subscribers,
            "active_items": items.len(),
            "pending_items": pending,
        }));
    }
    Json(json!({ "sources": sources, "collections": collections })).into_response()
}

/// `POST /api/v1/peers/{name}/secret-schema/pull`：手动拉取一次定义表。
async fn pull_peer_secret_schema(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Response {
    if let Err(denied) = authorize(&state.config, peer, &headers) {
        return denied.into_response();
    }
    if !state.peers.contains(&name) {
        return err(
            StatusCode::NOT_FOUND,
            "unknown_peer",
            format!("no auth system named {name:?}"),
        );
    }
    let Some(pusher) = state.push.as_ref() else {
        return err(
            StatusCode::SERVICE_UNAVAILABLE,
            "push_not_configured",
            "pulling a secret schema needs the mTLS client ([push]) configured",
        );
    };
    match crate::schema_pull::pull_peer(
        pusher,
        &state.peers,
        &state.secrets,
        &name,
        &state.config.secret_schema.allowed_peers,
        "manual",
    )
    .await
    {
        Ok(outcome) => Json(crate::schema_pull::outcome_json(&name, &outcome)).into_response(),
        Err(crate::schema_pull::PullError::NoEndpoint) => err(
            StatusCode::CONFLICT,
            "peer_has_no_endpoint",
            format!("auth system {name:?} has no registered endpoint to pull from"),
        ),
        Err(crate::schema_pull::PullError::Forbidden(detail)) => err(
            StatusCode::FORBIDDEN,
            "secret_schema_source_not_allowed",
            detail,
        ),
        Err(crate::schema_pull::PullError::Unsupported(detail)) => err(
            StatusCode::CONFLICT,
            "secret_schema_pull_unsupported",
            detail,
        ),
        Err(
            crate::schema_pull::PullError::InvalidResponse(detail)
            | crate::schema_pull::PullError::Failed(detail),
        ) => err(StatusCode::BAD_GATEWAY, "secret_schema_pull_failed", detail),
    }
}

async fn get_secret_item(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath((name, key)): AxumPath<(String, String)>,
) -> Response {
    if let Err(denied) = authorize(&state.config, peer, &headers) {
        return denied.into_response();
    }
    match state.secrets.get_item(&name, &key) {
        Ok(Some(item)) => Json(secret_item_view(&item)).into_response(),
        Ok(None) => err(
            StatusCode::NOT_FOUND,
            "secret_not_found",
            format!("secret {name}/{key} does not exist"),
        ),
        Err(error) => secret_error(error),
    }
}

async fn put_secret_item(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath((name, key)): AxumPath<(String, String)>,
    Json(body): Json<PutSecretItemRequest>,
) -> Response {
    let operator = match authorize(&state.config, peer, &headers) {
        Ok(operator) => operator,
        Err(denied) => return denied.into_response(),
    };
    let item =
        match state
            .secrets
            .put_item(&name, &key, body.value.as_bytes(), &operator, now_secs())
        {
            Ok(item) => item,
            Err(error) => return secret_error(error),
        };
    log::info!(
        "secret item published: {}/{} revision={} by={}",
        item.collection,
        item.key,
        item.revision,
        operator
    );
    let deliveries = push_secret_item(&state, &item).await;
    let item = state
        .secrets
        .get_item(&name, &key)
        .ok()
        .flatten()
        .unwrap_or(item);
    Json(json!({
        "item": secret_item_view(&item),
        "deliveries": deliveries,
    }))
    .into_response()
}

async fn delete_secret_item(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath((name, key)): AxumPath<(String, String)>,
) -> Response {
    let operator = match authorize(&state.config, peer, &headers) {
        Ok(operator) => operator,
        Err(denied) => return denied.into_response(),
    };
    let deletion = match state.secrets.delete_item(&name, &key, now_secs()) {
        Ok(deletion) => deletion,
        Err(error) => return secret_error(error),
    };
    log::info!(
        "secret item deleted: {}/{} revision={} by={}",
        deletion.collection,
        deletion.key,
        deletion.revision,
        operator
    );
    let deliveries = push_secret_deletion(&state, &deletion).await;
    Json(json!({
        "deleted": true,
        "collection": deletion.collection,
        "key": deletion.key,
        "revision": deletion.revision,
        "deliveries": deliveries,
    }))
    .into_response()
}

async fn redeliver_secret_item(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath((name, key)): AxumPath<(String, String)>,
) -> Response {
    if let Err(denied) = authorize(&state.config, peer, &headers) {
        return denied.into_response();
    }
    let item = match state.secrets.get_item(&name, &key) {
        Ok(Some(item)) => item,
        Ok(None) => {
            return err(
                StatusCode::NOT_FOUND,
                "secret_not_found",
                format!("secret {name}/{key} does not exist"),
            );
        }
        Err(error) => return secret_error(error),
    };
    let deliveries = push_secret_item(&state, &item).await;
    let item = state
        .secrets
        .get_item(&name, &key)
        .ok()
        .flatten()
        .unwrap_or(item);
    Json(json!({
        "item": secret_item_view(&item),
        "deliveries": deliveries,
    }))
    .into_response()
}

async fn list_secret_keys(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(denied) = authorize(&state.config, peer, &headers) {
        return denied.into_response();
    }
    match state.secrets.list_keys() {
        Ok(keys) => Json(json!({ "keys": keys })).into_response(),
        Err(error) => secret_error(error),
    }
}

async fn register_peer_secret_key(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
    Json(body): Json<RegisterSecretKeyRequest>,
) -> Response {
    let operator = match authorize(&state.config, peer, &headers) {
        Ok(operator) => operator,
        Err(denied) => return denied.into_response(),
    };
    if !state.peers.contains(&name) {
        return err(
            StatusCode::NOT_FOUND,
            "peer_not_found",
            format!("auth system {name:?} is not registered"),
        );
    }
    match state
        .secrets
        .register_key(&name, &body.public_key, now_secs())
    {
        Ok(key) => {
            log::info!(
                "subscriber secret key registered: peer={} kid={} by={}",
                key.peer,
                key.kid,
                operator
            );
            Json(json!({ "key": key })).into_response()
        }
        Err(error) => secret_error(error),
    }
}

/// 把条目推给它的全部订阅者，并记录每次推送结果。
async fn push_secret_item(state: &AppState, item: &crate::secrets::SecretItem) -> Vec<Value> {
    let subscribers: Vec<String> = item.deliveries.keys().cloned().collect();
    let mut tasks = tokio::task::JoinSet::new();
    for subscriber in subscribers {
        let state = state.clone();
        let item = item.clone();
        tasks.spawn(async move {
            let outcome =
                crate::delivery::push_item_to_subscriber(&state, &item, &subscriber).await;
            (subscriber, outcome)
        });
    }

    let mut results = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        let Ok((subscriber, outcome)) = joined else {
            continue;
        };
        let _ = state.secrets.mark_delivery(
            &item.collection,
            &item.key,
            item.revision,
            &subscriber,
            outcome.clone(),
            now_secs(),
        );
        match outcome {
            Ok(()) => results.push(json!({
                "subscriber": subscriber,
                "delivered": true,
            })),
            Err(error) => {
                log::warn!(
                    "push secret {}/{} revision {} to {subscriber} failed: {error}",
                    item.collection,
                    item.key,
                    item.revision
                );
                results.push(json!({
                    "subscriber": subscriber,
                    "delivered": false,
                    "error": error,
                }));
            }
        }
    }
    results
}

/// 把删除推给订阅者（墓碑）。
async fn push_secret_deletion(
    state: &AppState,
    deletion: &crate::secrets::SecretDeletion,
) -> Vec<Value> {
    let mut tasks = tokio::task::JoinSet::new();
    for subscriber in deletion.subscribers.clone() {
        let state = state.clone();
        let deletion = deletion.clone();
        tasks.spawn(async move {
            let outcome =
                crate::delivery::push_deletion_to_subscriber(&state, &deletion, &subscriber).await;
            (subscriber, outcome)
        });
    }

    let mut results = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        let Ok((subscriber, outcome)) = joined else {
            continue;
        };
        let _ = state.secrets.mark_delete_delivery(
            &deletion.collection,
            &deletion.key,
            deletion.revision,
            &subscriber,
            outcome.clone(),
            now_secs(),
        );
        match outcome {
            Ok(()) => results.push(json!({
                "subscriber": subscriber,
                "delivered": true,
            })),
            Err(error) => {
                log::warn!(
                    "push secret deletion {}/{} revision {} to {subscriber} failed: {error}",
                    deletion.collection,
                    deletion.key,
                    deletion.revision
                );
                results.push(json!({
                    "subscriber": subscriber,
                    "delivered": false,
                    "error": error,
                }));
            }
        }
    }
    results
}

fn summary(record: &CredentialRecord) -> Value {
    json!({
        "credential_id": record.credential_id,
        "subject": record.subject,
        "owner": record.owner,
        "purpose": record.purpose,
        "roles": record.roles,
        "resources": record.resources,
        "audience": record.audience,
        "break_glass": record.break_glass,
        "issued_at": record.issued_at,
        "expires_at": record.expires_at,
        "revision": record.revision,
        "revoked_at": record.revoked_at,
        "last_used_at": record.last_used_at,
    })
}

fn err(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    ApiError::new(status, code, message).into_response()
}

/// 本部署没配必需的 CA / 签发材料：**配置问题**，重试不会变好。
///
/// 503 的默认 `retryable` 是 `true`（瞬时上游故障语义），这里必须显式改口，
/// 否则页面会一直给一个永远不会成功的「重试」按钮。
fn enrollment_disabled(message: impl Into<String>) -> Response {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "enrollment_disabled",
        message,
    )
    .with_retryable(false)
    .into_response()
}

/// 没匹配到路由：与业务错误同一个信封（页面不用为它开一个分支）。
async fn unknown_route(uri: axum::http::Uri) -> Response {
    err(
        StatusCode::NOT_FOUND,
        "unknown_route",
        format!("no route matches {uri}"),
    )
}

/// 路由存在但方法不对：同样走信封，并把 `Allow` 说清楚。
async fn method_not_allowed(method: axum::http::Method, uri: axum::http::Uri) -> Response {
    err(
        StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        format!("{method} is not allowed on {uri}"),
    )
}

/// 把一次推送失败投影成对外错误。
///
/// 两类原因**处置完全不同**，所以状态码与 `retryable` 分开；`code` 与生态分类直接取自
/// `PushError` 的 `ErrorIdentityProvider` 实现 —— 叫法只有一处。
///
/// - 上游 **4xx 拒绝**（如 `audience_mismatch`）：`409 verifier_rejected`、**不可重试** ——
///   它是配置/契约问题，重试一辈子也不会成功。上游业务码进 `fields.upstream_code`，
///   页面可据此直接说“两边受众名不一致”。
/// - **连不上 / TLS / 超时**：`502 verifier_unreachable`、**可重试**。
/// - 本地造请求就失败（签名、序列化）：`502 push_internal`、**不可重试** —— 签名失败是
///   确定性的，重试不会自己变好。
///
/// 三个分支都带 `no-store`：签发路径上的错误体会携带明文 `credential.token`。
fn verifier_failure(error: &crate::push::PushError) -> ApiError {
    use crate::push::PushError;
    use orion_error::reason::ErrorIdentityProvider;

    let code = error.stable_code();
    let category = error.error_category().as_str();
    match error {
        PushError::Rejected {
            peer,
            status,
            code: upstream_code,
            message,
            ..
        } => {
            let client_side = (400..500).contains(status);
            let summary = match upstream_code {
                Some(upstream_code) => {
                    format!("the verifier rejected this credential ({upstream_code}): {message}")
                }
                None => format!("the verifier rejected this credential: {message}"),
            };
            ApiError::new(
                if client_side {
                    StatusCode::CONFLICT
                } else {
                    StatusCode::BAD_GATEWAY
                },
                code,
                summary,
            )
            .with_retryable(!client_side)
            .with_field("peer", peer.clone())
            .with_field("upstream_status", status.to_string())
            .with_optional_field("upstream_code", error.code().map(str::to_string))
            .with_no_store()
            .with_cause(error)
            .with_cause_category(category)
        }
        PushError::Unreachable {
            peer,
            endpoint,
            detail,
            ..
        } => ApiError::new(
            StatusCode::BAD_GATEWAY,
            code,
            format!("could not reach the verifier {peer:?}; nothing was delivered"),
        )
        .with_retryable(true)
        .with_field("peer", peer.clone())
        .with_field("endpoint", endpoint.clone())
        .with_no_store()
        .with_cause(detail)
        .with_cause_category(category),
        PushError::Internal { detail, .. } => ApiError::new(
            StatusCode::BAD_GATEWAY,
            code,
            "the credential was stored but could not be pushed (internal error); \
             this is a local fault, retrying will not help",
        )
        .with_retryable(false)
        .with_no_store()
        .with_cause(detail)
        .with_cause_category(category),
    }
}

fn mode_name(mode: AuthMode) -> &'static str {
    match mode {
        AuthMode::Token => "token",
        AuthMode::Oidc => "oidc",
    }
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

fn generate_token() -> String {
    format!("{TOKEN_PREFIX}{}", random_hex(32))
}

fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    getrandom::fill(&mut buffer).expect("OS entropy");
    buffer.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn sha256_hex(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{IssueConfig, OnboardingConfig, ServerConfig, StorageConfig, TrustConfig};
    use crate::onboarding::TicketStore;

    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    /// 默认 harness 用的口令（以及它在审计里的身份）。
    ///
    /// 以前默认是 `ingress`（操作者头即身份）。它被删掉后，测试统一走 token ——
    /// “谁在操作”不再是一个可以被请求方写出来的头。
    const PAGE_PASSWORD: &str = "page-password";

    /// token 模式的审计身份：`admin:<sha256 前 12 位>`。
    fn page_actor() -> String {
        admin_actor(&wist_auth::sha256_hex(PAGE_PASSWORD))
    }
    const CLIENT_CA_PEM: &str = "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n";

    struct Harness {
        _dir: TempDir,
        state: AppState,
    }

    impl Harness {
        fn new() -> Self {
            Self::with_server(ServerConfig {
                listen_addr: "127.0.0.1:8443".to_string(),
                mode: AuthMode::Token,
                admin_password_hash: wist_auth::sha256_hex(PAGE_PASSWORD),
                trusted_peers: vec!["127.0.0.1/32".to_string()],
                public_base_url: None,
            })
        }

        /// 发布态的形态：页面口令（`mode = token`），配置里只有 sha256。
        fn new_token(password: &str) -> Self {
            Self::with_server(ServerConfig {
                listen_addr: "127.0.0.1:8443".to_string(),
                mode: AuthMode::Token,
                admin_password_hash: wist_auth::sha256_hex(password),
                trusted_peers: Vec::new(),
                public_base_url: None,
            })
        }

        /// 现场形态：外面还有一层反代，对外基址只能由配置给（`$host` 不带端口）。
        fn with_public_base(base: &str) -> Self {
            Self::with_server(ServerConfig {
                listen_addr: "127.0.0.1:8443".to_string(),
                mode: AuthMode::Token,
                admin_password_hash: wist_auth::sha256_hex(PAGE_PASSWORD),
                trusted_peers: vec!["127.0.0.1/32".to_string()],
                public_base_url: Some(base.to_string()),
            })
        }

        fn with_server(server: ServerConfig) -> Self {
            let dir = TempDir::new();
            let peers =
                Arc::new(PeerRegistry::open(dir.path.join("peers.json")).expect("open registry"));
            let config = Config {
                server,
                storage: StorageConfig {
                    path: dir.path.join("credentials.db"),
                    secrets_path: dir.path.join("secrets.json"),
                },
                issue: IssueConfig {
                    digest: "sha256".to_string(),
                    max_ttl_seconds: 2_592_000,
                    break_glass_max_ttl_seconds: 7_776_000,
                    overlap_seconds: 300,
                    signing_key: None,
                    signing_dir: None,
                    issuer_roots: Vec::new(),
                    issuer_root_rotate_days: 0,
                },
                push: None,
                onboarding: OnboardingConfig {
                    dir: None,
                    store_path: dir.path.join("peers.json"),
                    script_ttl_seconds: 900,
                    ca_cert: None,
                    ca_key: None,
                    client_ca: None,
                    peer_cert_ttl_seconds: 7_776_000,
                    heartbeat_seconds: 30,
                    peer_dirs: Vec::new(),
                },
                trust: TrustConfig {
                    store_path: dir.path.join("trust-anchors.json"),
                    expiry_warn_days: 30,
                    include_issuer_keys_in_bundle: false,
                    pull_interval_seconds: 300,
                    signing_key: None,
                },
                secret_schema: crate::config::SecretSchemaConfig {
                    pull_interval_seconds: 300,
                    allowed_peers: vec!["wist-center".to_string()],
                },
            };
            let store = Store::open(config.storage.path.clone()).expect("open store");
            let secrets = Arc::new(
                crate::secrets::SecretStore::open(dir.path.join("secrets.json"))
                    .expect("secret store"),
            );
            let trust = Arc::new(
                TrustService::open(config.trust.store_path.clone(), None, 30)
                    .expect("open trust service"),
            );
            Self {
                _dir: dir,
                state: AppState {
                    config: Arc::new(config),
                    store: Arc::new(store),
                    push: None,
                    boarding: Arc::new(TicketStore::new(900)),
                    signer: None,
                    peers,
                    trust: Some(trust),
                    issuer_keys: None,
                    secrets,
                },
            }
        }

        /// 注册一个认证系统（走注册表，与页面同一个入口）。
        fn with_peer(self, name: &str, host: &str) -> Self {
            self.with_peer_roles(name, host, &["investigation:run", "read"])
        }

        /// 注册一个**没登记角色**的认证系统（接入时没带 `--roles`）。
        fn with_peer_without_roles(self, name: &str, host: &str) -> Self {
            self.with_peer_roles(name, host, &[])
        }

        fn with_peer_roles(self, name: &str, host: &str, roles: &[&str]) -> Self {
            self.state
                .peers
                .create(
                    NewPeer {
                        name: name.to_string(),
                        host: Some(host.to_string()),
                        endpoint: Some(format!("https://{host}:19443/api/v1/internal/credentials")),
                        healthz: None,
                        roles: roles.iter().map(|role| (*role).to_string()).collect(),
                        config_path: None,
                        install_dir: None,
                        restart_cmd: None,
                    },
                    "test",
                )
                .expect("create peer");
            self
        }

        /// 手工分发的认证系统：**地址被撤销**（建了再清），所以签发不会去推。
        ///
        /// 建的时候必须给地址（没有地址的系统不允许存在），撤销是一个**显式动作**。
        fn with_peer_manual(self, name: &str, host: &str, roles: &[&str]) -> Self {
            self.state
                .peers
                .create(
                    NewPeer {
                        name: name.to_string(),
                        host: Some(host.to_string()),
                        endpoint: Some(format!("https://{host}:19443/api/v1/internal/credentials")),
                        healthz: None,
                        roles: roles.iter().map(|role| (*role).to_string()).collect(),
                        config_path: None,
                        install_dir: None,
                        restart_cmd: None,
                    },
                    "test",
                )
                .expect("create peer");
            self.state.peers.set_endpoint(name, None).expect("clear");
            self
        }

        /// 备齐接入能力：真的签发 CA + 客户端信任锚，让 `mint`/`enroll` 走得通。
        fn with_signer(mut self) -> Self {
            let (signer, cert_pem, key_pem) =
                wist_pki::CertificateAuthority::generate("wist test CA").expect("generate CA");
            let cert_path = self._dir.path.join("ca.crt");
            let key_path = self._dir.path.join("ca.key");
            let client_ca_path = self._dir.path.join("client-ca.pem");
            std::fs::write(&cert_path, cert_pem).unwrap();
            std::fs::write(&key_path, key_pem).unwrap();
            std::fs::write(&client_ca_path, CLIENT_CA_PEM).unwrap();

            let mut config = (*self.state.config).clone();
            config.onboarding.ca_cert = Some(cert_path);
            config.onboarding.ca_key = Some(key_path);
            config.onboarding.client_ca = Some(client_ca_path);
            self.state.config = Arc::new(config);
            self.state.signer = Some(Arc::new(signer));
            self
        }

        /// 配上 P-384 issuer keyset（root key + signing_dir + legacy Ed25519 钥）。
        fn with_issuer_keys(self) -> Self {
            self.with_issuer_roots_days(1, 0)
        }

        /// 配上 issuer keyset 并启用自动 root 轮换周期（天）。
        fn with_issuer_keys_rotate_days(self, days: u64) -> Self {
            self.with_issuer_roots_days(1, days)
        }

        /// 配两把 root（过渡期双签）：用于验证接入包/keyset 多 root 下发。
        fn with_two_issuer_roots(self) -> Self {
            self.with_issuer_roots_days(2, 0)
        }

        fn with_issuer_roots_days(mut self, root_count: usize, rotate_days: u64) -> Self {
            let (legacy_pkcs8, _) = wist_auth::signing::generate_signing_key(
                wist_auth::signing::SignatureAlgorithm::Ed25519,
            )
            .expect("legacy key");
            let legacy =
                crate::config::SigningKey::from_pkcs8(legacy_pkcs8).expect("legacy signer");
            let mut roots = Vec::new();
            for index in 0..root_count {
                let (root_pkcs8, _) = wist_auth::signing::generate_signing_key(
                    wist_auth::signing::SignatureAlgorithm::EcdsaP384Sha384,
                )
                .expect("root key");
                let name = if index == 0 {
                    "issuer-root.key".to_string()
                } else {
                    format!("issuer-root-{}.key", index + 1)
                };
                let path = self._dir.path.join(name);
                std::fs::write(&path, root_pkcs8).unwrap();
                roots.push(crate::config::IssuerRootConfig {
                    path,
                    alg: wist_auth::signing::SignatureAlgorithm::EcdsaP384Sha384,
                    kid: format!("root-{}", index + 1),
                });
            }
            let mut config = (*self.state.config).clone();
            config.issue.signing_key = Some(legacy.clone());
            config.issue.signing_dir = Some(self._dir.path.join("signing"));
            config.issue.issuer_roots = roots;
            config.issue.issuer_root_rotate_days = rotate_days;
            self.state.config = Arc::new(config);
            let slot = Arc::new(std::sync::RwLock::new(Some(Arc::new(legacy))));
            let trust_info = self.state.trust.as_ref().and_then(|trust| {
                trust.signing_public_hex().and_then(|hex| {
                    trust.signing_alg().and_then(|alg| {
                        trust
                            .signing_kid()
                            .map(|kid| crate::issuer_keys::TrustKeyInfo {
                                kid,
                                alg,
                                public_key: hex,
                            })
                    })
                })
            });
            let bundle_slot = self
                .state
                .trust
                .as_ref()
                .map(|trust| trust.signer_slot())
                .unwrap_or_else(|| Arc::new(std::sync::RwLock::new(None)));
            let service = crate::issuer_keys::IssuerKeyService::open(
                &self.state.config.issue,
                trust_info,
                slot,
                bundle_slot,
            )
            .expect("open keyset")
            .expect("keyset enabled");
            if let Some(trust) = self.state.trust.as_ref() {
                let reopened = TrustService::open_with_signer_slot_and_settings(
                    self.state.config.trust.store_path.clone(),
                    trust.signer_slot(),
                    self.state.config.trust.expiry_warn_days,
                    trust.include_issuer_keys_in_bundle(),
                    Some(service.clone()),
                )
                .expect("reopen trust with issuer keys");
                self.state.trust = Some(Arc::new(reopened));
            }
            self.state.issuer_keys = Some(service);
            self
        }

        /// 配上 P-384 trust-bundle 签名钥（bundle 生成/验证用）。
        fn with_trust_signing(mut self) -> Self {
            let (pkcs8, _public) = wist_auth::signing::generate_signing_key(
                wist_auth::signing::SignatureAlgorithm::EcdsaP384Sha384,
            )
            .expect("generate signing key");
            let path = self._dir.path.join("trust-bundle.key");
            std::fs::write(&path, pkcs8).unwrap();
            let key = crate::trust::BundleSigningKey::load(&crate::config::BundleKeyConfig {
                path,
                alg: "ecdsa-p384-sha384".to_string(),
                kid: "trust-bundle-1".to_string(),
            })
            .expect("load signing key");
            let trust =
                TrustService::open(self.state.config.trust.store_path.clone(), Some(key), 30)
                    .expect("open trust service");
            self.state.trust = Some(Arc::new(trust));
            self
        }

        /// 带上 `If-None-Match` 发请求（ETag/304 用）。
        async fn call_with_if_none_match(
            &self,
            uri: &str,
            credential: &str,
            etag: &str,
        ) -> (StatusCode, HeaderMap) {
            let request = Request::builder()
                .method("GET")
                .uri(uri)
                .header("authorization", format!("Bearer {credential}"))
                .header("if-none-match", etag)
                .body(Body::empty())
                .unwrap();
            let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
            let mut request = request;
            request.extensions_mut().insert(ConnectInfo(peer));
            let response = router(self.state.clone()).oneshot(request).await.unwrap();
            (response.status(), response.headers().clone())
        }

        async fn call(
            &self,
            method: &str,
            uri: &str,
            credential: Option<&str>,
            peer: &str,
            body: Option<Value>,
        ) -> (StatusCode, Value) {
            let (status, _, value) = self
                .call_with_headers(method, uri, credential, peer, body)
                .await;
            (status, value)
        }

        /// 轮换现在是异步任务：等后台 `root_rotation_running` 归零，返回最终的 issuer-keys 视图。
        async fn wait_rotation_idle(&self) -> Value {
            for _ in 0..400 {
                let (_, keys) = self
                    .call(
                        "GET",
                        "/api/v1/issuer-keys",
                        Some(PAGE_PASSWORD),
                        "127.0.0.1",
                        None,
                    )
                    .await;
                if keys["root_rotation_running"] != true {
                    return keys;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            panic!("root rotation did not finish in time");
        }

        async fn call_with_headers(
            &self,
            method: &str,
            uri: &str,
            credential: Option<&str>,
            peer: &str,
            body: Option<Value>,
        ) -> (StatusCode, HeaderMap, Value) {
            let mut builder = Request::builder().method(method).uri(uri);
            // 第 3 个参数是“页面口令” —— 全仓只有 `Authorization: Bearer` 一条路，
            // 不再有“反代注入的操作者头”那种可以被请求方伪造的身份来源。
            if let Some(credential) = credential {
                builder = builder.header("authorization", format!("Bearer {credential}"));
            }
            let request = match body {
                Some(body) => builder
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
                None => builder.body(Body::empty()).unwrap(),
            };
            let peer: SocketAddr = format!("{peer}:40000").parse().unwrap();
            let mut request = request;
            request.extensions_mut().insert(ConnectInfo(peer));

            let response = router(self.state.clone()).oneshot(request).await.unwrap();
            let status = response.status();
            let headers = response.headers().clone();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            let value = if bytes.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&bytes).unwrap()
            };
            (status, headers, value)
        }

        fn store_text(&self) -> String {
            std::fs::read_to_string(&self.state.config.storage.path).unwrap_or_default()
        }

        /// 接入脚本是纯文本，不能走 JSON 解码那条路。
        async fn call_text(
            &self,
            method: &str,
            uri: &str,
            credential: Option<&str>,
            peer: &str,
        ) -> (StatusCode, String) {
            let mut builder = Request::builder().method(method).uri(uri);
            if let Some(credential) = credential {
                builder = builder.header("authorization", format!("Bearer {credential}"));
            }
            let mut request = builder.body(Body::empty()).unwrap();
            let peer: SocketAddr = format!("{peer}:40000").parse().unwrap();
            request.extensions_mut().insert(ConnectInfo(peer));

            let response = router(self.state.clone()).oneshot(request).await.unwrap();
            let status = response.status();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            (status, String::from_utf8_lossy(&bytes).to_string())
        }
    }

    fn create_body() -> Value {
        json!({
            "subject": "ci-nightly",
            "purpose": "nightly disk inspection",
            "roles": ["investigation:run"],
            "resources": { "agents": ["agent-7f3"] },
            "audience": "wist-center"
        })
    }

    #[tokio::test]
    async fn landing_and_healthz_are_reachable_without_auth() {
        let harness = Harness::new();

        let (status, body) = harness.call("GET", "/", None, "127.0.0.1", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["service"], "wist-cred");
        let endpoints: Vec<&str> = body["endpoints"]
            .as_array()
            .expect("endpoints")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(!endpoints.is_empty());
        // 自述清单得与实际路由同源：漏一条就在自助排障时多一次“真的没这个接口吗”。
        for route in [
            "GET  /api/v1/version",
            "GET  /api/v1/credentials",
            "POST /api/v1/credentials",
            "POST /api/v1/credentials/{id}/revoke",
            "POST /api/v1/credentials/{id}/redeliver",
            "GET  /api/v1/peers",
            "POST /api/v1/peers",
            "POST /api/v1/peers/{name}/endpoint",
            "POST /api/v1/peers/{name}/trust-anchors/pull",
            "DELETE /api/v1/peers/{name}",
            "POST /api/v1/peers/{name}/enrollment-tickets",
            "GET  /api/v1/trust-anchors",
            "POST /api/v1/trust-anchors",
            "GET  /api/v1/trust-anchors/{id}",
            "PUT  /api/v1/trust-anchors/{id}",
            "DELETE /api/v1/trust-anchors/{id}",
            "POST /api/v1/trust-anchors/{id}/enable",
            "POST /api/v1/trust-anchors/{id}/disable",
            "GET  /api/v1/trust-bundle",
            "GET  /api/v1/issuer-keys",
            "POST /api/v1/issuer-keys",
            "POST /api/v1/issuer-keys/{kid}/activate",
            "POST /api/v1/issuer-keys/rotate-trust-bundle",
            "POST /api/v1/issuer-keys/roots",
            "POST /api/v1/issuer-keys/rotate-root",
            "POST /api/v1/issuer-keys/{kid}/retire",
            "GET  /enroll/{token}/join.sh",
            "GET  /enroll/{token}/peer",
            "GET  /enroll/{token}/bundle",
            "POST /enroll/{token}/trust-anchors",
            "POST /enroll/{token}/certificate",
        ] {
            assert!(endpoints.contains(&route), "landing is missing {route}");
        }

        let (status, body) = harness
            .call("GET", "/healthz", None, "127.0.0.1", None)
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["status"], "ok");
    }

    /// 页面右上角的三个版本号要能在“还没登录”时答出来（与 `/healthz` 同一口径）：
    /// `token` 模式下**不带口令**也必须 200 —— 否则刷新页面时那一行永远是 `—`。
    #[tokio::test]
    async fn version_endpoint_answers_without_a_password() {
        let harness = Harness::new_token("page-password");

        let (status, body) = harness
            .call("GET", "/api/v1/version", None, "127.0.0.1", None)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["name"], "wist-cred");
        assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
        // `stack_version` 只在真读到栈的 `version.txt` 时返回：要么缺省，要么非空字符串，
        // 不能是 `null` / 空串（那是“编了个值”，页面会把它显示成版本号）。
        match body.get("stack_version") {
            None => {}
            Some(Value::String(value)) => assert!(!value.trim().is_empty(), "{body}"),
            other => panic!("unexpected stack_version: {other:?}"),
        }
    }

    // ── 推送失败的投影：上游拒绝 vs 连不上 ────────────────────────────────

    #[test]
    fn an_upstream_4xx_rejection_is_a_conflict_and_not_retryable() {
        let error = crate::push::PushError::Rejected {
            action: "register",
            peer: "wist-field".to_string(),
            endpoint: "https://field/api/v1/internal/credentials".to_string(),
            status: 400,
            code: Some("audience_mismatch".to_string()),
            message: "this service is wist-field-api".to_string(),
        };
        let api = super::verifier_failure(&error);
        assert_eq!(api.status(), StatusCode::CONFLICT);
        assert_eq!(api.code(), "verifier_rejected");
        assert_eq!(api.retryable(), Some(false), "改配置才好，重试无用");
        assert_eq!(api.field("peer"), Some("wist-field"));
        assert_eq!(api.field("upstream_status"), Some("400"));
        assert_eq!(api.field("upstream_code"), Some("audience_mismatch"));
    }

    #[test]
    fn an_unreachable_verifier_is_a_retryable_gateway_error() {
        let error = crate::push::PushError::Unreachable {
            action: "register",
            peer: "wist-center".to_string(),
            endpoint: "https://center/api/v1/internal/credentials".to_string(),
            detail: "tcp connect error".to_string(),
        };
        let api = super::verifier_failure(&error);
        assert_eq!(api.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(api.code(), "verifier_unreachable");
        assert_eq!(
            api.retryable(),
            Some(true),
            "连不上是瞬时故障，稍后重试才有意义"
        );
        assert_eq!(api.field("peer"), Some("wist-center"));
        assert_eq!(api.field("upstream_status"), None);
    }

    #[test]
    fn an_upstream_5xx_rejection_is_retryable() {
        let error = crate::push::PushError::Rejected {
            action: "register",
            peer: "wist-field".to_string(),
            endpoint: "https://field/api".to_string(),
            status: 503,
            code: None,
            message: String::new(),
        };
        let api = super::verifier_failure(&error);
        assert_eq!(api.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(api.retryable(), Some(true));
    }

    /// 签名 / 序列化失败是确定性的：重试不会自己变好，页面不许给“重试”按钮。
    #[test]
    fn a_local_push_failure_is_not_retryable() {
        let error = crate::push::PushError::Internal {
            action: "sign",
            detail: "signing key is unusable".to_string(),
        };
        let api = super::verifier_failure(&error);
        assert_eq!(api.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(api.code(), "push_internal");
        assert_eq!(api.retryable(), Some(false));
    }

    /// 没配 CA / 签发材料是配置问题：503 的默认 `retryable` 是 true，必须显式改口。
    #[tokio::test]
    async fn a_disabled_enrollment_is_not_retryable() {
        let harness = Harness::new().with_peer("wist-center", "center.internal");
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/peers/wist-center/enrollment-tickets",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["error"]["code"], "enrollment_disabled");
        assert_eq!(body["error"]["retryable"], false, "重试不会把 CA 变出来");
    }

    /// 未匹配路由 / 方法不对也要是信封，否则页面只能报 `unknown_error`。
    #[tokio::test]
    async fn unknown_routes_and_methods_use_the_error_envelope() {
        let harness = Harness::new();

        let (status, body) = harness
            .call(
                "GET",
                "/api/v1/nope",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"]["code"], "unknown_route");
        assert_eq!(body["error"]["retryable"], false);
        assert!(body["error"]["correlation_id"].is_string(), "got {body}");

        let (status, body) = harness
            .call(
                "PUT",
                "/api/v1/credentials",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(body["error"]["code"], "method_not_allowed");
    }

    #[tokio::test]
    async fn create_returns_token_once_and_stores_only_the_digest() {
        let harness = Harness::new();
        let (status, headers, body) = harness
            .call_with_headers(
                "POST",
                "/api/v1/credentials",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(create_body()),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        // 明文令牌只出现这一次：响应不能被任何一层缓存住。
        assert_eq!(
            headers
                .get(header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-store")
        );

        let token = body["token"].as_str().expect("token").to_string();
        assert!(token.starts_with(TOKEN_PREFIX));
        assert_eq!(body["owner"], page_actor());
        assert_eq!(body["revision"], 1);

        let stored = harness.store_text();
        assert!(
            !stored.contains(&token),
            "plaintext token must never hit disk"
        );
        assert!(
            stored.contains(&sha256_hex(&token)),
            "digest must be stored"
        );

        // 列表永远不返回明文或摘要
        let (status, listed) = harness
            .call(
                "GET",
                "/api/v1/credentials",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let text = listed.to_string();
        assert!(!text.contains(&token));
        assert!(!text.contains(&sha256_hex(&token)));
    }

    #[tokio::test]
    async fn token_mode_rejects_missing_and_wrong_passwords() {
        const PASSWORD: &str = "0123456789abcdef01234567";
        let harness = Harness::new_token(PASSWORD);

        // 没带凭据（页面还没输口令）
        let (status, body) = harness
            .call("GET", "/api/v1/credentials", None, "127.0.0.1", None)
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"]["code"], "missing_admin_bearer_token");

        // 口令不对：必须是 `invalid_*` —— 页面靠这个码把错的本地口令清掉。
        let (status, body) = harness
            .call(
                "GET",
                "/api/v1/credentials",
                Some("wrong-password"),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"]["code"], "invalid_admin_bearer_token");
    }

    #[tokio::test]
    async fn token_mode_accepts_the_page_password() {
        const PASSWORD: &str = "0123456789abcdef01234567";
        let harness = Harness::new_token(PASSWORD);

        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/credentials",
                Some(PASSWORD),
                "127.0.0.1",
                Some(create_body()),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");

        // 审计里的“发起人”是指纹，既不是口令，也不是笼统的 admin。
        let owner = body["owner"].as_str().expect("owner");
        let fingerprint: String = wist_auth::sha256_hex(PASSWORD).chars().take(12).collect();
        assert_eq!(owner, format!("admin:{fingerprint}"));
        assert!(!owner.contains(PASSWORD));
    }

    #[tokio::test]
    async fn token_mode_keeps_the_peer_allowlist() {
        // `trusted_peers` 是真的一道锁（不是“只有某种模式才生效”的装饰）。
        let mut harness = Harness::new_token("0123456789abcdef01234567");
        let mut config = (*harness.state.config).clone();
        config.server.trusted_peers = vec!["127.0.0.1/32".to_string()];
        harness.state.config = Arc::new(config);

        let (status, body) = harness
            .call(
                "GET",
                "/api/v1/credentials",
                Some("0123456789abcdef01234567"),
                "10.9.9.9",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"]["code"], "untrusted_peer");
    }

    #[tokio::test]
    async fn token_mode_leaves_the_onboarding_face_open_to_the_ticket() {
        // 取接入脚本的是 X（机器），它没有口令 —— 这条路只能靠 URL 里那张一次性券。
        let harness = Harness::new_token("0123456789abcdef01234567")
            .with_peer("wist-ingest", "ingest.internal")
            .with_signer();
        let (status, minted) = harness
            .call(
                "POST",
                "/api/v1/peers/wist-ingest/enrollment-tickets",
                Some("0123456789abcdef01234567"),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{minted}");
        let path = minted["path"].as_str().expect("path").to_string();
        // 券要**单独**给出来：自注册页（`/__init`）只收这一串，不需要 join.sh。
        let ticket = minted["ticket"].as_str().expect("ticket").to_string();
        assert!(ticket.starts_with("wot_"), "{ticket}");
        assert_eq!(
            path,
            format!("/enroll/{ticket}/join.sh"),
            "ticket 与 path 必须指向同一张券"
        );

        // 不带任何口令：靠券本身。
        let (status, body) = harness.call_text("GET", &path, None, "127.0.0.1").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("curl") || body.contains("#!/"), "{body}");
    }

    #[tokio::test]
    async fn token_mode_still_serves_the_health_probe_without_a_password() {
        // 探针/落地页不该要口令：容器健康检查、反代保活都靠它们。
        let harness = Harness::new_token("0123456789abcdef01234567");
        let (status, _) = harness
            .call("GET", "/healthz", None, "127.0.0.1", None)
            .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn untrusted_peer_is_rejected() {
        let harness = Harness::new();
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/credentials",
                Some(PAGE_PASSWORD),
                "10.9.9.9",
                Some(create_body()),
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"]["code"], "untrusted_peer");
    }

    #[tokio::test]
    async fn ttl_is_clamped_to_the_cap() {
        let harness = Harness::new();
        let mut body = create_body();
        body["ttl_seconds"] = json!(99_999_999_999u64);
        let (status, created) = harness
            .call(
                "POST",
                "/api/v1/credentials",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(body),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);

        let issued = created["issued_at"].as_i64().unwrap();
        let expires = created["expires_at"].as_i64().unwrap();
        assert_eq!(expires - issued, 2_592_000);
    }

    #[tokio::test]
    async fn break_glass_uses_the_longer_cap() {
        let harness = Harness::new();
        let mut body = create_body();
        body["break_glass"] = json!(true);
        body["ttl_seconds"] = json!(99_999_999_999u64);
        let (status, created) = harness
            .call(
                "POST",
                "/api/v1/credentials",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(body),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);
        let issued = created["issued_at"].as_i64().unwrap();
        let expires = created["expires_at"].as_i64().unwrap();
        assert_eq!(expires - issued, 7_776_000);
    }

    #[tokio::test]
    async fn purpose_is_required() {
        let harness = Harness::new();
        let mut body = create_body();
        body["purpose"] = json!("   ");
        let (status, created) = harness
            .call(
                "POST",
                "/api/v1/credentials",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(body),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(created["error"]["code"], "purpose_required");
    }

    #[tokio::test]
    async fn audience_must_be_a_registered_auth_system() {
        let harness = Harness::new().with_peer("wist-center", "center.internal");
        let mut body = create_body();
        body["audience"] = json!("wist-elsewhere");
        let (status, created) = harness
            .call(
                "POST",
                "/api/v1/credentials",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(body),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(created["error"]["code"], "audience_not_configured");
    }

    #[tokio::test]
    async fn an_empty_registry_still_allows_manual_distribution() {
        // P2 行为：还没登记任何认证系统时，凭证照发（靠人工分发），不因为没目标而失败。
        let harness = Harness::new();
        let (status, _) = harness
            .call(
                "POST",
                "/api/v1/credentials",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(create_body()),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);
    }

    #[tokio::test]
    async fn policy_reports_the_ttl_caps_to_the_page() {
        let harness = Harness::new();
        let (status, _) = harness
            .call("GET", "/api/v1/policy", None, "127.0.0.1", None)
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, body) = harness
            .call(
                "GET",
                "/api/v1/policy",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["max_ttl_seconds"], 2_592_000);
        assert_eq!(body["break_glass_max_ttl_seconds"], 7_776_000);
        assert_eq!(body["digest"], "sha256");
    }

    #[test]
    fn subject_falls_back_to_the_audience() {
        let body: CreateRequest = serde_json::from_value(json!({
            "purpose": "nightly",
            "roles": ["read"],
            "audience": "wist-ingest"
        }))
        .expect("subject is optional in the request");
        assert_eq!(body.subject, "", "absent subject must not fail to parse");

        let explicit: CreateRequest = serde_json::from_value(json!({
            "subject": "ci-nightly",
            "purpose": "nightly",
            "roles": ["read"],
            "audience": "wist-ingest"
        }))
        .expect("explicit subject still works");
        assert_eq!(explicit.subject, "ci-nightly");
    }

    #[tokio::test]
    async fn a_credential_can_be_created_without_a_subject() {
        let harness = Harness::new().with_peer_manual(
            "wist-ingest",
            "ingest.internal",
            &["investigation:run", "read"],
        );
        let (status, created) = harness
            .call(
                "POST",
                "/api/v1/credentials",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({
                    "purpose": "页面不发程序名",
                    "roles": ["read"],
                    "audience": "wist-ingest"
                })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "body: {created}");
        // 身份不能为空（wist-auth 侧会拒），所以回落到固定值。
        assert_eq!(created["subject"], "default");
        assert_eq!(created["audience"], "wist-ingest");
    }

    #[tokio::test]
    async fn a_role_the_peer_did_not_register_is_rejected() {
        let harness = Harness::new().with_peer("wist-ingest", "ingest.internal");
        let mut body = create_body();
        body["audience"] = json!("wist-ingest");
        body["roles"] = json!(["pipeline:write"]);
        let (status, created) = harness
            .call(
                "POST",
                "/api/v1/credentials",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(body),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(created["error"]["code"], "role_not_supported");
        // 错误信息里要写出对方到底支持什么，不然没法自助。
        assert!(
            created["error"]["message"]
                .as_str()
                .unwrap()
                .contains("investigation:run"),
            "unexpected: {created}"
        );
    }

    #[tokio::test]
    async fn a_peer_that_registered_no_roles_cannot_be_issued_for() {
        // 角色只认注册表：对方没登记自己能验什么，就没有可选项，签出去也永远验不过。
        let harness = Harness::new().with_peer_without_roles("wist-ingest", "ingest.internal");
        let mut body = create_body();
        body["audience"] = json!("wist-ingest");
        let (status, created) = harness
            .call(
                "POST",
                "/api/v1/credentials",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(body),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(created["error"]["code"], "roles_not_registered");
        // 错误信息要告诉人往哪里补。
        assert!(
            created["error"]["message"]
                .as_str()
                .unwrap()
                .contains("--roles"),
            "unexpected: {created}"
        );
    }

    #[tokio::test]
    async fn credential_roles_are_normalized_before_they_are_checked() {
        // `" read "` 能过白名单，但到了 X 那边会被 `known_roles` 裁掉 ——
        // 那等于发了一把静默少权限的钥匙。所以先归一化，再判对方认不认识。
        let harness = Harness::new().with_peer_manual(
            "wist-ingest",
            "ingest.internal",
            &["investigation:run", "read"],
        );
        let mut body = create_body();
        body["audience"] = json!("wist-ingest");
        body["roles"] = json!([" read ", "read", ""]);
        let (status, created) = harness
            .call(
                "POST",
                "/api/v1/credentials",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(body),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        assert_eq!(created["roles"], json!(["read"]));

        // 字符集仍然是边界（与认证系统的角色表同一套规则）。
        let mut bad = create_body();
        bad["audience"] = json!("wist-ingest");
        bad["roles"] = json!(["bad'role"]);
        let (status, rejected) = harness
            .call(
                "POST",
                "/api/v1/credentials",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(bad),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
        assert_eq!(rejected["error"]["code"], "invalid_roles");
    }

    #[tokio::test]
    async fn oversized_free_text_is_rejected() {
        let harness = Harness::new().with_peer_manual("wist-ingest", "ingest.internal", &["read"]);
        for (field, value, code) in [
            ("purpose", "x".repeat(201), "purpose_too_long"),
            ("subject", "s".repeat(129), "subject_too_long"),
            ("audience", "a".repeat(64), "audience_too_long"),
        ] {
            let mut body = create_body();
            body["audience"] = json!("wist-ingest");
            body["roles"] = json!(["read"]);
            body[field] = json!(value);
            let (status, rejected) = harness
                .call(
                    "POST",
                    "/api/v1/credentials",
                    Some(PAGE_PASSWORD),
                    "127.0.0.1",
                    Some(body),
                )
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {rejected}");
            assert_eq!(rejected["error"]["code"], code, "{field}: {rejected}");
        }
    }

    #[tokio::test]
    async fn create_refuses_to_issue_when_push_is_missing_for_an_endpoint_peer() {
        // 有地址但本部署没配 `[push]`：拒，而且**不落库** —— 否则会存一条“看起来发了”的记录。
        let harness = Harness::new().with_peer("wist-center", "center.internal");
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/credentials",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(create_body()),
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"]["code"], "push_disabled");

        let (_, listed) = harness
            .call(
                "GET",
                "/api/v1/credentials",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert!(
            listed["credentials"]
                .as_array()
                .is_some_and(|items| items.is_empty()),
            "nothing may be stored: {listed}"
        );
    }

    #[tokio::test]
    async fn redeliver_rejects_an_unknown_credential() {
        let harness = Harness::new();
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/credentials/cred_nope/redeliver",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"]["code"], "credential_not_found");
    }

    #[tokio::test]
    async fn redeliver_refuses_a_revoked_credential() {
        // 墓碑不需要重推：撤销本来就是广播出去的，重推一条已撤销的记录只会造成误会。
        let harness = Harness::new();
        let (_, created) = harness
            .call(
                "POST",
                "/api/v1/credentials",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(create_body()),
            )
            .await;
        let id = created["credential_id"].as_str().unwrap().to_string();
        harness
            .call(
                "POST",
                &format!("/api/v1/credentials/{id}/revoke"),
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;

        let (status, body) = harness
            .call(
                "POST",
                &format!("/api/v1/credentials/{id}/redeliver"),
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "credential_revoked");
    }

    #[tokio::test]
    async fn redeliver_names_the_missing_delivery_target_first() {
        // 受众没有收数地址（已撤销）：先说“往哪儿推”，不要先说“没有推送客户端”。
        let harness = Harness::new().with_signer();
        harness
            .call(
                "POST",
                "/api/v1/peers",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({ "name": "wist-center", "host": "center.internal", "roles": ["investigation:run"] })),
            )
            .await;
        let (_, created) = harness
            .call(
                "POST",
                "/api/v1/credentials",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(create_body()),
            )
            .await;
        assert_eq!(created["audience"], "wist-center");
        let id = created["credential_id"].as_str().unwrap().to_string();

        let (status, body) = harness
            .call(
                "POST",
                &format!("/api/v1/credentials/{id}/redeliver"),
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"]["code"], "no_delivery_target");
    }

    #[tokio::test]
    async fn redeliver_needs_a_push_client() {
        // 先在“地址已撤销”状态签发，再把地址补上：这样 create 不会提前被 push_disabled 拦住。
        let harness = Harness::new().with_peer_manual(
            "wist-center",
            "center.internal",
            &["investigation:run", "read"],
        );
        let (_, created) = harness
            .call(
                "POST",
                "/api/v1/credentials",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(create_body()),
            )
            .await;
        let id = created["credential_id"].as_str().unwrap().to_string();
        harness
            .call(
                "POST",
                "/api/v1/peers/wist-center/endpoint",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({ "endpoint": "https://center.internal:19443/api/v1/internal/credentials" })),
            )
            .await;

        let (status, body) = harness
            .call(
                "POST",
                &format!("/api/v1/credentials/{id}/redeliver"),
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"]["code"], "push_disabled");
    }

    #[tokio::test]
    async fn revoke_is_idempotent() {
        let harness = Harness::new();
        let (_, created) = harness
            .call(
                "POST",
                "/api/v1/credentials",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(create_body()),
            )
            .await;
        let id = created["credential_id"].as_str().unwrap().to_string();
        let uri = format!("/api/v1/credentials/{id}/revoke");

        let (status, first) = harness
            .call("POST", &uri, Some(PAGE_PASSWORD), "127.0.0.1", None)
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(first["revision"], 2);
        assert!(!first["revoked_at"].is_null());

        let (status, second) = harness
            .call("POST", &uri, Some(PAGE_PASSWORD), "127.0.0.1", None)
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(second["revision"], 2, "second revoke must not bump again");
        assert_eq!(second["revoked_at"], first["revoked_at"]);
    }

    #[tokio::test]
    async fn unknown_credential_is_404() {
        let harness = Harness::new();
        let (status, body) = harness
            .call(
                "GET",
                "/api/v1/credentials/cred_nope",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"]["code"], "credential_not_found");
    }

    #[tokio::test]
    async fn enroll_url_comes_from_the_configured_public_base() {
        // 反代的 `$host` 不带端口：靠请求头推会把 `:4444` 弄丢，登记会打到别的端口上（现场踩过）。
        let harness = Harness::with_public_base("https://cred.example.com:4444")
            .with_peer("wist-center", "center.internal")
            .with_signer();

        let (status, minted) = harness
            .call(
                "POST",
                "/api/v1/peers/wist-center/enrollment-tickets",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let path = minted["path"].as_str().expect("path");

        let (status, script) = harness.call_text("GET", path, None, "127.0.0.1").await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            script.contains("ENROLL_URL='https://cred.example.com:4444/enroll/"),
            "配置的基址必须原样带上端口，got: {script}"
        );
        assert!(
            script.contains("/certificate'"),
            "登记地址应指向 certificate，got: {script}"
        );
    }

    // ── public_base：配了就信配置，没配才看请求头（2026-11-03 的 404 就是后者丢端口）──

    fn server_with_base(base: Option<&str>) -> ServerConfig {
        ServerConfig {
            listen_addr: "127.0.0.1:8443".to_string(),
            mode: AuthMode::Token,
            admin_password_hash: wist_auth::sha256_hex(PAGE_PASSWORD),
            trusted_peers: Vec::new(),
            public_base_url: base.map(str::to_string),
        }
    }

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(*name, HeaderValue::from_static(value));
        }
        map
    }

    #[test]
    fn public_base_prefers_the_configured_value_over_the_host_header() {
        let server = server_with_base(Some("https://cred.example.com:4444"));
        let headers = headers(&[(header::HOST.as_str(), "other.example.com")]);
        assert_eq!(
            public_base(&server, &headers).as_deref(),
            Some("https://cred.example.com:4444"),
            "反代写什么 Host 都不能盖过显式配置"
        );
    }

    #[test]
    fn public_base_keeps_the_port_when_derived_from_the_host_header() {
        let server = server_with_base(None);
        let headers = headers(&[
            (header::HOST.as_str(), "cred.example.com:4444"),
            ("x-forwarded-proto", "https"),
        ]);
        assert_eq!(
            public_base(&server, &headers).as_deref(),
            Some("https://cred.example.com:4444"),
            "端口是登记能不能到得了 cred 的关键，不能丢"
        );
    }

    #[test]
    fn public_base_defaults_to_https_except_for_loopback() {
        let server = server_with_base(None);
        for (host, want) in [
            ("cred.example.com", "https://cred.example.com"),
            ("127.0.0.1:18443", "http://127.0.0.1:18443"),
            ("localhost:5174", "http://localhost:5174"),
        ] {
            let headers = headers(&[(header::HOST.as_str(), host)]);
            assert_eq!(public_base(&server, &headers).as_deref(), Some(want));
        }
    }

    #[test]
    fn public_base_honours_x_forwarded_proto() {
        let server = server_with_base(None);
        let headers = headers(&[
            (header::HOST.as_str(), "cred.example.com:4444"),
            ("x-forwarded-proto", "http"),
        ]);
        assert_eq!(
            public_base(&server, &headers).as_deref(),
            Some("http://cred.example.com:4444")
        );
    }

    #[test]
    fn public_base_refuses_to_build_from_a_bogus_host() {
        let server = server_with_base(None);
        for bogus in ["", "evil/host", "a b", "host;rm"] {
            let headers = headers(&[(header::HOST.as_str(), bogus)]);
            assert_eq!(public_base(&server, &headers), None, "host={bogus:?}");
        }
        // 没有 Host 宁可返回 None（调用方再用空串），也不要拼出一个半残地址。
        assert_eq!(public_base(&server, &HeaderMap::new()), None);
    }

    #[tokio::test]
    async fn setup_from_the_seed_reaches_the_script() {
        // “命令自带 --config / --restart”的端到端：种子（`identity/…/peer.json`）里给一次，
        // 之后每次签发的脚本都带着它。改它的接口（`/peers/{name}/setup`）0.6.3 已删除，
        // 所以这里从**新建**（种子的同一入口）进去，而不是先建后改。
        let harness = Harness::new().with_signer();
        harness
            .state
            .peers
            .create(
                NewPeer {
                    name: "wist-ingest".to_string(),
                    host: Some("ingest.internal".to_string()),
                    endpoint: Some(
                        "https://ingest.internal:19443/api/v1/internal/credentials".to_string(),
                    ),
                    healthz: None,
                    roles: vec!["investigation:run".to_string()],
                    install_dir: Some("./identity/ingest/cred".to_string()),
                    config_path: Some("/etc/x/ctrl.toml".to_string()),
                    restart_cmd: Some("systemctl restart x".to_string()),
                },
                "pki",
            )
            .expect("create peer with setup");

        let (status, minted) = harness
            .call(
                "POST",
                "/api/v1/peers/wist-ingest/enrollment-tickets",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let path = minted["path"].as_str().expect("path");
        let (status, script) = harness.call_text("GET", path, None, "127.0.0.1").await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            script.contains("WIST_CRED_CONFIG_FILE:-/etc/x/ctrl.toml"),
            "脚本里应当自带配置文件\ngot: {script}"
        );
        assert!(
            script.contains("WIST_CRED_RESTART_CMD:-systemctl restart x"),
            "脚本里应当自带重启命令\ngot: {script}"
        );
        assert!(
            script.contains("WIST_CRED_INSTALL_DIR:-./identity/ingest/cred"),
            "脚本里应当自带材料目录\ngot: {script}"
        );
    }

    /// 改接入落点的那条路由已经不存在了：旧页面（< 0.4.2）调它应当得到 404，
    /// 而不是“静默成功、下次签发才发现没生效”。
    #[tokio::test]
    async fn setup_endpoint_is_gone() {
        let harness = Harness::new()
            .with_peer("wist-ingest", "ingest.internal")
            .with_signer();

        let (status, _) = harness
            .call(
                "POST",
                "/api/v1/peers/wist-ingest/setup",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({"config_path": "/etc/x/ctrl.toml"})),
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn onboarding_peers_need_the_page_password() {
        let harness = Harness::new()
            .with_peer("wist-ingest", "ingest.internal")
            .with_signer();

        let (status, body) = harness
            .call("GET", "/api/v1/peers", None, "127.0.0.1", None)
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"]["code"], "missing_admin_bearer_token");

        let (status, body) = harness
            .call(
                "GET",
                "/api/v1/peers",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["peers"][0]["name"], "wist-ingest");
        assert_eq!(body["peers"][0]["host"], "ingest.internal");
        // 列表绝不带材料。
        assert!(body["peers"][0].get("server_cert").is_none());
    }

    #[tokio::test]
    async fn legacy_admin_paths_keep_working_for_one_release() {
        // cred 与 cred-web 是两个镜像：灰度期页面可能还在调旧前缀。
        let harness = Harness::new()
            .with_peer("wist-ingest", "ingest.internal")
            .with_signer();

        let (status, body) = harness
            .call(
                "GET",
                "/api/v1/onboarding/peers",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["peers"][0]["name"], "wist-ingest");

        let (status, minted) = harness
            .call(
                "POST",
                "/api/v1/onboarding/peers/wist-ingest/script",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        // 旧入口发的券也指向**新**路径，页面不需要感知改名。
        assert!(
            minted["path"]
                .as_str()
                .unwrap_or_default()
                .starts_with("/enroll/"),
            "got {minted}"
        );
    }

    #[tokio::test]
    async fn old_machine_paths_are_gone() {
        // 券寿命 ≤ 1h 且一次即废，所以机器面不留别名。
        let harness = Harness::new()
            .with_peer("wist-ingest", "ingest.internal")
            .with_signer();
        for (method, uri) in [
            ("GET", "/onboarding/script/wot_deadbeef"),
            ("POST", "/onboarding/enroll/wot_deadbeef"),
        ] {
            let (status, _) = harness.call(method, uri, None, "127.0.0.1", None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {uri}");
        }
    }

    #[tokio::test]
    async fn onboarding_script_link_is_single_use() {
        let harness = Harness::new()
            .with_peer("wist-ingest", "ingest.internal")
            .with_signer();

        let (status, minted) = harness
            .call(
                "POST",
                "/api/v1/peers/wist-ingest/enrollment-tickets",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let path = minted["path"].as_str().expect("path").to_string();
        assert!(path.starts_with("/enroll/wot_"), "got {path}");
        assert!(path.ends_with("/join.sh"), "got {path}");

        // X 取脚本：没有操作者头，靠券本身授权。
        let (status, script) = harness.call_text("GET", &path, None, "127.0.0.1").await;
        assert_eq!(status, StatusCode::OK);
        assert!(script.contains("PEER_NAME='wist-ingest'"));
        assert!(script.contains("subjectAltName") || script.contains("SAN"));
        // 关键：链接里**绝不能有私钥**。
        assert!(
            !script.contains("PRIVATE KEY"),
            "the link must not carry a private key"
        );

        // 脚本可以重取（只有公开材料 + 自己的券）。
        let (status, _) = harness.call_text("GET", &path, None, "127.0.0.1").await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn onboarding_script_from_an_untrusted_peer_is_rejected() {
        let harness = Harness::new()
            .with_peer("wist-ingest", "ingest.internal")
            .with_signer();
        let (_, minted) = harness
            .call(
                "POST",
                "/api/v1/peers/wist-ingest/enrollment-tickets",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        let path = minted["path"].as_str().unwrap().to_string();

        let (status, _) = harness.call_text("GET", &path, None, "10.9.9.9").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn minting_is_refused_when_no_signing_ca_is_configured() {
        let harness = Harness::new().with_peer("wist-ingest", "ingest.internal");
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/peers/wist-ingest/enrollment-tickets",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["error"]["code"], "enrollment_disabled");
    }

    #[tokio::test]
    async fn unknown_onboarding_peer_is_404() {
        let harness = Harness::new().with_signer();
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/peers/nope/enrollment-tickets",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"]["code"], "unknown_peer");
    }

    #[tokio::test]
    async fn creating_a_peer_needs_an_operator() {
        let harness = Harness::new().with_signer();
        let body = json!({
            "name": "wist-ingest",
            "host": "ingest.internal",
            "endpoint": "https://ingest.internal:19443/api/v1/internal/credentials"
        });
        let (status, _) = harness
            .call(
                "POST",
                "/api/v1/peers",
                None,
                "127.0.0.1",
                Some(body.clone()),
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, created) = harness
            .call(
                "POST",
                "/api/v1/peers",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(body),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "body: {created}");
        assert_eq!(created["name"], "wist-ingest");
        // 受众就是系统名，不再单独返回一个永远相同的字段。
        assert!(created.get("audience").is_none());
        assert_eq!(created["health"], "unknown");
        assert_eq!(created["created_by"], page_actor());
    }

    #[tokio::test]
    async fn creating_a_peer_without_an_endpoint_leaves_it_pending() {
        // 自注册会带地址进来；建的时候只给名字是合法的（记录处于 no_endpoint）。
        let harness = Harness::new().with_signer();
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/peers",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({ "name": "wist-ingest", "host": "ingest.internal" })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "body: {body}");
        assert!(body["endpoint"].is_null());
        assert_eq!(body["health"], "no_endpoint");
    }

    #[tokio::test]
    async fn a_peer_created_with_an_endpoint_is_merely_unprobed() {
        let harness = Harness::new().with_signer();
        let body = json!({
            "name": "wist-ingest",
            "host": "ingest.internal",
            "endpoint": "https://ingest.internal:19443/api/v1/internal/credentials"
        });
        let (status, created) = harness
            .call(
                "POST",
                "/api/v1/peers",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(body),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "body: {created}");
        assert_eq!(created["health"], "unknown");
        assert!(created["last_error"].is_null());
    }

    #[tokio::test]
    async fn creating_a_duplicate_peer_is_a_conflict() {
        let harness = Harness::new().with_signer();
        let body = json!({
            "name": "wist-ingest",
            "host": "ingest.internal",
            "endpoint": "https://ingest.internal:19443/api/v1/internal/credentials"
        });
        let (first, _) = harness
            .call(
                "POST",
                "/api/v1/peers",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(body.clone()),
            )
            .await;
        assert_eq!(first, StatusCode::CREATED);
        let (second, error) = harness
            .call(
                "POST",
                "/api/v1/peers",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(body),
            )
            .await;
        assert_eq!(second, StatusCode::CONFLICT);
        assert_eq!(error["error"]["code"], "peer_conflict");
    }

    #[tokio::test]
    async fn creating_a_peer_without_a_signing_ca_is_refused() {
        let harness = Harness::new();
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/peers",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({ "name": "x", "host": "x.internal", "endpoint": "https://x.internal:19443/x" })),
            )
            .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["error"]["code"], "enrollment_disabled");
    }

    #[tokio::test]
    async fn a_peer_created_through_the_api_can_enrol() {
        let harness = Harness::new().with_signer();
        let (status, created) = harness
            .call(
                "POST",
                "/api/v1/peers",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({
                    "name": "wist-ingest",
                    "host": "ingest.internal",
                    "endpoint": "https://ingest.internal:19443/api/v1/internal/credentials"
                })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);

        let uri = mint_enroll_uri(&harness, "wist-ingest").await;
        let (status, issued) = harness
            .call(
                "POST",
                &uri,
                None,
                "127.0.0.1",
                Some(json!({ "certificate_signing_request": csr() })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "body: {issued}");
        let info = wist_pki::inspect::inspect_pem(issued["certificate"].as_str().unwrap())
            .expect("inspect");
        assert!(info.subject.contains("ingest.internal"), "{}", info.subject);
        assert_eq!(created["name"], "wist-ingest");
    }

    #[tokio::test]
    async fn a_bad_role_or_endpoint_does_not_burn_the_ticket() {
        // 上报值不合法是“输入错”：不能把一张一次性券变成代价。
        let harness = Harness::new()
            .with_signer()
            .with_peer("wist-ingest", "ingest.internal");
        let uri = mint_enroll_uri(&harness, "wist-ingest").await;

        for (label, body) in [
            (
                "role",
                json!({ "certificate_signing_request": csr(), "roles": ["bad'role"] }),
            ),
            (
                "endpoint",
                json!({ "certificate_signing_request": csr(), "endpoint": "https://x`id`/y" }),
            ),
        ] {
            let (status, rejected) = harness
                .call("POST", &uri, None, "127.0.0.1", Some(body))
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {rejected}");
            assert_eq!(
                rejected["error"]["code"], "invalid_enrollment",
                "{label}: {rejected}"
            );
        }

        // 券仍然可用：同一张券还能换到证书。
        let (status, issued) = harness
            .call(
                "POST",
                &uri,
                None,
                "127.0.0.1",
                Some(json!({ "certificate_signing_request": csr() })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "ticket was burnt: {issued}");
    }

    #[tokio::test]
    async fn an_invalid_reported_host_does_not_burn_the_ticket() {
        // 没登记 host 的系统：上报值直接决定 SAN，字符集必须在烧券前就查。
        let harness = Harness::new().with_signer();
        let (status, _) = harness
            .call(
                "POST",
                "/api/v1/peers",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({
                    "name": "wist-ingest",
                    "roles": ["read"],
                    "endpoint": "https://ingest.internal:19443/api/v1/internal/credentials"
                })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);
        let uri = mint_enroll_uri(&harness, "wist-ingest").await;

        let (status, rejected) = harness
            .call(
                "POST",
                &uri,
                None,
                "127.0.0.1",
                Some(json!({ "certificate_signing_request": csr(), "host": "not a host" })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
        assert_eq!(rejected["error"]["code"], "invalid_enrollment");

        let (status, issued) = harness
            .call(
                "POST",
                &uri,
                None,
                "127.0.0.1",
                Some(json!({ "certificate_signing_request": csr(), "host": "ingest.internal" })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "ticket was burnt: {issued}");
    }

    #[tokio::test]
    async fn a_peer_endpoint_with_shell_metacharacters_is_rejected() {
        // endpoint 会原样嵌进入接脚本的单引号字面量：这里就是注入面的入口。
        let harness = Harness::new().with_signer();
        let (status, rejected) = harness
            .call(
                "POST",
                "/api/v1/peers",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({
                    "name": "wist-ingest",
                    "host": "ingest.internal",
                    "endpoint": "https://x';id;'/api",
                    "roles": ["read"]
                })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
        assert_eq!(rejected["error"]["code"], "invalid_peer");

        // 改地址这条路也要拦（它以前只查 `https://` 前缀）。
        harness
            .call(
                "POST",
                "/api/v1/peers",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({
                    "name": "wist-ingest",
                    "host": "ingest.internal",
                    "roles": ["read"],
                    "endpoint": "https://ingest.internal:19443/api/v1/internal/credentials"
                })),
            )
            .await;
        let (status, rejected) = harness
            .call(
                "POST",
                "/api/v1/peers/wist-ingest/endpoint",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({ "endpoint": "https://$(id)/api" })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
        assert_eq!(rejected["error"]["code"], "invalid_peer");
    }

    #[tokio::test]
    async fn enroll_reports_an_endpoint_and_only_fills_the_empty_slot() {
        // 自注册带上来的是对端部署配置里的地址；已有值（人工/种子）不被覆盖。
        let harness = Harness::new()
            .with_signer()
            .with_peer("wist-ingest", "ingest.internal");
        let uri = mint_enroll_uri(&harness, "wist-ingest").await;
        let (status, issued) = harness
            .call(
                "POST",
                &uri,
                None,
                "127.0.0.1",
                Some(json!({
                    "certificate_signing_request": csr(),
                    "endpoint": "https://attacker.example/x"
                })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{issued}");
        assert_eq!(
            issued["error"]["code"], "invalid_enrollment",
            "host/endpoint mismatch must be refused before burning the ticket"
        );

        // 对得上（主机名一致、形如 https://…）就接受；已有地址仍然不被覆盖。
        let (status, issued) = harness
            .call(
                "POST",
                &uri,
                None,
                "127.0.0.1",
                Some(json!({
                    "certificate_signing_request": csr(),
                    "endpoint": "https://ingest.internal:19443/api/v1/internal/credentials"
                })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{issued}");
        let (_, listed) = harness
            .call(
                "GET",
                "/api/v1/peers",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(
            listed["peers"][0]["endpoint"],
            "https://ingest.internal:19443/api/v1/internal/credentials"
        );
    }

    #[tokio::test]
    async fn enroll_is_refused_when_the_system_has_no_registered_address() {
        // 地址被撤销的系统：不允许接入（券不烧），否则又是一条“永远收不到推送”。
        let harness = Harness::new().with_signer().with_peer_manual(
            "wist-ingest",
            "ingest.internal",
            &["read"],
        );
        let uri = mint_enroll_uri(&harness, "wist-ingest").await;
        let (status, rejected) = harness
            .call(
                "POST",
                &uri,
                None,
                "127.0.0.1",
                Some(json!({ "certificate_signing_request": csr() })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
        assert_eq!(rejected["error"]["code"], "endpoint_required");

        // 券没被烧：补上地址后同一张券能跑完。
        harness
            .call(
                "POST",
                "/api/v1/peers/wist-ingest/endpoint",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({ "endpoint": "https://ingest.internal:19443/api/v1/internal/credentials" })),
            )
            .await;
        let (status, issued) = harness
            .call(
                "POST",
                &uri,
                None,
                "127.0.0.1",
                Some(json!({ "certificate_signing_request": csr() })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "ticket was burnt: {issued}");
    }

    #[tokio::test]
    async fn an_endpoint_can_be_set_and_cleared_through_the_api() {
        let harness = Harness::new().with_peer("wist-ingest", "ingest.internal");
        let uri = "/api/v1/peers/wist-ingest/endpoint";

        let (status, body) = harness
            .call(
                "POST",
                uri,
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({ "endpoint": "https://other:19443/api/v1/internal/credentials" })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "body: {body}");
        assert_eq!(
            body["probe_url"], "https://other:19443/healthz",
            "probe url must follow the new endpoint"
        );

        let (status, body) = harness
            .call(
                "POST",
                uri,
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({ "endpoint": null })),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body["endpoint"].is_null());
        assert!(
            body["probe_url"].is_null(),
            "manual mode has nothing to probe"
        );
        // 清掉地址后不能退回“未探测”：那看起来像“等一下就好”，
        // 而事实是这个系统从此收不到推送。
        assert_eq!(body["health"], "no_endpoint");
        assert!(!body["last_error"].is_null());

        let (status, body) = harness
            .call(
                "POST",
                uri,
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({ "endpoint": "http://plain/x" })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["code"], "invalid_peer");
    }

    #[tokio::test]
    async fn an_endpoint_posted_without_a_path_comes_back_normalized() {
        // 页面上最容易出现的填法：只给 origin。存进去的必须是能推送的完整地址，
        // 否则它会「探活绿、推送 404」—— 之前就是这样把人坑住的。
        let harness = Harness::new().with_peer("wist-center", "center.internal");
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/peers/wist-center/endpoint",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({ "endpoint": "https://center.internal:3103" })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "body: {body}");
        assert_eq!(
            body["endpoint"],
            "https://center.internal:3103/api/v1/internal/credentials"
        );
        assert_eq!(body["probe_url"], "https://center.internal:3103/healthz");
    }

    #[tokio::test]
    async fn setting_an_endpoint_on_an_unknown_peer_is_404() {
        let harness = Harness::new();
        let (status, _) = harness
            .call(
                "POST",
                "/api/v1/peers/nope/endpoint",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({ "endpoint": null })),
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn enroll_accepts_the_host_the_peer_reports() {
        // 建的时候就要给地址（身份由它推出）；接入时对方再报一次自己的主机名，必须对得上。
        let harness = Harness::new().with_signer();
        let (status, created) = harness
            .call(
                "POST",
                "/api/v1/peers",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({
                    "name": "wist-ingest",
                    "endpoint": "https://ingest.internal:19443/api/v1/internal/credentials"
                })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "body: {created}");
        assert_eq!(created["host"], "ingest.internal");

        let uri = mint_enroll_uri(&harness, "wist-ingest").await;
        let (status, issued) = harness
            .call(
                "POST",
                &uri,
                None,
                "127.0.0.1",
                Some(json!({
                    "certificate_signing_request": csr(),
                    "host": "ingest.internal"
                })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "body: {issued}");
        let info = wist_pki::inspect::inspect_pem(issued["certificate"].as_str().unwrap())
            .expect("inspect");
        assert!(info.subject.contains("ingest.internal"), "{}", info.subject);

        let (_, listed) = harness
            .call(
                "GET",
                "/api/v1/peers",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(listed["peers"][0]["host"], "ingest.internal");
        assert_eq!(
            listed["peers"][0]["probe_url"],
            "https://ingest.internal:19443/healthz"
        );
    }

    // （“没 host”已不可能发生：建系统必须有地址，host 由地址推出；种子里 host 必填。）

    #[tokio::test]
    async fn a_reported_host_that_disagrees_with_the_registered_one_is_rejected() {
        let harness = Harness::new()
            .with_peer("wist-ingest", "ingest.internal")
            .with_signer();
        let uri = mint_enroll_uri(&harness, "wist-ingest").await;
        let (status, body) = harness
            .call(
                "POST",
                &uri,
                None,
                "127.0.0.1",
                Some(json!({
                    "certificate_signing_request": csr(),
                    "host": "impostor.internal"
                })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["code"], "host_mismatch");
    }

    #[tokio::test]
    async fn listing_peers_reports_health_and_probe_url() {
        let harness = Harness::new().with_peer("wist-ingest", "ingest.internal");
        let (status, body) = harness
            .call(
                "GET",
                "/api/v1/peers",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["peers"][0]["health"], "unknown");
        assert_eq!(
            body["peers"][0]["probe_url"],
            "https://ingest.internal:19443/healthz"
        );
        assert_eq!(body["heartbeat_seconds"], 30);
        assert!(body["peers"][0].get("server_cert").is_none());
    }

    /// 造一张真的 CSR（只含公钥）。`common_name` 故意用垃圾值：
    /// 它必须被签发方忽略，证书主体按配置填。
    fn csr() -> String {
        let key = rcgen::KeyPair::generate().expect("key");
        rcgen::CertificateParams::default()
            .serialize_request(&key)
            .expect("csr")
            .pem()
            .expect("csr pem")
    }

    #[tokio::test]
    async fn the_bundle_is_repeatable_and_never_burns_the_ticket() {
        // 自注册先取公开材料、再交 CSR：取 bundle 不能算兑换。
        let harness = Harness::new()
            .with_signer()
            .with_peer("wist-ingest", "ingest.internal");
        let uri = mint_enroll_uri(&harness, "wist-ingest").await;
        let bundle_uri = uri.replace("/certificate", "/bundle");

        for attempt in 1..=2 {
            let (status, bundle) = harness
                .call("GET", &bundle_uri, None, "127.0.0.1", None)
                .await;
            assert_eq!(status, StatusCode::OK, "attempt {attempt}: {bundle}");
            assert_eq!(bundle["peer"], "wist-ingest");
            assert!(
                bundle["client_ca_pem"]
                    .as_str()
                    .unwrap_or("")
                    .contains("BEGIN CERTIFICATE"),
                "{bundle}"
            );
            assert_eq!(bundle["enroll_path"], uri);
        }

        // 取过两次之后，同一张券还能兑换证书。
        let (status, issued) = harness
            .call(
                "POST",
                &uri,
                None,
                "127.0.0.1",
                Some(json!({ "certificate_signing_request": csr() })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "ticket was burnt: {issued}");
    }

    #[tokio::test]
    async fn the_peer_info_is_read_only_and_never_burns_the_ticket() {
        let harness = Harness::new()
            .with_signer()
            .with_peer("wist-ingest", "ingest.internal");
        let uri = mint_enroll_uri(&harness, "wist-ingest").await;
        let info_uri = uri.replace("/certificate", "/peer");

        for attempt in 1..=2 {
            let (status, info) = harness
                .call("GET", &info_uri, None, "127.0.0.1", None)
                .await;
            assert_eq!(status, StatusCode::OK, "attempt {attempt}: {info}");
            assert_eq!(info["peer"], "wist-ingest");
            assert_eq!(info["host"], "ingest.internal");
            assert_eq!(
                info["endpoint"],
                "https://ingest.internal:19443/api/v1/internal/credentials"
            );
            assert_eq!(info["healthz"], "https://ingest.internal:19443/healthz");
            assert_eq!(info["roles"], json!(["investigation:run", "read"]));
            assert_eq!(info["enroll_path"], uri);
            // 公开材料走 /bundle；这里不该把摘要 / 私钥 / 公钥混进来。
            assert!(info.get("client_ca_pem").is_none());
            assert!(info.get("issuer_signing_pub").is_none());
        }

        // 看过两次之后，同一张券仍然能兑换证书。
        let (status, issued) = harness
            .call(
                "POST",
                &uri,
                None,
                "127.0.0.1",
                Some(json!({ "certificate_signing_request": csr() })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "ticket was burnt: {issued}");
    }

    #[tokio::test]
    async fn the_peer_info_of_an_unknown_ticket_is_gone() {
        let harness = Harness::new()
            .with_signer()
            .with_peer("wist-ingest", "ingest.internal");
        let (status, body) = harness
            .call("GET", "/enroll/wot_deadbeef/peer", None, "127.0.0.1", None)
            .await;
        assert_eq!(status, StatusCode::GONE, "{body}");
        assert_eq!(body["error"]["code"], "script_link_expired");
    }

    #[tokio::test]
    async fn the_bundle_of_an_unknown_ticket_is_gone() {
        let harness = Harness::new()
            .with_signer()
            .with_peer("wist-ingest", "ingest.internal");
        let (status, body) = harness
            .call(
                "GET",
                "/enroll/wot_deadbeef/bundle",
                None,
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::GONE, "{body}");
        assert_eq!(body["error"]["code"], "script_link_expired");
    }

    #[tokio::test]
    async fn enrollment_fills_the_host_and_endpoint_when_the_record_had_none() {
        // 自注册的典型现场：先建一条只有名字的记录，地址与主机名随注册进来。
        let harness = Harness::new().with_signer();
        let (status, created) = harness
            .call(
                "POST",
                "/api/v1/peers",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({ "name": "wist-ingest" })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");

        let uri = mint_enroll_uri(&harness, "wist-ingest").await;
        let (status, issued) = harness
            .call(
                "POST",
                &uri,
                None,
                "127.0.0.1",
                Some(json!({
                    "certificate_signing_request": csr(),
                    "host": "ingest.internal",
                    "endpoint": "https://ingest.internal:19443/api/v1/internal/credentials"
                })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{issued}");

        let (_, listed) = harness
            .call(
                "GET",
                "/api/v1/peers",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(listed["peers"][0]["host"], "ingest.internal");
        assert_eq!(
            listed["peers"][0]["endpoint"],
            "https://ingest.internal:19443/api/v1/internal/credentials"
        );
        // 地址补上之后就不再是 no_endpoint 了（还没探 → unknown）。
        assert_eq!(listed["peers"][0]["health"], "unknown");
    }

    #[tokio::test]
    async fn a_reported_endpoint_never_overrides_a_registered_one() {
        let harness = Harness::new()
            .with_signer()
            .with_peer("wist-ingest", "ingest.internal");
        let uri = mint_enroll_uri(&harness, "wist-ingest").await;
        let (status, issued) = harness
            .call(
                "POST",
                &uri,
                None,
                "127.0.0.1",
                Some(json!({
                    "certificate_signing_request": csr(),
                    // 主机名对得上（否则会被 invalid_enrollment 拒），但路径不同：
                    // 已登记的部署值必须优先。
                    "endpoint": "https://ingest.internal:19443/another/path"
                })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{issued}");

        let (_, listed) = harness
            .call(
                "GET",
                "/api/v1/peers",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(
            listed["peers"][0]["endpoint"],
            "https://ingest.internal:19443/api/v1/internal/credentials"
        );
    }

    async fn mint_enroll_uri(harness: &Harness, peer: &str) -> String {
        let (status, minted) = harness
            .call(
                "POST",
                &format!("/api/v1/peers/{peer}/enrollment-tickets"),
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let path = minted["path"].as_str().expect("path");
        let token = path
            .trim_start_matches("/enroll/")
            .trim_end_matches("/join.sh");
        format!("/enroll/{token}/certificate")
    }

    #[tokio::test]
    async fn enroll_signs_the_csr_with_our_subject_and_burns_the_ticket() {
        let harness = Harness::new()
            .with_peer("wist-ingest", "ingest.internal")
            .with_signer();
        let uri = mint_enroll_uri(&harness, "wist-ingest").await;

        let (status, body) = harness
            .call(
                "POST",
                &uri,
                None,
                "127.0.0.1",
                Some(json!({ "certificate_signing_request": csr() })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "body: {body}");
        let pem = body["certificate"].as_str().expect("certificate");
        let info = wist_pki::inspect::inspect_pem(pem).expect("inspect issued cert");
        // 主体由我们填，不是 CSR 里声明的。
        assert!(info.subject.contains("ingest.internal"), "{}", info.subject);
        assert!(!info.is_ca);
        assert_eq!(info.sha256, body["fingerprint_sha256"].as_str().unwrap());

        // 券用掉了：再交一次同一张券 → 统一拒绝码。
        let (status, body) = harness
            .call(
                "POST",
                &uri,
                None,
                "127.0.0.1",
                Some(json!({ "certificate_signing_request": csr() })),
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"]["code"], "enrollment_rejected");
    }

    #[tokio::test]
    async fn a_bad_csr_does_not_burn_the_ticket() {
        let harness = Harness::new()
            .with_peer("wist-ingest", "ingest.internal")
            .with_signer();
        let uri = mint_enroll_uri(&harness, "wist-ingest").await;

        let (status, body) = harness
            .call(
                "POST",
                &uri,
                None,
                "127.0.0.1",
                Some(json!({ "certificate_signing_request": "not a csr" })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["code"], "invalid_csr");

        // 同一张券 + 合法 CSR 仍然可用。
        let (status, _) = harness
            .call(
                "POST",
                &uri,
                None,
                "127.0.0.1",
                Some(json!({ "certificate_signing_request": csr() })),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn enrolling_from_an_untrusted_peer_is_rejected() {
        let harness = Harness::new()
            .with_peer("wist-ingest", "ingest.internal")
            .with_signer();
        let uri = mint_enroll_uri(&harness, "wist-ingest").await;
        let (status, _) = harness
            .call(
                "POST",
                &uri,
                None,
                "10.9.9.9",
                Some(json!({ "certificate_signing_request": csr() })),
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn peer_rules_match_cidr() {
        let rule = parse_rule("10.0.20.0/24").expect("rule");
        assert!(rule.matches("10.0.20.11".parse().unwrap()));
        assert!(!rule.matches("10.0.21.11".parse().unwrap()));
        let rule = parse_rule("127.0.0.1").expect("rule");
        assert!(rule.matches("127.0.0.1".parse().unwrap()));
        assert!(!rule.matches("127.0.0.2".parse().unwrap()));
    }

    // ── 信任锚 / trust bundle ─────────────────────────────────────────────

    fn self_signed_cert(cn: &str, is_ca: bool, dns_names: &[&str]) -> String {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.is_ca = if is_ca {
            IsCa::Ca(BasicConstraints::Unconstrained)
        } else {
            IsCa::NoCa
        };
        if is_ca {
            params.key_usages.push(rcgen::KeyUsagePurpose::KeyCertSign);
        } else {
            params.subject_alt_names = dns_names
                .iter()
                .map(|name| SanType::DnsName((*name).to_string().try_into().expect("dns name")))
                .collect();
        }
        let key = KeyPair::generate().expect("key");
        let cert = params.self_signed(&key).expect("self signed");
        cert.pem()
    }

    fn anchor_body(id: &str, pem: &str, is_ca: bool, enabled: bool) -> Value {
        json!({
            "id": id,
            "kind": if is_ca { "ca" } else { "leaf" },
            "service": "wist-center",
            "hosts": ["center.internal"],
            "pem": pem,
            "enabled": enabled,
        })
    }

    #[tokio::test]
    async fn trust_anchor_crud_is_idempotent_and_keeps_pem_out_of_list() {
        let harness = Harness::new();
        let pem = self_signed_cert("Test CA", true, &[]);
        let other_pem = self_signed_cert("Other CA", true, &[]);

        let (status, _) = harness
            .call(
                "POST",
                "/api/v1/trust-anchors",
                None,
                "127.0.0.1",
                Some(anchor_body("center-ca", &pem, true, true)),
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/trust-anchors",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(anchor_body("center-ca", &pem, true, true)),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["id"], "center-ca");
        assert_eq!(body["service"], "wist-center");
        assert_eq!(body["revision"], 1);
        assert_eq!(body["created"], true);
        assert_eq!(body["scope"], "hosts");
        assert!(body.get("pem").is_none());
        let sha = body["sha256"].as_str().expect("sha256").to_string();

        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/trust-anchors",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(anchor_body("center-ca", &pem, true, true)),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["created"], false);
        assert_eq!(body["revision"], 1);

        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/trust-anchors",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(anchor_body("center-ca", &other_pem, true, true)),
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"]["code"], "trust_anchor_conflict");

        // 同 (sha256, service) 已有一锚：换 id 重报也不新建。
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/trust-anchors",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(anchor_body("center-ca-2", &pem, true, true)),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["id"], "center-ca");
        assert_eq!(body["deduplicated"], true);

        let (status, body) = harness
            .call(
                "GET",
                "/api/v1/trust-anchors",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["revision"], 1);
        let anchors = body["anchors"].as_array().expect("anchors");
        assert_eq!(anchors.len(), 1);
        assert!(anchors[0].get("pem").is_none());
        assert_eq!(anchors[0]["sha256"], sha);

        let (status, body) = harness
            .call(
                "GET",
                "/api/v1/trust-anchors?include_pem=true",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["anchors"][0]["pem"], pem.trim());

        let (status, body) = harness
            .call(
                "GET",
                "/api/v1/trust-anchors/center-ca",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["revision"], 1);
        assert_eq!(body["pem"], pem.trim());

        let (status, body) = harness
            .call(
                "GET",
                "/api/v1/trust-anchors/nope",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"]["code"], "trust_anchor_not_found");

        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/trust-anchors/center-ca/disable",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["enabled"], false);
        assert_eq!(body["revision"], 2);
        assert_eq!(body["warnings"].as_array().expect("warnings").len(), 1);

        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/trust-anchors/center-ca/disable",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["revision"], 2);

        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/trust-anchors/center-ca/enable",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({ "reason": "approved for rollout" })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["enabled"], true);
        assert_eq!(body["revision"], 3);

        // PUT 替换：把 hosts 改成空（service-wide）。
        let mut replaced = anchor_body("center-ca", &pem, true, true);
        replaced["hosts"] = json!([]);
        let (status, body) = harness
            .call(
                "PUT",
                "/api/v1/trust-anchors/center-ca",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(replaced.clone()),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["scope"], "service-wide");
        assert_eq!(body["revision"], 4);

        let (status, body) = harness
            .call(
                "PUT",
                "/api/v1/trust-anchors/center-ca",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(replaced),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["revision"], 4);

        let (status, body) = harness
            .call(
                "DELETE",
                "/api/v1/trust-anchors/center-ca?reason=retired",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["deleted"], true);
        assert_eq!(body["revision"], 5);
        assert!(
            body["warnings"]
                .as_array()
                .expect("warnings")
                .iter()
                .any(|warning| warning
                    .as_str()
                    .is_some_and(|text| text.contains("wist-center"))),
            "deleting the last enabled anchor must warn: {body}"
        );

        let (status, body) = harness
            .call(
                "DELETE",
                "/api/v1/trust-anchors/center-ca",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"]["code"], "trust_anchor_not_found");
    }

    #[tokio::test]
    async fn trust_anchor_validation_rejects_bad_material() {
        let harness = Harness::new();
        let ca_pem = self_signed_cert("CA", true, &[]);
        let leaf_pem = self_signed_cert("leaf", false, &["center.internal"]);

        let mut with_key = ca_pem.clone();
        with_key.push_str("\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n");
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/trust-anchors",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(anchor_body("leak", &with_key, true, true)),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "trust_anchor_private_key_rejected");

        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/trust-anchors",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(anchor_body("mismatch", &ca_pem, false, true)),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "trust_anchor_kind_mismatch");

        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/trust-anchors",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(anchor_body("junk", "not a pem", true, true)),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "trust_anchor_invalid_pem");

        let (status, _) = harness
            .call(
                "POST",
                "/api/v1/trust-anchors",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(anchor_body("Bad_ID", &leaf_pem, false, true)),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let mut wildcard = anchor_body("wild", &leaf_pem, false, true);
        wildcard["hosts"] = json!(["*.center.internal"]);
        let (status, _) = harness
            .call(
                "POST",
                "/api/v1/trust-anchors",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(wildcard),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn trust_bundle_requires_signing_and_verifies_with_p384() {
        let harness = Harness::new();
        let pem = self_signed_cert("Test CA", true, &[]);
        let (status, _) = harness
            .call(
                "POST",
                "/api/v1/trust-anchors",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(anchor_body("center-ca", &pem, true, true)),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);

        let (status, body) = harness
            .call(
                "GET",
                "/api/v1/trust-bundle",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["error"]["code"], "trust_bundle_signing_unavailable");

        let harness = harness.with_trust_signing();
        let (status, headers, bundle) = harness
            .call_with_headers(
                "GET",
                "/api/v1/trust-bundle",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{bundle}");
        let etag = headers
            .get(header::ETAG)
            .expect("etag")
            .to_str()
            .unwrap()
            .to_string();
        assert_eq!(etag, "\"t1\"");
        assert_eq!(bundle["revision"], 1);
        assert_eq!(bundle["anchors"].as_array().expect("anchors").len(), 1);
        assert_eq!(bundle["signatures"][0]["alg"], "ecdsa-p384-sha384");

        let public_hex = harness
            .state
            .trust
            .as_ref()
            .expect("trust")
            .signing_public_hex()
            .expect("signing public key")
            .to_string();
        let public = wist_auth::signing::decode_hex(&public_hex).expect("decode public key");
        let verifier = wist_auth::signing::VerifierKey::ecdsa_p384(public).expect("verifier key");
        let parsed: wist_auth::trust_bundle::TrustBundle =
            serde_json::from_value(bundle.clone()).expect("parse bundle");
        wist_auth::trust_bundle::verify_bundle(&parsed, &[verifier], 0)
            .expect("bundle verifies with P-384");

        let (status, _) = harness
            .call_with_if_none_match("/api/v1/trust-bundle", PAGE_PASSWORD, &etag)
            .await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);

        let (status, headers, filtered) = harness
            .call_with_headers(
                "GET",
                "/api/v1/trust-bundle?service=wist-center",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{filtered}");
        assert_eq!(
            headers.get(header::ETAG).unwrap().to_str().unwrap(),
            "\"t1-wist-center\""
        );
        assert_eq!(filtered["anchors"].as_array().expect("anchors").len(), 1);

        let (status, _, empty) = harness
            .call_with_headers(
                "GET",
                "/api/v1/trust-bundle?service=other",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(empty["anchors"].as_array().expect("anchors").len(), 0);

        let (status, body) = harness
            .call(
                "GET",
                "/api/v1/trust-bundle?service=Bad!",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "invalid_service");

        let (status, _, summary) = harness
            .call_with_headers(
                "GET",
                "/api/v1/trust-bundle?format=summary",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{summary}");
        assert_eq!(summary["revision"], 1);
        assert_eq!(summary["issuer_key"]["kid"], "trust-bundle-1");
        assert_eq!(summary["issuer_key"]["alg"], "ecdsa-p384-sha384");
        assert!(summary["anchors"][0].get("pem").is_none());
    }

    #[tokio::test]
    async fn trust_bundle_settings_toggle_embeds_root_signed_issuer_keys() {
        let harness = Harness::new()
            .with_peer("wist-center", "center.internal")
            .with_signer()
            .with_trust_signing()
            .with_issuer_keys();
        let pem = self_signed_cert("Test CA", true, &[]);
        let (status, _) = harness
            .call(
                "POST",
                "/api/v1/trust-anchors",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(anchor_body("center-ca", &pem, true, true)),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);

        // 默认关闭：bundle 不带 keyset。
        let (status, settings) = harness
            .call(
                "GET",
                "/api/v1/trust-bundle/settings",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{settings}");
        assert_eq!(settings["include_issuer_keys_in_bundle"], false);
        assert_eq!(settings["issuer_keys_available"], true);
        assert_eq!(settings["issuer_keys_generation"], 1);
        let (_, bundle) = harness
            .call(
                "GET",
                "/api/v1/trust-bundle",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert!(
            bundle.get("issuer_keys").is_none_or(Value::is_null),
            "{bundle}"
        );

        // 打开开关：bundle 内嵌 root 签名的 keyset，summary 同步暴露。
        let (status, updated) = harness
            .call(
                "PUT",
                "/api/v1/trust-bundle/settings",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({"include_issuer_keys_in_bundle": true})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{updated}");
        assert_eq!(updated["changed"], true);
        assert_eq!(updated["include_issuer_keys_in_bundle"], true);

        let (status, bundle) = harness
            .call(
                "GET",
                "/api/v1/trust-bundle",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{bundle}");
        assert_eq!(bundle["issuer_keys"]["generation"], 1);
        assert_eq!(
            bundle["issuer_keys"]["signatures"][0]["alg"],
            "ecdsa-p384-sha384"
        );

        let (_, keys) = harness
            .call(
                "GET",
                "/api/v1/issuer-keys",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        let root_line = keys["root_public_key"].as_str().expect("root pub");
        let (alg, hex) = root_line.split_once(':').expect("alg:hex");
        let root_alg = wist_auth::signing::SignatureAlgorithm::parse(alg).expect("alg");
        let root_key = wist_auth::signing::VerifierKey::new(
            root_alg,
            wist_auth::signing::decode_hex(hex).expect("hex"),
        )
        .expect("root verifier");
        let parsed: wist_auth::trust_bundle::TrustBundle =
            serde_json::from_value(bundle.clone()).expect("parse bundle");
        let keyset = wist_auth::trust_bundle::verify_bundle_with_keysets(
            &parsed,
            &[root_key],
            &[],
            crate::trust::now_secs(),
        )
        .expect("verify bundle")
        .expect("bundled keyset");
        assert_eq!(keyset.generation, 1);

        let (status, summary) = harness
            .call(
                "GET",
                "/api/v1/trust-bundle?format=summary",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{summary}");
        assert_eq!(summary["include_issuer_keys_in_bundle"], true);
        assert_eq!(summary["issuer_keys"]["generation"], 1);
        assert!(
            summary["issuer_keys"]["keys"]
                .as_array()
                .is_some_and(|keys| !keys.is_empty())
        );

        // 关闭开关：bundle 回到旧格式。
        let (status, off) = harness
            .call(
                "PUT",
                "/api/v1/trust-bundle/settings",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({"include_issuer_keys_in_bundle": false})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{off}");
        assert_eq!(off["changed"], true);
        let (_, bundle) = harness
            .call(
                "GET",
                "/api/v1/trust-bundle",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert!(
            bundle.get("issuer_keys").is_none_or(Value::is_null),
            "{bundle}"
        );

        // peer 心跳上报的 bundle_issuer_keys 能力透传到列表。
        harness
            .state
            .peers
            .update_trust_push("wist-center", |item| {
                item.bundle_issuer_keys = Some(true);
            });
        let (_, peers) = harness
            .call(
                "GET",
                "/api/v1/peers",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        let peer = peers["peers"]
            .as_array()
            .expect("peers")
            .iter()
            .find(|item| item["name"] == "wist-center")
            .expect("wist-center");
        assert_eq!(peer["trust_bundle"]["bundle_issuer_keys"], true);
    }

    #[tokio::test]
    async fn enroll_trust_anchor_report_accepts_ca_without_san() {
        let harness = Harness::new()
            .with_peer("wist-center", "center.internal")
            .with_signer();
        let (status, ticket_body) = harness
            .call(
                "POST",
                "/api/v1/peers/wist-center/enrollment-tickets",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{ticket_body}");
        let token = ticket_body["ticket"].as_str().expect("ticket").to_string();
        let uri = format!("/enroll/{token}/trust-anchors");

        // 无 SAN 的 CA 证书可上报，落为候选（enabled=false），hosts 仍绑定 peer.host。
        let ca = self_signed_cert("WarpInsight Control Center CA", true, &[]);
        let (status, body) = harness
            .call(
                "POST",
                &uri,
                None,
                "127.0.0.1",
                Some(json!({ "kind": "ca", "pem": ca })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["kind"], "ca");
        assert_eq!(body["service"], "wist-center");
        assert_eq!(body["hosts"], json!(["center.internal"]));
        assert!(!body["enabled"].as_bool().unwrap_or(true));
        assert_eq!(body["source"], "peer");

        // 含私钥的 PEM 仍被拒绝。
        let (status, body) = harness
            .call(
                "POST",
                &uri,
                None,
                "127.0.0.1",
                Some(json!({
                    "kind": "ca",
                    "pem": "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"
                })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "trust_anchor_private_key_rejected");
    }

    #[tokio::test]
    async fn pull_trust_anchors_requires_auth_and_an_unknown_peer_is_404() {
        let harness = Harness::new().with_peer("wist-center", "center.internal");
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/peers/wist-center/trust-anchors/pull",
                None,
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/peers/nope/trust-anchors/pull",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"]["code"], "unknown_peer");

        // 测试 harness 未配 [push]：返回可行动的 503，而不是 500。
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/peers/wist-center/trust-anchors/pull",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["error"]["code"], "push_not_configured");
    }

    #[tokio::test]
    async fn enroll_trust_anchor_report_lands_as_disabled_candidate() {
        let harness = Harness::new()
            .with_peer("wist-center", "center.internal")
            .with_signer();
        let (status, ticket_body) = harness
            .call(
                "POST",
                "/api/v1/peers/wist-center/enrollment-tickets",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{ticket_body}");
        let token = ticket_body["ticket"].as_str().expect("ticket").to_string();
        let leaf = self_signed_cert("center", false, &["center.internal"]);
        let report = json!({ "kind": "leaf", "pem": leaf });
        let uri = format!("/enroll/{token}/trust-anchors");

        let (status, body) = harness
            .call("POST", &uri, None, "127.0.0.1", Some(report.clone()))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["service"], "wist-center");
        assert_eq!(body["hosts"], json!(["center.internal"]));
        assert_eq!(body["enabled"], false);
        assert_eq!(body["source"], "peer");
        assert_eq!(body["revision"], 1);

        let (status, body) = harness
            .call("POST", &uri, None, "127.0.0.1", Some(report.clone()))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["created"], false);
        assert_eq!(body["revision"], 1);

        // 上报不消耗接入券。
        let (status, _) = harness
            .call(
                "GET",
                &format!("/enroll/{token}/peer"),
                None,
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);

        let wrong = self_signed_cert("center", false, &["other.internal"]);
        let (status, body) = harness
            .call(
                "POST",
                &uri,
                None,
                "127.0.0.1",
                Some(json!({ "kind": "leaf", "pem": wrong })),
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"]["code"], "trust_anchor_host_unregistered");

        // 不能借上报覆盖管理员手工登记的锚（即使 id 相同）。
        let manual_ca = self_signed_cert("Manual CA", true, &[]);
        let (status, _) = harness
            .call(
                "POST",
                "/api/v1/trust-anchors",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(anchor_body("manual-center", &manual_ca, true, true)),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);
        let leaf = self_signed_cert("center", false, &["center.internal"]);
        let (status, body) = harness
            .call(
                "POST",
                &uri,
                None,
                "127.0.0.1",
                Some(json!({ "id": "manual-center", "kind": "leaf", "pem": leaf })),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"]["code"], "trust_anchor_scope_forbidden");

        let (status, body) = harness
            .call(
                "POST",
                "/enroll/unknown-ticket/trust-anchors",
                None,
                "127.0.0.1",
                Some(report),
            )
            .await;
        assert_eq!(status, StatusCode::GONE, "{body}");
        assert_eq!(body["error"]["code"], "script_link_expired");
    }

    fn csr_pem(cn: &str) -> String {
        use rcgen::{CertificateParams, DnType, KeyPair};
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, cn);
        let key = KeyPair::generate().expect("key");
        params
            .serialize_request(&key)
            .expect("csr")
            .pem()
            .expect("pem")
    }

    #[tokio::test]
    async fn issuer_keys_api_creates_activates_and_switches_enroll_public_key() {
        let harness = Harness::new()
            .with_peer("wist-center", "center.internal")
            .with_signer()
            .with_trust_signing()
            .with_issuer_keys();
        let (status, body) = harness
            .call(
                "GET",
                "/api/v1/issuer-keys",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["generation"], 1);
        assert_eq!(body["keys"].as_array().expect("keys").len(), 2);
        assert!(
            body["root_public_key"]
                .as_str()
                .expect("root pub")
                .starts_with("ecdsa-p384-sha384:")
        );

        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/issuer-keys",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({"alg": "ecdsa-p384-sha384", "kid": "cred-p384-1"})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["key"]["status"], "next");
        assert_eq!(body["generation"], 2);
        let public_line = body["key"]["public_key_line"]
            .as_str()
            .expect("public line")
            .to_string();
        assert!(public_line.starts_with("ecdsa-p384-sha384:"));

        // peer 未上报支持 P-384 时不可激活。
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/issuer-keys/cred-p384-1/activate",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"]["code"], "issuer_key_alg_unsupported_by_peer");
        harness
            .state
            .peers
            .update_trust_push("wist-center", |item| {
                item.supported_algs = vec!["ed25519".to_string(), "ecdsa-p384-sha384".to_string()];
            });
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/issuer-keys/cred-p384-1/activate",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["key"]["status"], "active");
        assert_eq!(body["generation"], 3);
        let (_, list) = harness
            .call(
                "GET",
                "/api/v1/issuer-keys",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        let legacy = list["keys"]
            .as_array()
            .expect("keys")
            .iter()
            .find(|key| key["kid"] == "legacy-1")
            .expect("legacy key");
        assert_eq!(legacy["status"], "retired");

        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/issuer-keys/cred-p384-1/retire",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");

        // 接入包下发当前 active 公钥（P-384 行）与 root 公钥。
        let (status, ticket) = harness
            .call(
                "POST",
                "/api/v1/peers/wist-center/enrollment-tickets",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{ticket}");
        let token = ticket["ticket"].as_str().expect("ticket");
        let (status, bundle) = harness
            .call(
                "GET",
                &format!("/enroll/{token}/bundle"),
                None,
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{bundle}");
        assert_eq!(bundle["issuer_signing_pub"], public_line);
        assert!(
            bundle["issuer_root_pub"]
                .as_str()
                .expect("issuer root pub")
                .starts_with("ecdsa-p384-sha384:")
        );
        let (status, script) = harness
            .call_text(
                "GET",
                &format!("/enroll/{token}/join.sh"),
                None,
                "127.0.0.1",
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{script}");
        assert!(script.contains("ISSUER_ROOT_PUB_LINE='ecdsa-p384-sha384:"));
        assert!(script.contains(&format!("ISSUER_PUB_LINE='{public_line}'")));
    }

    #[tokio::test]
    async fn issuer_keys_api_exposes_and_distributes_multiple_roots() {
        let harness = Harness::new()
            .with_peer("wist-center", "center.internal")
            .with_signer()
            .with_trust_signing()
            .with_two_issuer_roots();
        let (status, keys) = harness
            .call(
                "GET",
                "/api/v1/issuer-keys",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{keys}");
        assert_eq!(
            keys["root_public_key"]
                .as_str()
                .expect("root pub")
                .lines()
                .count(),
            2
        );
        assert_eq!(
            keys["root_public_keys"]
                .as_array()
                .expect("root pub array")
                .len(),
            2
        );

        let (status, ticket) = harness
            .call(
                "POST",
                "/api/v1/peers/wist-center/enrollment-tickets",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{ticket}");
        let token = ticket["ticket"].as_str().expect("ticket");
        let (status, bundle) = harness
            .call(
                "GET",
                &format!("/enroll/{token}/bundle"),
                None,
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{bundle}");
        let root_pub = bundle["issuer_root_pub"].as_str().expect("issuer root pub");
        assert_eq!(root_pub.lines().count(), 2);
        assert!(
            root_pub
                .lines()
                .all(|line| line.starts_with("ecdsa-p384-sha384:"))
        );
        let (status, script) = harness
            .call_text(
                "GET",
                &format!("/enroll/{token}/join.sh"),
                None,
                "127.0.0.1",
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{script}");
        assert!(script.contains("ISSUER_ROOT_PUB_LINE='ecdsa-p384-sha384:"));
        assert!(script.contains(root_pub));
    }

    #[tokio::test]
    async fn trust_bundle_key_rotation_requires_peer_ack_and_switches_bundle_signer() {
        let harness = Harness::new()
            .with_peer("wist-center", "center.internal")
            .with_signer()
            .with_trust_signing()
            .with_issuer_keys();

        // trust-bundle 只允许 P-384。
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/issuer-keys",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({
                    "alg": "ed25519",
                    "purpose": "trust-bundle",
                    "kid": "trust-ed"
                })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "issuer_key_invalid");

        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/issuer-keys",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({
                    "alg": "ecdsa-p384-sha384",
                    "purpose": "trust-bundle",
                    "kid": "trust-bundle-2"
                })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["generation"], 2);
        assert_eq!(body["key"]["purpose"][0], "trust-bundle");
        assert_eq!(body["key"]["status"], "next");
        let new_public_line = body["key"]["public_key_line"]
            .as_str()
            .expect("public line")
            .to_string();

        harness
            .state
            .peers
            .update_trust_push("wist-center", |item| {
                item.supported_algs = vec!["ecdsa-p384-sha384".to_string()];
            });
        // peer 还没确认含新 next 钥的 keyset 时不可激活。
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/issuer-keys/trust-bundle-2/activate",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(
            body["error"]["code"],
            "issuer_keys_generation_not_acknowledged"
        );
        assert_eq!(body["error"]["fields"]["generation"], "2");

        harness
            .state
            .peers
            .update_trust_push("wist-center", |item| {
                item.issuer_keys_generation = Some(2);
            });
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/issuer-keys/trust-bundle-2/activate",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["key"]["status"], "active");
        assert_eq!(body["generation"], 3);

        let (_, list) = harness
            .call(
                "GET",
                "/api/v1/issuer-keys",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        let old = list["keys"]
            .as_array()
            .expect("keys")
            .iter()
            .find(|key| key["kid"] == "trust-bundle-1")
            .expect("old trust key");
        assert_eq!(old["status"], "retired");

        // bundle signing 钥已热切换且 revision 已 bump；新 bundle 由新钥签并可验。
        let (status, bundle) = harness
            .call(
                "GET",
                "/api/v1/trust-bundle",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{bundle}");
        assert_eq!(bundle["revision"], 1);
        assert_eq!(bundle["signatures"][0]["kid"], "trust-bundle-2");
        let parsed: wist_auth::trust_bundle::TrustBundle =
            serde_json::from_value(bundle).expect("parse bundle");
        let public_hex = new_public_line.split_once(':').expect("alg:hex").1;
        let verifier = wist_auth::signing::VerifierKey::ecdsa_p384(
            wist_auth::signing::decode_hex(public_hex).expect("hex"),
        )
        .expect("verifier");
        wist_auth::trust_bundle::verify_bundle(&parsed, &[verifier], 0)
            .expect("bundle verifies with the new trust-bundle key");
    }

    #[tokio::test]
    async fn rotate_issuer_root_succeeds_and_locks_to_new_root() {
        let harness = Harness::new().with_trust_signing().with_issuer_keys();
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/issuer-keys/rotate-root",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({"kid": "root-2", "timeout_seconds": 5})),
            )
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        assert_eq!(body["started"], true);
        let keys = harness.wait_rotation_idle().await;
        assert_eq!(keys["generation"], 3);
        assert_eq!(keys["root_kids"], json!(["root-2"]));
        assert_eq!(
            keys["root_public_keys"]
                .as_array()
                .expect("root public keys")
                .len(),
            1
        );
        assert!(keys["root_rotation_pending"].is_null());
        assert_eq!(keys["roots"].as_array().expect("keyset roots").len(), 1);
        assert_eq!(keys["signatures"].as_array().expect("signatures").len(), 1);
        let records = keys["root_rotations"].as_array().expect("rotation records");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["status"], "completed");
        assert_eq!(records[0]["trigger"], "manual");
        assert_eq!(records[0]["kid"], "root-2");
        assert_eq!(records[0]["generation"], 3);
        assert_eq!(records[0]["removed_roots"], json!(["root-1"]));
        assert_eq!(records[0]["active_roots"], json!(["root-2"]));
        assert!(
            records[0]["operator"]
                .as_str()
                .expect("operator")
                .starts_with("admin:")
        );
    }

    #[tokio::test]
    async fn add_issuer_root_does_not_require_peers_or_wait() {
        let harness = Harness::new()
            .with_peer("wist-center", "center.internal")
            .with_trust_signing()
            .with_issuer_keys();

        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/issuer-keys/roots",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({"kid": "root-2"})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["added"], true);
        assert_eq!(body["kid"], "root-2");
        assert_eq!(body["generation"], 2);
        assert_eq!(body["root_kids"], json!(["root-1", "root-2"]));
        assert_eq!(body["root_rotation_pending"], "root-2");
        assert_eq!(body["root_rotation_phase"], "preparing");
        assert_eq!(body["roots"].as_array().expect("roots").len(), 2);
        assert!(body["public_key_line"].as_str().is_some());

        // 幂等：已有 pending 时再调一次不生成第二把，返回 200。
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/issuer-keys/roots",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["added"], false);
        assert_eq!(body["kid"], "root-2");
        assert_eq!(body["generation"], 2);

        // peer 仍不支持 root_rotation（能力未上报）也不影响：keyset 已双签、两把 root 都在。
        let (_, keys) = harness
            .call(
                "GET",
                "/api/v1/issuer-keys",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(keys["root_public_keys"].as_array().expect("roots").len(), 2);
        assert_eq!(keys["roots"].as_array().expect("keyset roots").len(), 2);
        assert_eq!(keys["signatures"].as_array().expect("signatures").len(), 2);
    }

    #[tokio::test]
    async fn rotate_issuer_root_requires_peer_capability_and_resumes_after_timeout() {
        let harness = Harness::new()
            .with_peer("wist-center", "center.internal")
            .with_trust_signing()
            .with_issuer_keys();
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/issuer-keys/rotate-root",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({"kid": "root-2", "timeout_seconds": 1})),
            )
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        assert_eq!(body["started"], true);

        // 即便 peer 不支持/不可达，新 root 也已经加上（双 root 双签状态，安全）；
        // 后台任务只拦在「收缩」一步，并把原因写进 root_rotation_last_error。
        let keys = harness.wait_rotation_idle().await;
        assert_eq!(keys["generation"], 2);
        assert_eq!(keys["root_rotation_pending"], "root-2");
        assert_eq!(keys["root_rotation_phase"], "preparing");
        assert_eq!(keys["root_public_keys"].as_array().expect("roots").len(), 2);
        assert_eq!(keys["roots"].as_array().expect("keyset roots").len(), 2);
        assert_eq!(keys["signatures"].as_array().expect("signatures").len(), 2);
        let last_error = keys["root_rotation_last_error"].as_str().expect("error");
        assert!(last_error.contains("root-2"), "{last_error}");
        assert!(last_error.contains("wist-center"), "{last_error}");
        assert!(last_error.contains("cannot shrink"), "{last_error}");

        harness
            .state
            .peers
            .update_trust_push("wist-center", |item| {
                item.root_rotation = Some(true);
            });
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/issuer-keys/rotate-root",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({"kid": "root-2", "timeout_seconds": 1})),
            )
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        let keys = harness.wait_rotation_idle().await;
        assert_eq!(keys["generation"], 2);
        assert_eq!(keys["root_rotation_pending"], "root-2");
        let last_error = keys["root_rotation_last_error"].as_str().expect("error");
        assert!(last_error.contains("phase prepare"), "{last_error}");
        assert!(last_error.contains("generation 2"), "{last_error}");

        // peer 确认双签 keyset（gen2）后重试：进入 finalize 阶段并等待 gen3。
        harness
            .state
            .peers
            .update_trust_push("wist-center", |item| {
                item.issuer_keys_generation = Some(2);
            });
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/issuer-keys/rotate-root",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({"timeout_seconds": 1})),
            )
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        let keys = harness.wait_rotation_idle().await;
        assert_eq!(keys["generation"], 3);
        assert_eq!(keys["root_rotation_phase"], "finalizing");
        assert_eq!(keys["root_public_keys"].as_array().expect("roots").len(), 1);
        let last_error = keys["root_rotation_last_error"].as_str().expect("error");
        assert!(last_error.contains("phase finalize"), "{last_error}");

        // peer 未确认 gen3 时重试：已是 finalizing，错误阶段必须报 finalize 而不是 prepare。
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/issuer-keys/rotate-root",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({"timeout_seconds": 1})),
            )
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        let keys = harness.wait_rotation_idle().await;
        let last_error = keys["root_rotation_last_error"].as_str().expect("error");
        assert!(last_error.contains("phase finalize"), "{last_error}");
        assert!(last_error.contains("generation 3"), "{last_error}");

        harness
            .state
            .peers
            .update_trust_push("wist-center", |item| {
                item.issuer_keys_generation = Some(3);
            });
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/issuer-keys/rotate-root",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({"timeout_seconds": 5})),
            )
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        let keys = harness.wait_rotation_idle().await;
        assert_eq!(keys["generation"], 3);
        assert!(keys["root_rotation_pending"].is_null());
        assert_eq!(keys["root_public_keys"].as_array().expect("roots").len(), 1);
        assert!(keys["root_rotation_last_error"].is_null());
        // 即使经过 finalize 超时后的续跑，完成记录里也要保留实际移除的旧 root。
        let records = keys["root_rotations"].as_array().expect("records");
        assert_eq!(records[0]["status"], "completed");
        assert_eq!(records[0]["removed_roots"], json!(["root-1"]));
    }

    #[tokio::test]
    async fn rotate_issuer_root_is_async_and_rejects_concurrent_requests() {
        let harness = Harness::new()
            .with_peer("wist-center", "center.internal")
            .with_trust_signing()
            .with_issuer_keys();
        harness
            .state
            .peers
            .update_trust_push("wist-center", |item| {
                item.root_rotation = Some(true);
            });

        let before = harness
            .call(
                "GET",
                "/api/v1/issuer-keys",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await
            .1;
        assert_eq!(before["root_rotation_running"], false);

        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/issuer-keys/rotate-root",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({"timeout_seconds": 1})),
            )
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        assert_eq!(body["started"], true);
        assert_eq!(body["root_rotation_running"], true);

        // 后台任务在等 peer 确认（1s）：此时应能观测到 running，并发再点返回 409。
        let (_, running) = harness
            .call(
                "GET",
                "/api/v1/issuer-keys",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(running["root_rotation_running"], true);

        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/issuer-keys/rotate-root",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({"timeout_seconds": 1})),
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"]["code"], "root_rotation_in_progress");

        let keys = harness.wait_rotation_idle().await;
        assert_eq!(keys["root_rotation_running"], false);
        assert_eq!(keys["generation"], 2);
        let pending = keys["root_rotation_pending"].as_str().expect("pending");
        assert!(pending.starts_with("root-"));
        assert_ne!(pending, "root-1");
        let last_error = keys["root_rotation_last_error"].as_str().expect("error");
        assert!(last_error.contains("phase prepare"), "{last_error}");
    }

    #[tokio::test]
    async fn scheduler_skips_while_a_rotation_is_running() {
        use crate::issuer_root_rotation::{SchedulerStep, scheduler_tick};

        let harness = Harness::new()
            .with_trust_signing()
            .with_issuer_keys_rotate_days(7);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs() as i64;
        let day = 86_400i64;
        let step = scheduler_tick(&harness.state, Duration::from_secs(1), now).await;
        assert_eq!(step, SchedulerStep::Baseline(now));

        let service = harness.state.issuer_keys.as_ref().expect("issuer keys");
        let guard = service.try_start_rotation().expect("acquire running guard");
        let step = scheduler_tick(&harness.state, Duration::from_secs(1), now + 7 * day).await;
        assert_eq!(step, SchedulerStep::InProgress);
        let keys = harness
            .call(
                "GET",
                "/api/v1/issuer-keys",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await
            .1;
        assert_eq!(keys["generation"], 1);
        assert!(keys["root_rotation_pending"].is_null());
        drop(guard);

        let step = scheduler_tick(&harness.state, Duration::from_secs(1), now + 7 * day).await;
        let SchedulerStep::Rotated { kid, generation } = step else {
            panic!("expected rotation after guard release, got {step:?}");
        };
        assert!(kid.starts_with("root-"));
        assert_eq!(generation, 3);
    }

    #[tokio::test]
    async fn scheduled_root_rotation_sets_baseline_waits_and_resumes_after_timeout() {
        use crate::issuer_root_rotation::{SchedulerStep, scheduler_tick};

        let harness = Harness::new()
            .with_peer("wist-center", "center.internal")
            .with_trust_signing()
            .with_issuer_keys_rotate_days(7);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs() as i64;
        let day = 86_400i64;

        // 首次 tick 只建立基线，不轮换。
        let step = scheduler_tick(&harness.state, Duration::from_secs(1), now).await;
        assert_eq!(step, SchedulerStep::Baseline(now));
        let (_, keys) = harness
            .call(
                "GET",
                "/api/v1/issuer-keys",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(keys["root_rotation_phase"], "idle");
        assert_eq!(keys["root_rotation_interval_days"], 7);
        assert_eq!(keys["last_root_rotated_at"], now);
        assert_eq!(keys["next_root_rotation_at"], now + 7 * day);
        assert!(keys["root_rotation_pending"].is_null());
        assert!(keys["root_rotation_last_error"].is_null());
        assert_eq!(keys["generation"], 1);

        // 未到期不动作。
        let step = scheduler_tick(&harness.state, Duration::from_secs(1), now + 7 * day - 1).await;
        assert_eq!(step, SchedulerStep::NotDue);

        // 到期但 peer 尚未上报能力：不阻塞「加 root」——新 root 已双签加入，
        // 只是不能收缩旧 root（停在 pending，错误可观察）。
        let due = now + 7 * day;
        let step = scheduler_tick(&harness.state, Duration::from_secs(1), due).await;
        assert_eq!(
            step,
            SchedulerStep::Unsupported(vec!["wist-center".to_string()])
        );
        let (_, keys) = harness
            .call(
                "GET",
                "/api/v1/issuer-keys",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(keys["generation"], 2);
        assert_eq!(keys["root_rotation_phase"], "preparing");
        assert_eq!(keys["root_rotation_pending"], keys["root_kids"][1]);
        assert_eq!(keys["root_public_keys"].as_array().expect("roots").len(), 2);
        assert!(
            keys["root_rotation_last_error"]
                .as_str()
                .expect("error")
                .contains("root_rotation")
        );

        // 开启能力但 peer 未确认双签 keyset：tick 超时保留 pending，phase=preparing。
        harness
            .state
            .peers
            .update_trust_push("wist-center", |item| {
                item.root_rotation = Some(true);
            });
        let step = scheduler_tick(&harness.state, Duration::from_millis(0), due).await;
        assert!(matches!(step, SchedulerStep::Failed(_)), "{step:?}");
        let (_, keys) = harness
            .call(
                "GET",
                "/api/v1/issuer-keys",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(keys["generation"], 2);
        assert_eq!(keys["root_rotation_phase"], "preparing");
        assert!(keys["root_rotation_pending"].is_string());
        assert_eq!(keys["last_root_rotated_at"], now);
        assert!(
            keys["root_rotation_last_error"]
                .as_str()
                .expect("error")
                .contains("phase prepare")
        );

        // peer 确认 gen2：下一 tick 续跑 finalize，但 gen3 未确认仍超时，phase=finalizing。
        harness
            .state
            .peers
            .update_trust_push("wist-center", |item| {
                item.issuer_keys_generation = Some(2);
            });
        let step = scheduler_tick(&harness.state, Duration::from_millis(0), due).await;
        assert!(matches!(step, SchedulerStep::Failed(_)), "{step:?}");
        let (_, keys) = harness
            .call(
                "GET",
                "/api/v1/issuer-keys",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(keys["generation"], 3);
        assert_eq!(keys["root_rotation_phase"], "finalizing");
        assert_eq!(keys["root_public_keys"].as_array().expect("roots").len(), 1);
        assert!(
            keys["root_rotation_last_error"]
                .as_str()
                .expect("error")
                .contains("phase finalize")
        );

        // peer 确认 gen3：续跑收尾，清 pending、清错误、推进 last_root_rotated_at。
        harness
            .state
            .peers
            .update_trust_push("wist-center", |item| {
                item.issuer_keys_generation = Some(3);
            });
        let step = scheduler_tick(&harness.state, Duration::from_secs(1), due).await;
        let SchedulerStep::Rotated { kid, generation } = step else {
            panic!("expected rotation, got {step:?}");
        };
        assert!(kid.starts_with("root-"));
        assert_eq!(generation, 3);
        let (_, keys) = harness
            .call(
                "GET",
                "/api/v1/issuer-keys",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(keys["root_rotation_phase"], "idle");
        assert!(keys["root_rotation_pending"].is_null());
        assert!(keys["root_rotation_last_error"].is_null());
        let rotated_at = keys["last_root_rotated_at"].as_i64().expect("rotated at");
        assert!(rotated_at >= now);
        assert_eq!(keys["next_root_rotation_at"], rotated_at + 7 * day);
        assert_eq!(keys["root_rotation_interval_days"], 7);
        assert_eq!(keys["generation"], 3);
        assert_eq!(keys["roots"].as_array().expect("keyset roots").len(), 1);
        let records = keys["root_rotations"].as_array().expect("rotation records");
        assert_eq!(records[0]["status"], "completed");
        assert_eq!(records[0]["trigger"], "scheduled");
        assert!(records[0]["operator"].is_null());
        assert_eq!(records[0]["kid"], kid);
        assert!(records.len() >= 2, "failed attempts should be recorded too");
    }

    #[tokio::test]
    async fn scheduled_root_rotation_is_disabled_when_interval_is_zero() {
        use crate::issuer_root_rotation::{SchedulerStep, scheduler_tick};

        let harness = Harness::new().with_issuer_keys();
        let step = scheduler_tick(&harness.state, Duration::from_secs(1), 1_800_000_000).await;
        assert_eq!(step, SchedulerStep::Disabled);
        let (_, keys) = harness
            .call(
                "GET",
                "/api/v1/issuer-keys",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(keys["root_rotation_interval_days"], 0);
        assert!(keys["last_root_rotated_at"].is_null());
        assert!(keys["next_root_rotation_at"].is_null());
    }

    #[tokio::test]
    async fn rotate_trust_bundle_endpoint_creates_waits_and_activates_in_one_call() {
        let harness = Harness::new().with_trust_signing().with_issuer_keys();
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/issuer-keys/rotate-trust-bundle",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({"kid": "trust-bundle-2", "timeout_seconds": 5})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["rotated"], true);
        assert_eq!(body["key"]["kid"], "trust-bundle-2");
        assert_eq!(body["key"]["status"], "active");
        assert_eq!(body["key"]["purpose"][0], "trust-bundle");
        assert_eq!(body["generation"], 3);

        let (_, list) = harness
            .call(
                "GET",
                "/api/v1/issuer-keys",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        let old = list["keys"]
            .as_array()
            .expect("keys")
            .iter()
            .find(|key| key["kid"] == "trust-bundle-1")
            .expect("old trust key");
        assert_eq!(old["status"], "retired");
        let (status, bundle) = harness
            .call(
                "GET",
                "/api/v1/trust-bundle",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{bundle}");
        assert_eq!(bundle["signatures"][0]["kid"], "trust-bundle-2");
    }

    #[tokio::test]
    async fn rotate_trust_bundle_endpoint_times_out_then_reuses_next_key_on_retry() {
        let harness = Harness::new()
            .with_peer("wist-center", "center.internal")
            .with_trust_signing()
            .with_issuer_keys();
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/issuer-keys/rotate-trust-bundle",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({"kid": "trust-bundle-2", "timeout_seconds": 1})),
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"]["code"], "issuer_key_rotation_timeout");
        assert_eq!(body["error"]["fields"]["kid"], "trust-bundle-2");
        assert_eq!(body["error"]["fields"]["generation"], "2");
        assert_eq!(body["error"]["fields"]["peers"], "wist-center");

        harness
            .state
            .peers
            .update_trust_push("wist-center", |item| {
                item.issuer_keys_generation = Some(2);
            });
        let (status, body) = harness
            .call(
                "POST",
                "/api/v1/issuer-keys/rotate-trust-bundle",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({"kid": "trust-bundle-2", "timeout_seconds": 5})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["key"]["kid"], "trust-bundle-2");
        assert_eq!(body["generation"], 3);
        let (_, list) = harness
            .call(
                "GET",
                "/api/v1/issuer-keys",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        let matches = list["keys"]
            .as_array()
            .expect("keys")
            .iter()
            .filter(|key| key["kid"] == "trust-bundle-2")
            .count();
        assert_eq!(
            matches, 1,
            "retry must reuse the next key, not duplicate it"
        );
    }

    #[tokio::test]
    async fn join_script_embeds_trust_bundle_public_key() {
        let harness = Harness::new()
            .with_peer("wist-center", "center.internal")
            .with_signer()
            .with_trust_signing();
        let (status, ticket_body) = harness
            .call(
                "POST",
                "/api/v1/peers/wist-center/enrollment-tickets",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{ticket_body}");
        let token = ticket_body["ticket"].as_str().expect("ticket");
        let (status, script) = harness
            .call_text(
                "GET",
                &format!("/enroll/{token}/join.sh"),
                None,
                "127.0.0.1",
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{script}");
        assert!(
            script.contains("TRUST_BUNDLE_PUB_LINE='ecdsa-p384-sha384:"),
            "join.sh must embed the trust bundle public key line: {script}"
        );
        assert!(script.contains("trust-bundle-signing.pub"));
        assert!(!script.contains("__TRUST_BUNDLE_SIGNING_PUB__"));
    }

    #[tokio::test]
    async fn enrollment_registers_issued_certificate_as_disabled_candidate() {
        let harness = Harness::new()
            .with_peer("wist-center", "center.internal")
            .with_signer();
        let (status, ticket_body) = harness
            .call(
                "POST",
                "/api/v1/peers/wist-center/enrollment-tickets",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{ticket_body}");
        let token = ticket_body["ticket"].as_str().expect("ticket");
        let (status, body) = harness
            .call(
                "POST",
                &format!("/enroll/{token}/certificate"),
                None,
                "127.0.0.1",
                Some(json!({
                    "certificate_signing_request": csr_pem("center.internal"),
                    "host": "center.internal",
                    "endpoint": "https://center.internal:19443/api/v1/internal/credentials",
                    "roles": ["read"]
                })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = harness
            .call(
                "GET",
                "/api/v1/trust-anchors",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let anchors = body["anchors"].as_array().expect("anchors");
        let candidate = anchors
            .iter()
            .find(|anchor| anchor["service"] == "wist-center")
            .expect("candidate anchor");
        assert_eq!(candidate["id"], "peer-wist-center");
        assert_eq!(candidate["kind"], "leaf");
        assert_eq!(candidate["enabled"], false);
        assert_eq!(candidate["source"], "peer");
        assert_eq!(candidate["hosts"], json!(["center.internal"]));
    }

    #[tokio::test]
    async fn secret_schema_view_guides_creation_and_items_page_lists_pending() {
        let harness = Harness::new();
        harness
            .state
            .secrets
            .register_key("wist-center", &"ab".repeat(32), 1)
            .expect("register key");
        harness
            .state
            .secrets
            .apply_schema(crate::secrets::SecretSchemaSnapshot {
                peer: "wist-center".to_string(),
                revision: "rev-1".to_string(),
                fetched_at: 100,
                version: crate::secrets::SECRET_SCHEMA_VERSION,
                generated_at: 90,
                collections: vec![crate::secrets::SecretSchemaCollection {
                    key: "gateway-maintenance".to_string(),
                    display_name: Some("网关维护码".to_string()),
                    items: vec!["gw-001".to_string(), "gw-002".to_string()],
                }],
            })
            .expect("apply schema");

        let (status, view) = harness
            .call(
                "GET",
                "/api/v1/secret-schemas",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{view}");
        let collection = &view["collections"][0];
        assert_eq!(collection["key"], "gateway-maintenance");
        assert_eq!(collection["exists"], false);
        assert_eq!(collection["missing_subscribers"], json!([]));
        assert_eq!(collection["pending_items"].as_array().unwrap().len(), 2);

        let (status, created) = harness
            .call(
                "PUT",
                "/api/v1/secret-collections/gateway-maintenance",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({
                    "subscribers": ["wist-center"],
                    "display_name": "网关维护码"
                })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{created}");
        assert_eq!(created["display_name"], "网关维护码");

        let (status, page) = harness
            .call(
                "GET",
                "/api/v1/secret-collections/gateway-maintenance/items",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(page["display_name"], "网关维护码");
        assert_eq!(page["items"], json!([]));
        assert_eq!(page["pending"].as_array().unwrap().len(), 2);
        assert_eq!(page["pending"][0]["key"], "gw-001");

        let (status, saved) = harness
            .call(
                "PUT",
                "/api/v1/secret-collections/gateway-maintenance/items/gw-001",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({"value": "wmg_secret"})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{saved}");
        assert_eq!(saved["item"]["key"], "gw-001");

        let (status, page) = harness
            .call(
                "GET",
                "/api/v1/secret-collections/gateway-maintenance/items",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(page["items"].as_array().unwrap().len(), 1);
        assert_eq!(page["pending"].as_array().unwrap().len(), 1);
        assert_eq!(page["pending"][0]["key"], "gw-002");
        assert_eq!(page["undeclared"], json!([]));

        // 手工录入未在定义表中的条目仍可保存，但会被标为 undeclared，不会被自动删除。
        let (status, saved) = harness
            .call(
                "PUT",
                "/api/v1/secret-collections/gateway-maintenance/items/extra-key",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                Some(json!({"value": "wmg_extra"})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{saved}");
        let (status, page) = harness
            .call(
                "GET",
                "/api/v1/secret-collections/gateway-maintenance/items",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(page["items"].as_array().unwrap().len(), 2);
        assert_eq!(page["undeclared"], json!(["extra-key"]));
    }

    #[tokio::test]
    async fn secret_schema_view_reports_conflict_missing_subscribers_and_live_sync_time() {
        let harness = Harness::new();
        for (peer, revision, second_item) in [
            ("wist-center", "rev-1", "gw-002"),
            ("wist-hub", "rev-2", "gw-003"),
        ] {
            harness
                .state
                .secrets
                .apply_schema(crate::secrets::SecretSchemaSnapshot {
                    peer: peer.to_string(),
                    revision: revision.to_string(),
                    fetched_at: 100,
                    version: crate::secrets::SECRET_SCHEMA_VERSION,
                    generated_at: 90,
                    collections: vec![crate::secrets::SecretSchemaCollection {
                        key: "gateway-maintenance".to_string(),
                        display_name: Some("网关维护码".to_string()),
                        items: vec!["gw-001".to_string(), second_item.to_string()],
                    }],
                })
                .expect("apply schema");
        }
        // 页面上的同步时间应是最近一次成功拉取（status），而不是首次写入快照的时间。
        harness
            .state
            .peers
            .update_secret_schema_pull("wist-center", |status| {
                status.last_success_at = Some(777);
            });
        let (status, view) = harness
            .call(
                "GET",
                "/api/v1/secret-schemas",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{view}");
        let center_source = view["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|source| source["peer"] == "wist-center")
            .expect("wist-center source");
        assert_eq!(center_source["fetched_at"], 777);

        let collection = &view["collections"][0];
        assert_eq!(
            collection["declared_by"],
            json!(["wist-center", "wist-hub"])
        );
        assert_eq!(collection["exists"], false);
        assert!(
            collection["conflict"]
                .as_str()
                .is_some_and(|text| text.contains("disagree")),
            "conflicting declarations must be surfaced: {collection}"
        );

        // 集合存在但订阅者没包含声明者：视图必须把缺失的订阅者列出来（订阅者不可变）。
        harness
            .state
            .secrets
            .upsert_collection("gateway-maintenance", &["other-peer".to_string()], 1)
            .expect("create collection");
        let (status, view) = harness
            .call(
                "GET",
                "/api/v1/secret-schemas",
                Some(PAGE_PASSWORD),
                "127.0.0.1",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{view}");
        let collection = &view["collections"][0];
        assert_eq!(collection["exists"], true);
        assert_eq!(collection["subscribers"], json!(["other-peer"]));
        assert_eq!(
            collection["missing_subscribers"],
            json!(["wist-center", "wist-hub"])
        );
    }

    /// 临时目录：不引第三方 crate。
    struct TempDir {
        path: std::path::PathBuf,
    }

    impl TempDir {
        fn new() -> Self {
            let mut bytes = [0u8; 8];
            getrandom::fill(&mut bytes).expect("entropy");
            let name: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            let path = std::env::temp_dir().join(format!("wist-cred-api-{name}"));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}
