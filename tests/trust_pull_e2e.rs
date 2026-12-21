//! 端到端（cred 侧）：真实 TLS mock peer 响应 `GET /api/v1/internal/trust-anchors`。
//!
//! 覆盖：mTLS GET → 解析去重 → 落候选（source=peer, enabled=false）→ 状态更新；
//! 内容不变不 bump revision；404 抑制自动重试；手动触发仍可重试。

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use wist_auth::trust_bundle::{AnchorKind, AnchorSource};
use wist_cred::peers::{NewPeer, PeerRegistry};
use wist_cred::push::Pusher;
use wist_cred::trust::{AnchorInput, TrustService};
use wist_pki::CertificateAuthority;

struct MockPeer {
    port: u16,
    requests: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockPeer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("wist-cred-trust-pull-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn self_signed_cert_pem(cn: &str, is_ca: bool) -> String {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, cn);
    params.is_ca = if is_ca {
        IsCa::Ca(BasicConstraints::Unconstrained)
    } else {
        IsCa::NoCa
    };
    let key = KeyPair::generate().expect("key");
    params.self_signed(&key).expect("self signed").pem()
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

async fn spawn_mock_peer(cert: &Path, key: &Path, status: &'static str, body: String) -> MockPeer {
    let tls = wist_pki::tls::server_config(cert, key).expect("server tls config");
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let requests_task = requests.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let requests = requests_task.clone();
            let body = body.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let read = match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => read,
                    };
                    buf.extend_from_slice(&tmp[..read]);
                    if find_header_end(&buf).is_some() {
                        break;
                    }
                }
                let head_end = find_header_end(&buf).unwrap_or(buf.len());
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                requests
                    .lock()
                    .unwrap()
                    .push(head.lines().next().unwrap_or("").to_string());
                let response = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    MockPeer {
        port,
        requests,
        task,
    }
}

fn issue_server_material(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let (authority, ca_pem, _ca_key_pem) =
        CertificateAuthority::generate("Trust Pull Test CA").expect("generate CA");
    let ca_cert = dir.join("ca.crt");
    std::fs::write(&ca_cert, ca_pem).expect("write ca");
    let key = rcgen::KeyPair::generate().expect("server key");
    let mut params = rcgen::CertificateParams::default();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "localhost");
    params.subject_alt_names = vec![rcgen::SanType::DnsName(
        "localhost".try_into().expect("dns san"),
    )];
    let csr = params
        .serialize_request(&key)
        .expect("csr")
        .pem()
        .expect("csr pem");
    let issued = authority
        .issue_server_certificate(&csr, &["localhost".to_string()], 3600)
        .expect("issue server cert");
    let server_cert = dir.join("server.crt");
    let server_key = dir.join("server.key");
    std::fs::write(&server_cert, issued.certificate_pem).expect("write cert");
    std::fs::write(&server_key, key.serialize_pem()).expect("write key");
    (ca_cert, server_cert, server_key)
}

fn make_pusher(server_cert: &Path, server_key: &Path, ca_cert: &Path) -> Pusher {
    Pusher::new(
        server_cert,
        server_key,
        ca_cert,
        Duration::from_secs(5),
        None,
    )
    .expect("build pusher")
}

fn add_peer(peers: &PeerRegistry, port: u16) {
    peers
        .create(
            NewPeer {
                name: "wist-center".to_string(),
                host: Some("localhost".to_string()),
                endpoint: Some(format!(
                    "https://localhost:{port}/api/v1/internal/credentials"
                )),
                healthz: None,
                roles: vec!["read".to_string()],
                config_path: None,
                install_dir: None,
                restart_cmd: None,
            },
            "test",
        )
        .expect("create peer");
}

fn make_trust_service(dir: &Path) -> TrustService {
    TrustService::open(dir.join("trust-anchors.json"), None, 30).expect("open trust")
}

#[tokio::test]
async fn pull_once_fetches_candidates_and_is_idempotent() {
    let dir = temp_dir("ok");
    let (ca_cert, server_cert, server_key) = issue_server_material(&dir);
    let ca_pem = self_signed_cert_pem("Control Center CA", true);
    let leaf_pem = self_signed_cert_pem("center server", false);
    let body = serde_json::json!({
        "revision": "rev-1",
        "anchors": [
            {
                "kind": "ca",
                "hosts": ["wgc.example.com", "center.example.com"],
                "pem": ca_pem
            },
            {
                "id": "center-leaf",
                "kind": "leaf",
                "pem": leaf_pem
            }
        ]
    })
    .to_string();
    let mock = spawn_mock_peer(&server_cert, &server_key, "200 OK", body).await;
    let pusher = make_pusher(&server_cert, &server_key, &ca_cert);
    let trust = make_trust_service(&dir);
    let peers = PeerRegistry::open(dir.join("peers.json")).expect("peers");
    add_peer(&peers, mock.port);

    let now = wist_cred::trust::now_secs();
    wist_cred::trust_pull::pull_once(&pusher, &peers, &trust, 300, now).await;
    let (revision, _generated, anchors) = trust.list();
    assert_eq!(revision, 2, "each new candidate bumps the store revision");
    assert_eq!(anchors.len(), 2);
    let ca = anchors
        .iter()
        .find(|anchor| anchor.kind == AnchorKind::Ca)
        .expect("ca anchor");
    assert_eq!(ca.service, "wist-center");
    assert_eq!(ca.hosts, vec!["center.example.com", "wgc.example.com"]);
    assert!(
        !ca.enabled,
        "pulled anchors are candidates needing approval"
    );
    assert_eq!(ca.source, AnchorSource::Peer);
    assert_eq!(ca.updated_by, "peer:wist-center");
    let leaf = anchors
        .iter()
        .find(|anchor| anchor.kind == AnchorKind::Leaf)
        .expect("leaf anchor");
    assert_eq!(leaf.id, "center-leaf");
    assert_eq!(
        leaf.hosts,
        vec!["localhost"],
        "omitted hosts fall back to peer.host"
    );
    assert!(!leaf.enabled);

    let status = peers.trust_anchor_pull("wist-center");
    assert_eq!(status.supported, Some(true));
    assert_eq!(status.anchors, 2);
    assert_eq!(status.last_applied_revision.as_deref(), Some("rev-1"));
    assert_eq!(status.last_trigger.as_deref(), Some("startup"));
    assert!(status.last_error.is_none());
    assert_eq!(mock.requests.lock().unwrap().len(), 1);
    assert!(mock.requests.lock().unwrap()[0].contains("GET /api/v1/internal/trust-anchors"));

    // 周期未到：不重复请求。
    wist_cred::trust_pull::pull_once(&pusher, &peers, &trust, 300, now + 10).await;
    assert_eq!(mock.requests.lock().unwrap().len(), 1);

    // 心跳标了 needs_pull：立即拉；内容没变不 bump revision、不新增锚。
    peers.update_trust_anchor_pull("wist-center", |item| item.needs_pull = true);
    wist_cred::trust_pull::pull_once(&pusher, &peers, &trust, 300, now + 10).await;
    assert_eq!(mock.requests.lock().unwrap().len(), 2);
    let (revision_after, _, anchors_after) = trust.list();
    assert_eq!(
        revision_after, revision,
        "unchanged content must not bump revision"
    );
    assert_eq!(anchors_after.len(), 2);
    assert_eq!(
        peers
            .trust_anchor_pull("wist-center")
            .last_trigger
            .as_deref(),
        Some("heartbeat")
    );

    // 手动触发：即使周期未到也会真拉。
    wist_cred::trust_pull::pull_peer(&pusher, &peers, &trust, "wist-center", "manual")
        .await
        .expect("manual pull");
    assert_eq!(mock.requests.lock().unwrap().len(), 3);
    assert_eq!(
        peers
            .trust_anchor_pull("wist-center")
            .last_trigger
            .as_deref(),
        Some("manual")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn pull_once_marks_404_unsupported_and_suppresses_retries() {
    let dir = temp_dir("404");
    let (ca_cert, server_cert, server_key) = issue_server_material(&dir);
    let mock = spawn_mock_peer(
        &server_cert,
        &server_key,
        "404 Not Found",
        r#"{"error":{"code":"unknown_route","message":"no route"}}"#.to_string(),
    )
    .await;
    let pusher = make_pusher(&server_cert, &server_key, &ca_cert);
    let trust = make_trust_service(&dir);
    let peers = PeerRegistry::open(dir.join("peers.json")).expect("peers");
    add_peer(&peers, mock.port);

    let now = wist_cred::trust::now_secs();
    wist_cred::trust_pull::pull_once(&pusher, &peers, &trust, 300, now).await;
    let status = peers.trust_anchor_pull("wist-center");
    assert_eq!(status.supported, Some(false));
    assert!(status.unsupported_endpoint.is_some(), "{status:?}");
    assert_eq!(trust.list().0, 0);
    assert_eq!(mock.requests.lock().unwrap().len(), 1);

    // 后续周期（即使已到间隔）都不再自动重试。
    wist_cred::trust_pull::pull_once(&pusher, &peers, &trust, 300, now + 3600).await;
    assert_eq!(mock.requests.lock().unwrap().len(), 1);

    // 手动触发会重新试一次（升级 peer 后可手动确认恢复）。
    let error = wist_cred::trust_pull::pull_peer(&pusher, &peers, &trust, "wist-center", "manual")
        .await
        .expect_err("404 is unsupported");
    assert!(matches!(
        error,
        wist_cred::trust_pull::PullError::Unsupported(_)
    ));
    assert_eq!(mock.requests.lock().unwrap().len(), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn malformed_2xx_response_is_supported_but_backs_off_exponentially() {
    let dir = temp_dir("malformed");
    let (ca_cert, server_cert, server_key) = issue_server_material(&dir);
    let mock = spawn_mock_peer(
        &server_cert,
        &server_key,
        "200 OK",
        r#"{"revision":"rev-1"}"#.to_string(),
    )
    .await;
    let pusher = make_pusher(&server_cert, &server_key, &ca_cert);
    let trust = make_trust_service(&dir);
    let peers = PeerRegistry::open(dir.join("peers.json")).expect("peers");
    add_peer(&peers, mock.port);

    let now = wist_cred::trust::now_secs();
    let error = wist_cred::trust_pull::pull_peer(&pusher, &peers, &trust, "wist-center", "startup")
        .await
        .expect_err("missing anchors must be rejected");
    assert!(matches!(
        error,
        wist_cred::trust_pull::PullError::InvalidResponse(_)
    ));
    let first = peers.trust_anchor_pull("wist-center");
    assert_eq!(first.supported, Some(true), "2xx means the route exists");
    assert_eq!(first.consecutive_failures, 1);
    assert!(
        first
            .last_error
            .as_deref()
            .is_some_and(|text| text.contains("invalid trust anchor response"))
    );
    let first_retry = first.next_retry_at.expect("next retry");
    assert!(
        (now + 30..=now + 32).contains(&first_retry),
        "first failure should retry after ~30s, got {first_retry} (now {now})"
    );

    // 到重试时间后再次失败：连续失败次数累加，退避翻倍（~60s）。
    wist_cred::trust_pull::pull_once(&pusher, &peers, &trust, 300, first_retry).await;
    assert_eq!(mock.requests.lock().unwrap().len(), 2);
    let second = peers.trust_anchor_pull("wist-center");
    assert_eq!(second.consecutive_failures, 2);
    let second_retry = second.next_retry_at.expect("next retry");
    assert!(
        second_retry - first_retry >= 30,
        "second backoff should be ~60s: first={first_retry}, second={second_retry}"
    );

    // 未到第二次重试时间前，周期扫描不应再发请求。
    wist_cred::trust_pull::pull_once(&pusher, &peers, &trust, 300, second_retry - 1).await;
    assert_eq!(mock.requests.lock().unwrap().len(), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn too_many_anchors_is_rejected_before_parsing_pems() {
    let dir = temp_dir("limit");
    let (ca_cert, server_cert, server_key) = issue_server_material(&dir);
    let anchors: Vec<serde_json::Value> = (0..65)
        .map(|index| {
            serde_json::json!({
                "id": format!("anchor-{index}"),
                "kind": "ca",
                "pem": "not-a-cert"
            })
        })
        .collect();
    let body = serde_json::json!({ "revision": "rev-many", "anchors": anchors }).to_string();
    let mock = spawn_mock_peer(&server_cert, &server_key, "200 OK", body).await;
    let pusher = make_pusher(&server_cert, &server_key, &ca_cert);
    let trust = make_trust_service(&dir);
    let peers = PeerRegistry::open(dir.join("peers.json")).expect("peers");
    add_peer(&peers, mock.port);

    let error = wist_cred::trust_pull::pull_peer(&pusher, &peers, &trust, "wist-center", "manual")
        .await
        .expect_err("over-limit response must be rejected");
    assert!(matches!(
        error,
        wist_cred::trust_pull::PullError::InvalidResponse(_)
    ));
    let status = peers.trust_anchor_pull("wist-center");
    assert_eq!(status.supported, Some(true));
    assert_eq!(status.consecutive_failures, 1);
    assert!(
        status
            .last_error
            .as_deref()
            .is_some_and(|text| text.contains("limit 64")),
        "{status:?}"
    );
    assert!(status.next_retry_at.is_some());
    assert_eq!(
        trust.list().0,
        0,
        "nothing from an over-limit response is stored"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn partial_pull_keeps_valid_anchors_and_refuses_other_owners() {
    let dir = temp_dir("partial");
    let (ca_cert, server_cert, server_key) = issue_server_material(&dir);
    let trust = make_trust_service(&dir);
    let other_pem = self_signed_cert_pem("Other CA", true);
    let created = trust
        .create(
            AnchorInput {
                id: "other-owner".to_string(),
                kind: AnchorKind::Ca,
                service: "other-service".to_string(),
                hosts: vec!["other.local".to_string()],
                pem: other_pem.clone(),
                enabled: true,
            },
            "admin:test",
        )
        .expect("create other anchor");
    assert!(created.created);
    let revision_before = trust.list().0;

    let ca_pem = self_signed_cert_pem("Control Center CA", true);
    let leaf_pem = self_signed_cert_pem("center server", false);
    let body = serde_json::json!({
        "revision": "rev-partial",
        "anchors": [
            {
                "id": "other-owner",
                "kind": "ca",
                "hosts": ["other.local"],
                "pem": other_pem
            },
            {
                "id": "center-leaf",
                "kind": "leaf",
                "pem": leaf_pem
            },
            {
                "id": "bad-anchor",
                "kind": "ca",
                "pem": "-----BEGIN CERTIFICATE-----\nnot-a-cert\n-----END CERTIFICATE-----"
            },
            {
                "kind": "ca",
                "pem": ca_pem
            }
        ]
    })
    .to_string();
    let mock = spawn_mock_peer(&server_cert, &server_key, "200 OK", body).await;
    let pusher = make_pusher(&server_cert, &server_key, &ca_cert);
    let peers = PeerRegistry::open(dir.join("peers.json")).expect("peers");
    add_peer(&peers, mock.port);

    let error = wist_cred::trust_pull::pull_peer(&pusher, &peers, &trust, "wist-center", "manual")
        .await
        .expect_err("partial errors are reported");
    let detail = error.to_string();
    assert!(detail.contains("other-owner"), "{detail}");
    assert!(detail.contains("bad-anchor"), "{detail}");

    let (revision_after, _, anchors) = trust.list();
    assert_eq!(
        revision_after,
        revision_before + 2,
        "two valid candidates added"
    );
    assert_eq!(anchors.len(), 3);

    // 别的 service 的锚不能被 peer 拉取覆盖。
    let other = trust.get("other-owner").expect("other anchor");
    assert_eq!(other.source, AnchorSource::Manual);
    assert_eq!(other.service, "other-service");
    assert!(other.enabled);

    let leaf = trust.get("center-leaf").expect("leaf candidate");
    assert_eq!(leaf.service, "wist-center");
    assert_eq!(leaf.hosts, vec!["localhost"]);
    assert_eq!(leaf.source, AnchorSource::Peer);
    assert!(!leaf.enabled);

    // 未给 id 的锚由 cred 按 peer-<service>-<sha12> 生成，且不超过 64 字符。
    let generated = anchors
        .iter()
        .find(|anchor| anchor.kind == AnchorKind::Ca && anchor.id != "other-owner")
        .expect("generated ca candidate");
    assert_eq!(
        generated.id,
        format!("peer-wist-center-{}", &generated.sha256[..12])
    );
    assert!(generated.id.len() <= 64);
    assert_eq!(generated.service, "wist-center");
    assert_eq!(generated.hosts, vec!["localhost"]);
    assert_eq!(generated.source, AnchorSource::Peer);
    assert!(!generated.enabled);

    let status = peers.trust_anchor_pull("wist-center");
    assert_eq!(status.supported, Some(true));
    assert_eq!(status.anchors, 2);
    assert_eq!(status.consecutive_failures, 1);
    assert_eq!(status.last_applied_revision.as_deref(), Some("rev-partial"));
    assert!(status.last_success_at.is_some());
    assert!(status.last_error.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn peer_without_endpoint_or_unknown_name_is_not_pulled() {
    let dir = temp_dir("noendpoint");
    let (ca_cert, server_cert, server_key) = issue_server_material(&dir);
    let pusher = make_pusher(&server_cert, &server_key, &ca_cert);
    let trust = make_trust_service(&dir);
    let peers = PeerRegistry::open(dir.join("peers.json")).expect("peers");
    peers
        .create(
            NewPeer {
                name: "manual-only".to_string(),
                host: Some("localhost".to_string()),
                endpoint: None,
                healthz: None,
                roles: vec!["read".to_string()],
                config_path: None,
                install_dir: None,
                restart_cmd: None,
            },
            "test",
        )
        .expect("create peer");

    let error = wist_cred::trust_pull::pull_peer(&pusher, &peers, &trust, "manual-only", "manual")
        .await
        .expect_err("no endpoint");
    assert!(matches!(
        error,
        wist_cred::trust_pull::PullError::NoEndpoint
    ));

    let error = wist_cred::trust_pull::pull_peer(&pusher, &peers, &trust, "ghost", "manual")
        .await
        .expect_err("unknown peer");
    assert!(matches!(error, wist_cred::trust_pull::PullError::Failed(_)));
    assert!(error.to_string().contains("ghost"));
    assert_eq!(trust.list().0, 0);
    let _ = std::fs::remove_dir_all(&dir);
}
