//! 端到端（cred 侧）：真实 TLS mock peer 接收 `trust_push::push_once` 推送的 bundle。
//!
//! 覆盖：mTLS 客户端（CA 校验）→ PUT JSON → 对端回 `{revision,accepted,applied}` →
//! peer registry 状态更新；revision 变化才重推；404 抑制直到 endpoint 变化。

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use wist_auth::signing::{SignatureAlgorithm, VerifierKey, decode_hex, generate_signing_key};
use wist_auth::trust_bundle::{KeyPurpose, verify_bundle};
use wist_cred::config::{BundleKeyConfig, IssueConfig, IssuerRootConfig};
use wist_cred::issuer_keys::IssuerKeyService;
use wist_cred::peers::{NewPeer, PeerRegistry};
use wist_cred::push::Pusher;
use wist_cred::trust::{AnchorInput, BundleSigningKey, TrustService};
use wist_pki::CertificateAuthority;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Ok,
    NotFound,
}

struct MockPeer {
    port: u16,
    requests: Arc<Mutex<Vec<String>>>,
    bodies: Arc<Mutex<Vec<Value>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockPeer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("wist-cred-trust-push-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn self_signed_ca_pem(cn: &str) -> String {
    let mut params = rcgen::CertificateParams::default();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key = rcgen::KeyPair::generate().expect("key");
    params.self_signed(&key).expect("self signed").pem()
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

/// 启一个只处理单个 PUT 路径的 TLS mock peer。
async fn spawn_mock_peer(cert: &Path, key: &Path, mode: Mode) -> MockPeer {
    let tls = wist_pki::tls::server_config(cert, key).expect("server tls config");
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let requests_task = requests.clone();
    let bodies_task = bodies.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let requests = requests_task.clone();
            let bodies = bodies_task.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_length = None;
                loop {
                    let read = match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => read,
                    };
                    buf.extend_from_slice(&tmp[..read]);
                    if header_end.is_none()
                        && let Some(pos) = find_header_end(&buf)
                    {
                        let head = String::from_utf8_lossy(&buf[..pos]).to_string();
                        content_length = head.lines().find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|value| value.trim().parse::<usize>().ok())
                        });
                        header_end = Some(pos + 4);
                    }
                    if let (Some(end), Some(length)) = (header_end, content_length)
                        && buf.len() >= end + length
                    {
                        break;
                    }
                }
                let head_end = header_end.unwrap_or(buf.len());
                let head = String::from_utf8_lossy(&buf[..head_end.min(buf.len())]).to_string();
                requests
                    .lock()
                    .unwrap()
                    .push(head.lines().next().unwrap_or("").to_string());
                let (status, response_body) = match mode {
                    Mode::NotFound => (
                        "404 Not Found",
                        r#"{"error":{"code":"unknown_route","message":"no route"}}"#.to_string(),
                    ),
                    Mode::Ok => {
                        let value: Value =
                            serde_json::from_slice(buf.get(head_end..).unwrap_or(&[]))
                                .unwrap_or(Value::Null);
                        let revision = value.get("revision").and_then(Value::as_u64).unwrap_or(0);
                        bodies.lock().unwrap().push(value);
                        (
                            "200 OK",
                            format!(
                                "{{\"revision\":{revision},\"accepted\":true,\"applied\":true}}"
                            ),
                        )
                    }
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{response_body}",
                    response_body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    MockPeer {
        port,
        requests,
        bodies,
        task,
    }
}

fn make_trust_service(dir: &Path, with_signing_key: bool) -> TrustService {
    let signing = if with_signing_key {
        let (pkcs8, _public) =
            generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).expect("key");
        let key_path = dir.join("trust-bundle.key");
        std::fs::write(&key_path, pkcs8).expect("write key");
        Some(
            BundleSigningKey::load(&BundleKeyConfig {
                path: key_path,
                alg: "ecdsa-p384-sha384".to_string(),
                kid: "trust-bundle-1".to_string(),
            })
            .expect("load key"),
        )
    } else {
        None
    };
    TrustService::open(dir.join("trust-anchors.json"), signing, 30).expect("open trust")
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

/// 造一套 CA + 服务器证书（SAN=localhost）+ 写文件，返回 (ca_cert, server_cert, server_key)。
fn issue_server_material(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let (authority, ca_pem, _ca_key_pem) =
        CertificateAuthority::generate("Trust Push Test CA").expect("generate CA");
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

fn add_peer(peers: &PeerRegistry, port: u16, host: &str) {
    peers
        .create(
            NewPeer {
                name: "wist-center".to_string(),
                host: Some(host.to_string()),
                endpoint: Some(format!("https://{host}:{port}/api/v1/internal/credentials")),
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

fn make_issue_config(dir: &Path) -> IssueConfig {
    let (root_pkcs8, _root_public) =
        generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).expect("root key");
    let root_path = dir.join("issuer-root.key");
    std::fs::write(&root_path, root_pkcs8).expect("write root key");
    IssueConfig {
        digest: "sha256".to_string(),
        max_ttl_seconds: 2_592_000,
        break_glass_max_ttl_seconds: 7_776_000,
        overlap_seconds: 300,
        signing_key: None,
        signing_dir: Some(dir.join("signing")),
        issuer_roots: vec![IssuerRootConfig {
            path: root_path,
            alg: SignatureAlgorithm::EcdsaP384Sha384,
            kid: "root-1".to_string(),
        }],
        issuer_root_rotate_days: 0,
    }
}

#[tokio::test]
async fn push_once_pushes_issuer_keyset_generations() {
    let dir = temp_dir("keyset");
    let (ca_cert, server_cert, server_key) = issue_server_material(&dir);
    let mock = spawn_mock_peer(&server_cert, &server_key, Mode::Ok).await;
    let pusher = make_pusher(&server_cert, &server_key, &ca_cert);
    let trust = make_trust_service(&dir, true);
    let peers = PeerRegistry::open(dir.join("peers.json")).expect("peers");
    add_peer(&peers, mock.port, "localhost");
    let issue = make_issue_config(&dir);
    let slot = Arc::new(std::sync::RwLock::new(None));
    let service =
        IssuerKeyService::open(&issue, None, slot, Arc::new(std::sync::RwLock::new(None)))
            .expect("open keyset")
            .expect("keyset enabled");

    wist_cred::trust_push::push_once(
        &pusher,
        &peers,
        &trust,
        Some(&service),
        wist_cred::trust::now_secs(),
    )
    .await;
    assert_eq!(
        peers.trust_push("wist-center").issuer_keys_generation,
        Some(1)
    );
    assert!(
        mock.requests
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.contains("/api/v1/internal/issuer-keys")),
        "issuer keyset must be pushed: {:?}",
        mock.requests.lock().unwrap()
    );

    // 新生成凭据钥 → generation+1 → 重推。
    service
        .create_key(
            SignatureAlgorithm::EcdsaP384Sha384,
            KeyPurpose::Credential,
            Some("cred-p384-1"),
            Some(3600),
        )
        .expect("create key");
    wist_cred::trust_push::push_once(
        &pusher,
        &peers,
        &trust,
        Some(&service),
        wist_cred::trust::now_secs(),
    )
    .await;
    assert_eq!(
        peers.trust_push("wist-center").issuer_keys_generation,
        Some(2)
    );
    let keyset_requests = mock
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|line| line.contains("/api/v1/internal/issuer-keys"))
        .count();
    assert_eq!(keyset_requests, 2);
    // 无变化不再重复推。
    wist_cred::trust_push::push_once(
        &pusher,
        &peers,
        &trust,
        Some(&service),
        wist_cred::trust::now_secs(),
    )
    .await;
    let keyset_requests = mock
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|line| line.contains("/api/v1/internal/issuer-keys"))
        .count();
    assert_eq!(keyset_requests, 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn push_once_suppresses_issuer_keys_404() {
    let dir = temp_dir("keyset-404");
    let (ca_cert, server_cert, server_key) = issue_server_material(&dir);
    let mock = spawn_mock_peer(&server_cert, &server_key, Mode::NotFound).await;
    let pusher = make_pusher(&server_cert, &server_key, &ca_cert);
    let trust = make_trust_service(&dir, true);
    let peers = PeerRegistry::open(dir.join("peers.json")).expect("peers");
    add_peer(&peers, mock.port, "localhost");
    let issue = make_issue_config(&dir);
    let service = IssuerKeyService::open(
        &issue,
        None,
        Arc::new(std::sync::RwLock::new(None)),
        Arc::new(std::sync::RwLock::new(None)),
    )
    .expect("open keyset")
    .expect("keyset enabled");
    let now = wist_cred::trust::now_secs();
    wist_cred::trust_push::push_once(&pusher, &peers, &trust, Some(&service), now).await;
    let status = peers.trust_push("wist-center");
    assert!(
        status.issuer_keys_unsupported_endpoint.is_some(),
        "{status:?}"
    );
    assert!(
        status
            .issuer_keys_error
            .as_deref()
            .is_some_and(|err| err.contains("404"))
    );
    let first_requests = mock.requests.lock().unwrap().len();
    // 同 endpoint 下不再重试 keyset。
    wist_cred::trust_push::push_once(&pusher, &peers, &trust, Some(&service), now + 60).await;
    assert_eq!(mock.requests.lock().unwrap().len(), first_requests);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn push_once_puts_bundle_and_tracks_revision() {
    let dir = temp_dir("ok");
    let (ca_cert, server_cert, server_key) = issue_server_material(&dir);
    let mock = spawn_mock_peer(&server_cert, &server_key, Mode::Ok).await;
    let pusher = make_pusher(&server_cert, &server_key, &ca_cert);
    let trust = make_trust_service(&dir, true);
    let peers = PeerRegistry::open(dir.join("peers.json")).expect("peers");
    add_peer(&peers, mock.port, "localhost");

    trust
        .create(
            AnchorInput {
                id: "center-ca".to_string(),
                kind: wist_auth::trust_bundle::AnchorKind::Ca,
                service: "wist-center".to_string(),
                hosts: vec!["center.internal".to_string()],
                pem: self_signed_ca_pem("Center CA"),
                enabled: true,
            },
            "admin",
        )
        .expect("create anchor");

    wist_cred::trust_push::push_once(&pusher, &peers, &trust, None, wist_cred::trust::now_secs())
        .await;
    {
        let bodies = mock.bodies.lock().unwrap();
        assert_eq!(bodies.len(), 1, "one bundle should be pushed");
        assert_eq!(bodies[0]["revision"], 1);
        assert_eq!(bodies[0]["anchors"].as_array().expect("anchors").len(), 1);
        assert_eq!(bodies[0]["signatures"][0]["alg"], "ecdsa-p384-sha384");
        let bundle: wist_auth::trust_bundle::TrustBundle =
            serde_json::from_value(bodies[0].clone()).expect("bundle json");
        let public_hex = trust.signing_public_hex().expect("public hex");
        let verifier =
            VerifierKey::ecdsa_p384(decode_hex(&public_hex).expect("hex")).expect("verifier key");
        verify_bundle(&bundle, &[verifier], 0).expect("pushed bundle verifies");
    }
    let status = peers.trust_push("wist-center");
    assert_eq!(status.supported, Some(true));
    assert_eq!(status.last_applied_revision, Some(1));
    assert!(status.last_error.is_none(), "{status:?}");

    // 无变化不重复推。
    wist_cred::trust_push::push_once(&pusher, &peers, &trust, None, wist_cred::trust::now_secs())
        .await;
    assert_eq!(mock.bodies.lock().unwrap().len(), 1);

    // revision 变化 → 重推。
    trust
        .create(
            AnchorInput {
                id: "center-ca-2".to_string(),
                kind: wist_auth::trust_bundle::AnchorKind::Ca,
                service: "wist-center".to_string(),
                hosts: vec![],
                pem: self_signed_ca_pem("Center CA 2"),
                enabled: true,
            },
            "admin",
        )
        .expect("create anchor 2");
    wist_cred::trust_push::push_once(&pusher, &peers, &trust, None, wist_cred::trust::now_secs())
        .await;
    {
        let bodies = mock.bodies.lock().unwrap();
        assert_eq!(bodies.len(), 2);
        assert_eq!(bodies[1]["revision"], 2);
        assert_eq!(bodies[1]["anchors"].as_array().expect("anchors").len(), 2);
    }
    assert_eq!(
        peers.trust_push("wist-center").last_applied_revision,
        Some(2)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn push_once_records_missing_signing_key_and_suppresses_404() {
    let dir = temp_dir("404");
    let (ca_cert, server_cert, server_key) = issue_server_material(&dir);
    let mock = spawn_mock_peer(&server_cert, &server_key, Mode::NotFound).await;
    let pusher = make_pusher(&server_cert, &server_key, &ca_cert);
    let peers = PeerRegistry::open(dir.join("peers.json")).expect("peers");
    add_peer(&peers, mock.port, "localhost");

    // 未配签名钥：记 last_error，不发请求。
    std::fs::create_dir_all(dir.join("unsigned")).expect("unsigned dir");
    let unsigned = make_trust_service(&dir.join("unsigned"), false);
    wist_cred::trust_push::push_once(
        &pusher,
        &peers,
        &unsigned,
        None,
        wist_cred::trust::now_secs(),
    )
    .await;
    assert!(
        mock.requests.lock().unwrap().is_empty(),
        "no request without a signing key"
    );
    let status = peers.trust_push("wist-center");
    assert!(
        status
            .last_error
            .as_deref()
            .is_some_and(|error| error.contains("signing key")),
        "{status:?}"
    );

    // 有签名钥 + 对端 404：记 supported=false 并在同一 endpoint 下抑制重试。
    let trust = make_trust_service(&dir, true);
    trust
        .create(
            AnchorInput {
                id: "center-ca".to_string(),
                kind: wist_auth::trust_bundle::AnchorKind::Ca,
                service: "wist-center".to_string(),
                hosts: vec![],
                pem: self_signed_ca_pem("Center CA"),
                enabled: true,
            },
            "admin",
        )
        .expect("create anchor");
    let now = wist_cred::trust::now_secs();
    wist_cred::trust_push::push_once(&pusher, &peers, &trust, None, now).await;
    assert_eq!(mock.requests.lock().unwrap().len(), 1);
    let status = peers.trust_push("wist-center");
    assert_eq!(status.supported, Some(false));
    assert!(status.unsupported_endpoint.is_some(), "{status:?}");
    let first_error = status.last_error.clone();

    // 同一 endpoint：不再尝试（即使过了 30s 重试窗口）。
    let later = now + 60;
    wist_cred::trust_push::push_once(&pusher, &peers, &trust, None, later).await;
    assert_eq!(mock.requests.lock().unwrap().len(), 1);
    assert_eq!(peers.trust_push("wist-center").last_error, first_error);

    // endpoint 变化：恢复尝试（新地址 TLS 不匹配，错误不再是 404）。
    peers
        .set_endpoint("wist-center", Some("https://127.0.0.1:1"))
        .expect("set endpoint");
    wist_cred::trust_push::push_once(&pusher, &peers, &trust, None, later + 60).await;
    let status = peers.trust_push("wist-center");
    assert!(
        status
            .last_error
            .as_deref()
            .is_some_and(|error| !error.contains("404")),
        "new endpoint must retry and report the new failure: {status:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
