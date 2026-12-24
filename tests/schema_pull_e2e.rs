//! 端到端（cred 侧）：真实 TLS mock peer 响应 `GET /api/v1/internal/secret-schema`。
//!
//! 覆盖：mTLS GET → 解析并保存定义表快照 → 不自动建集合/写空条目 → 状态与待填值统计。

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use wist_cred::peers::{NewPeer, PeerRegistry};
use wist_cred::push::Pusher;
use wist_cred::secrets::SecretStore;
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
    let dir = std::env::temp_dir().join(format!(
        "wist-cred-schema-pull-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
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
        CertificateAuthority::generate("Schema Pull Test CA").expect("generate CA");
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

fn allowed_schema_peers() -> Vec<String> {
    vec!["wist-center".to_string()]
}

#[tokio::test]
async fn schema_pull_stores_snapshot_without_creating_collections_or_items() {
    let dir = temp_dir("ok");
    let (ca_cert, server_cert, server_key) = issue_server_material(&dir);
    let body = serde_json::json!({
        "revision": "rev-1",
        "schema": {
            "version": 1,
            "generated_at": 123,
            "collections": [{
                "key": "gateway-maintenance",
                "display_name": "网关维护码",
                "items": ["gw-001", "gw-002"]
            }]
        }
    })
    .to_string();
    let mock = spawn_mock_peer(&server_cert, &server_key, "200 OK", body).await;
    let pusher = make_pusher(&server_cert, &server_key, &ca_cert);
    let peers = PeerRegistry::open(dir.join("peers.json")).expect("peers");
    add_peer(&peers, mock.port);
    let secrets = SecretStore::open(dir.join("secrets.json")).expect("secret store");

    let now = wist_cred::secrets::now_secs();
    wist_cred::schema_pull::pull_once(&pusher, &peers, &secrets, 300, &allowed_schema_peers(), now)
        .await;

    let schemas = secrets.list_schemas().expect("schemas");
    assert_eq!(schemas.len(), 1);
    assert_eq!(schemas[0].peer, "wist-center");
    assert_eq!(schemas[0].revision, "rev-1");
    assert_eq!(schemas[0].collections[0].items, vec!["gw-001", "gw-002"]);
    // 定义表只是期望状态：不自动建集合、不写空条目、不产生 outbox。
    assert!(secrets.list_collections().unwrap().is_empty());
    assert!(secrets.outbox().unwrap().is_empty());

    let status = peers.secret_schema_pull("wist-center");
    assert_eq!(status.supported, Some(true));
    assert_eq!(status.collections, 1);
    assert_eq!(status.last_applied_revision.as_deref(), Some("rev-1"));
    assert_eq!(status.last_trigger.as_deref(), Some("startup"));
    assert!(status.last_error.is_none());
    assert_eq!(mock.requests.lock().unwrap().len(), 1);
    assert!(mock.requests.lock().unwrap()[0].contains("GET /api/v1/internal/secret-schema"));

    // 周期未到：不重复请求。
    wist_cred::schema_pull::pull_once(
        &pusher,
        &peers,
        &secrets,
        300,
        &allowed_schema_peers(),
        now + 10,
    )
    .await;
    assert_eq!(mock.requests.lock().unwrap().len(), 1);

    // 手动触发：即使周期未到也会真拉；同一份内容幂等。
    let outcome = wist_cred::schema_pull::pull_peer(
        &pusher,
        &peers,
        &secrets,
        "wist-center",
        &allowed_schema_peers(),
        "manual",
    )
    .await
    .expect("manual pull");
    assert_eq!(mock.requests.lock().unwrap().len(), 2);
    assert!(!outcome.changed);
    assert_eq!(outcome.pending, 2);
    assert_eq!(
        peers
            .secret_schema_pull("wist-center")
            .last_trigger
            .as_deref(),
        Some("manual")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn schema_pull_rejects_invalid_schema_without_replacing_snapshot() {
    let dir = temp_dir("invalid");
    let (ca_cert, server_cert, server_key) = issue_server_material(&dir);
    let body = serde_json::json!({
        "revision": "rev-bad",
        "schema": {
            "version": 1,
            "generated_at": 123,
            "collections": [{
                "key": "gateway-maintenance",
                "display_name": "网关维护码",
                "items": ["bad key"]
            }]
        }
    })
    .to_string();
    let mock = spawn_mock_peer(&server_cert, &server_key, "200 OK", body).await;
    let pusher = make_pusher(&server_cert, &server_key, &ca_cert);
    let peers = PeerRegistry::open(dir.join("peers.json")).expect("peers");
    add_peer(&peers, mock.port);
    let secrets = SecretStore::open(dir.join("secrets.json")).expect("secret store");

    let error = wist_cred::schema_pull::pull_peer(
        &pusher,
        &peers,
        &secrets,
        "wist-center",
        &allowed_schema_peers(),
        "manual",
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error,
        wist_cred::schema_pull::PullError::InvalidResponse(_)
    ));
    assert!(secrets.list_schemas().unwrap().is_empty());
    let status = peers.secret_schema_pull("wist-center");
    assert_eq!(status.supported, Some(true));
    assert!(
        status
            .last_error
            .as_deref()
            .is_some_and(|text| text.contains("bad key")),
        "validation error should be surfaced: {:?}",
        status.last_error
    );
    assert!(status.next_retry_at.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn schema_pull_marks_404_unsupported_and_suppresses_retries() {
    let dir = temp_dir("404");
    let (ca_cert, server_cert, server_key) = issue_server_material(&dir);
    let mock = spawn_mock_peer(
        &server_cert,
        &server_key,
        "404 Not Found",
        serde_json::json!({"error": {"code": "not_found", "message": "no route"}}).to_string(),
    )
    .await;
    let pusher = make_pusher(&server_cert, &server_key, &ca_cert);
    let peers = PeerRegistry::open(dir.join("peers.json")).expect("peers");
    add_peer(&peers, mock.port);
    let secrets = SecretStore::open(dir.join("secrets.json")).expect("secret store");

    let now = wist_cred::secrets::now_secs();
    wist_cred::schema_pull::pull_once(&pusher, &peers, &secrets, 300, &allowed_schema_peers(), now)
        .await;
    let status = peers.secret_schema_pull("wist-center");
    assert_eq!(status.supported, Some(false));
    assert!(status.last_error.is_some());
    assert_eq!(mock.requests.lock().unwrap().len(), 1);

    // 后续自动扫描不再重试。
    wist_cred::schema_pull::pull_once(
        &pusher,
        &peers,
        &secrets,
        300,
        &allowed_schema_peers(),
        now + 3600,
    )
    .await;
    assert_eq!(mock.requests.lock().unwrap().len(), 1);

    // 手动触发仍会重试，并返回 Unsupported。
    let error = wist_cred::schema_pull::pull_peer(
        &pusher,
        &peers,
        &secrets,
        "wist-center",
        &allowed_schema_peers(),
        "manual",
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error,
        wist_cred::schema_pull::PullError::Unsupported(_)
    ));
    assert_eq!(mock.requests.lock().unwrap().len(), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn schema_pull_ignores_peers_not_allowed_to_declare_schema() {
    let dir = temp_dir("forbidden");
    let (ca_cert, server_cert, server_key) = issue_server_material(&dir);
    let body = serde_json::json!({
        "revision": "rev-evil",
        "schema": {
            "version": 1,
            "generated_at": 123,
            "collections": [{
                "key": "gateway-maintenance",
                "display_name": "网关维护码",
                "items": ["gw-evil"]
            }]
        }
    })
    .to_string();
    let mock = spawn_mock_peer(&server_cert, &server_key, "200 OK", body).await;
    let pusher = make_pusher(&server_cert, &server_key, &ca_cert);
    let peers = PeerRegistry::open(dir.join("peers.json")).expect("peers");
    add_peer(&peers, mock.port);
    let secrets = SecretStore::open(dir.join("secrets.json")).expect("secret store");

    let allowed = vec!["other-peer".to_string()];
    let now = wist_cred::secrets::now_secs();
    wist_cred::schema_pull::pull_once(&pusher, &peers, &secrets, 300, &allowed, now).await;
    // 自动扫描直接跳过非允许来源，不发请求也不落快照。
    assert_eq!(mock.requests.lock().unwrap().len(), 0);
    assert!(secrets.list_schemas().unwrap().is_empty());

    // 手动拉取也拒绝。
    let error = wist_cred::schema_pull::pull_peer(
        &pusher,
        &peers,
        &secrets,
        "wist-center",
        &allowed,
        "manual",
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error,
        wist_cred::schema_pull::PullError::Forbidden(_)
    ));
    assert_eq!(mock.requests.lock().unwrap().len(), 0);
    assert!(secrets.list_schemas().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}
