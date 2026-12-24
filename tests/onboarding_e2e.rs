//! 端到端：把签发出来的 `join.sh` **真的用 bash 跑一遍**。
//!
//! 为什么不用“渲染文本断言”：我们连撞过几个只有运行时才暴露的错 ——
//!   · `$CRED_FILE（`：bash 把全角括号当成变量名的一部分（unbound variable）；
//!   · 在部署栈里把身份材料落到 `./wist-cred/<peer>`（私钥出现在 `git status`）；
//!   · `--config` 指到目录 / 与材料不同目录。
//! 文本断言一个都抓不到。这里起一个真 cred（axum + 真实 CA），用 `curl` 取脚本、
//! 用 `bash` 执行，然后看磁盘上留下了什么。
//!
//! 运行时依赖：`bash` / `curl` / `openssl` —— 与脚本自身的硬前置一致。

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use wist_cred::api::{self, AppState};
use wist_cred::config::{
    AuthMode, Config, IssueConfig, OnboardingConfig, ServerConfig, StorageConfig, TrustConfig,
};
use wist_cred::onboarding::TicketStore;
use wist_cred::peers::{NewPeer, PeerRegistry};
use wist_cred::store::Store;
use wist_pki::CertificateAuthority;

const PAGE_PASSWORD: &str = "e2e-page-password";

struct Harness {
    addr: SocketAddr,
    dir: PathBuf,
    boarding: Arc<TicketStore>,
    /// 注册表句柄：用例要能改地址（例如撤销后再补上）。
    peers: Arc<PeerRegistry>,
}

fn unique_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("wist-cred-e2e-{tag}-{nanos}"));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

/// 起一个真 cred：真实 CA（测试里现场生成）、一个已登记的认证系统（**带收数地址**）。
async fn start(tag: &str) -> Harness {
    start_with(tag, true).await
}

/// 同 `start`，但可以决定这个认证系统**地址还在不在**。
///
/// 没地址 = 推不了也探不了；接入会被拒（券不烧），而不是“登记成功、永远收不到东西”。
async fn start_with(tag: &str, with_endpoint: bool) -> Harness {
    let dir = unique_dir(tag);

    // CA-S：签发 X 的服务器证书。同一张证书也当 CA-I 的信任锚下发（测试里够用）。
    let (authority, ca_cert_pem, ca_key_pem) =
        CertificateAuthority::generate("WistCred E2E CA").expect("generate CA");
    let ca_cert = dir.join("ca.crt");
    let ca_key = dir.join("ca.key");
    std::fs::write(&ca_cert, ca_cert_pem).expect("write ca cert");
    std::fs::write(&ca_key, ca_key_pem).expect("write ca key");

    let config = Config {
        server: ServerConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            mode: AuthMode::Token,
            admin_password_hash: wist_auth::sha256_hex(PAGE_PASSWORD),
            trusted_peers: vec!["127.0.0.1/32".to_string()],
            // 故意不配：走 Host 头推（curl 会带端口），顺便钉住这条路径。
            public_base_url: None,
        },
        storage: StorageConfig {
            path: dir.join("credentials.db"),
            secrets_path: dir.join("secrets.json"),
        },
        issue: IssueConfig {
            digest: "sha256".to_string(),
            max_ttl_seconds: 2_592_000,
            break_glass_max_ttl_seconds: 7_776_000,
            overlap_seconds: 300,
            // 不配签发钥：顺便覆盖“没公钥就不写 require_signature”的分支。
            signing_key: None,
            signing_dir: None,
            issuer_roots: Vec::new(),
            issuer_root_rotate_days: 0,
        },
        push: None,
        onboarding: OnboardingConfig {
            dir: None,
            peer_dirs: Vec::new(),
            store_path: dir.join("peers.json"),
            script_ttl_seconds: 900,
            ca_cert: Some(ca_cert.clone()),
            ca_key: Some(ca_key.clone()),
            client_ca: Some(ca_cert),
            peer_cert_ttl_seconds: 7_776_000,
            heartbeat_seconds: 0,
        },
        trust: TrustConfig {
            store_path: dir.join("trust-anchors.json"),
            expiry_warn_days: 30,
            include_issuer_keys_in_bundle: false,
            pull_interval_seconds: 300,
            signing_key: None,
        },
        secret_schema: wist_cred::config::SecretSchemaConfig {
            pull_interval_seconds: 300,
            allowed_peers: vec!["wist-center".to_string()],
        },
    };

    let peers = Arc::new(PeerRegistry::open(config.onboarding.store_path.clone()).expect("peers"));
    peers
        .create(
            NewPeer {
                name: "wist-center".to_string(),
                host: Some("center.internal".to_string()),
                endpoint: Some(
                    "https://center.internal:19443/api/v1/internal/credentials".to_string(),
                ),
                healthz: None,
                roles: vec!["admin".to_string(), "read".to_string()],
                install_dir: None,
                config_path: None,
                restart_cmd: None,
            },
            "e2e",
        )
        .expect("create peer");

    let boarding = Arc::new(TicketStore::new(config.onboarding.script_ttl_seconds));
    if !with_endpoint {
        // 地址是建的时候必填的；"没有地址"只能是一个**显式撤销**后的状态。
        peers.set_endpoint("wist-center", None).expect("clear");
    }
    // 配上 P-384 trust-bundle 签名钥，让 join.sh 能下发 trust-bundle-signing.pub。
    let (pkcs8, _public) = wist_auth::signing::generate_signing_key(
        wist_auth::signing::SignatureAlgorithm::EcdsaP384Sha384,
    )
    .expect("generate P-384 key");
    let trust_key_path = dir.join("trust-bundle.key");
    std::fs::write(&trust_key_path, pkcs8).expect("write trust key");
    let trust_key = wist_cred::trust::BundleSigningKey::load(&wist_cred::config::BundleKeyConfig {
        path: trust_key_path,
        alg: "ecdsa-p384-sha384".to_string(),
        kid: "trust-bundle-1".to_string(),
    })
    .expect("load trust key");
    let trust = Arc::new(
        wist_cred::trust::TrustService::open(config.trust.store_path.clone(), Some(trust_key), 30)
            .expect("open trust service"),
    );
    let state = AppState {
        config: Arc::new(config),
        store: Arc::new(Store::open(dir.join("credentials.db")).expect("store")),
        push: None,
        boarding: boarding.clone(),
        signer: Some(Arc::new(authority)),
        peers: peers.clone(),
        trust: Some(trust),
        issuer_keys: None,
        secrets: Arc::new(
            wist_cred::secrets::SecretStore::open(dir.join("secrets.json")).expect("secret store"),
        ),
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        // 必须带 connect info：处理函数要从 `ConnectInfo<SocketAddr>` 取对端 IP 做 peer 白名单。
        let service = api::router(state).into_make_service_with_connect_info::<SocketAddr>();
        let _ = axum::serve(listener, service).await;
    });

    Harness {
        addr,
        dir,
        boarding,
        peers,
    }
}

impl Harness {
    /// 真的走一遍 `curl … -o join.sh`：连路由一起测。
    fn fetch_script(&self, into: &Path) -> PathBuf {
        let (token, _ttl) = self.boarding.mint("wist-center");
        let url = format!("http://{}/enroll/{token}/join.sh", self.addr);
        let out = Command::new("curl")
            .args(["-fsSL", &url, "-o"])
            .arg(into)
            .output()
            .expect("run curl");
        assert!(
            out.status.success(),
            "取脚本失败：{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        into.to_path_buf()
    }

    /// 管理面请求：带页面口令，返回 (状态码, 响应体)。
    fn admin(&self, method: &str, path: &str) -> (u16, String) {
        let url = format!("http://{}{}", self.addr, path);
        let out = Command::new("curl")
            .args([
                "-sS",
                "-o",
                "-",
                "-w",
                "\n%{http_code}",
                "-X",
                method,
                "-H",
                &format!("authorization: Bearer {PAGE_PASSWORD}"),
                &url,
            ])
            .output()
            .expect("run curl");
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let (body, code) = text.rsplit_once('\n').expect("curl -w output");
        (code.trim().parse().expect("status code"), body.to_string())
    }

    fn run_script(cwd: &Path, script: &Path, args: &[&str]) -> Output {
        let mut command = Command::new("bash");
        command.arg(script).args(args).current_dir(cwd);
        // 固定成 UTF-8 locale：`$VAR（` 这类错**只在 UTTF-8 locale 下复现**
        // （bash 会把多字节字符当成变量名的一部分）。C locale 下测试会假绿。
        if let Some(locale) = utf8_locale() {
            command.env("LC_ALL", &locale).env("LANG", &locale);
        }
        command.output().expect("run join.sh")
    }
}

/// 删除：路由通、列表里没了、落盘里有墓碑（种子重启不复活）。
#[test]
fn delete_peer_removes_it_and_leaves_a_tombstone() {
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let harness = runtime.block_on(start("delete-peer"));

    let (status, list) = harness.admin("GET", "/api/v1/peers");
    assert_eq!(status, 200, "列表：{list}");
    assert!(list.contains("wist-center"), "删除前应该在：{list}");

    let (status, body) = harness.admin("DELETE", "/api/v1/peers/wist-center");
    assert_eq!(status, 200, "删除：{body}");
    assert!(body.contains("wist-center"), "响应里要有删掉的名字：{body}");

    let (status, list) = harness.admin("GET", "/api/v1/peers");
    assert_eq!(status, 200, "列表：{list}");
    assert!(!list.contains("wist-center"), "删除后不该再出现：{list}");

    // 再删一次：404（幂等不等于成功，页面据此报错）。
    let (status, body) = harness.admin("DELETE", "/api/v1/peers/wist-center");
    assert_eq!(status, 404, "重复删除：{body}");
    assert!(body.contains("unknown_peer"), "错误码：{body}");
}

/// 本机能用的 UTF-8 locale（优先 en_US，再 C）。
fn utf8_locale() -> Option<String> {
    let out = Command::new("locale").arg("-a").output().ok()?;
    let listing = String::from_utf8_lossy(&out.stdout);
    for want in ["en_US.UTF-8", "en_US.utf8", "C.UTF-8", "C.utf8"] {
        if listing.lines().any(|line| line.trim() == want) {
            return Some(want.to_string());
        }
    }
    None
}

fn stdout_of(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn happy_path_writes_materials_and_cred_toml() {
    let harness = start("happy").await;
    let script = harness.fetch_script(&harness.dir.join("join.sh"));
    let material_dir = harness.dir.join("identity/cred-client");

    let out = Harness::run_script(
        &harness.dir,
        &script,
        &["--dir", material_dir.to_str().unwrap()],
    );
    let text = stdout_of(&out);
    assert!(out.status.success(), "脚本应当成功：\n{text}");
    assert!(
        text.contains("▶ 完成"),
        "脚本没走到最后（中途退出了）：\n{text}"
    );

    for name in ["server.crt", "server.key", "client-ca.pem", "cred.toml"] {
        assert!(
            material_dir.join(name).is_file(),
            "{name} 没落盘；输出：\n{text}"
        );
    }
    let trust_pub = std::fs::read_to_string(material_dir.join("trust-bundle-signing.pub"))
        .expect("trust-bundle-signing.pub must be written by join.sh");
    assert!(
        trust_pub.starts_with("ecdsa-p384-sha384:"),
        "trust bundle public key must use the dual-format line: {trust_pub}"
    );

    let cred_toml = std::fs::read_to_string(material_dir.join("cred.toml")).expect("cred.toml");
    assert!(cred_toml.contains("[identity]"), "{cred_toml}");
    assert!(
        cred_toml.contains("cert      = \"server.crt\""),
        "{cred_toml}"
    );
    // 本测试没配签发钥 ⇒ 不能开验签（开了就会拿不存在的文件去验）。
    assert!(
        !cred_toml
            .lines()
            .any(|line| line == "require_signature = true"),
        "没下发公钥却开了验签：\n{cred_toml}"
    );
    assert!(
        cred_toml.contains("# require_signature = true"),
        "{cred_toml}"
    );
    // 上报了角色就写进文件。
    assert!(
        cred_toml.contains("roles = [\"admin\", \"read\"]"),
        "{cred_toml}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_without_cacert_or_insecure_is_refused_before_writing() {
    let harness = start("tls-mode").await;
    let script = harness.fetch_script(&harness.dir.join("join.sh"));
    // 把嵌入的登记地址改成 https（脚本只检查 TLS 模式，随即拒绝，不会发起请求）。
    let text = std::fs::read_to_string(&script).expect("read join.sh");
    assert!(text.contains("ENROLL_URL='http://"), "{text}");
    let patched = text.replace("ENROLL_URL='http://", "ENROLL_URL='https://");
    std::fs::write(&script, patched).expect("write patched join.sh");

    let material = harness.dir.join("tls-materials");
    let out = Harness::run_script(
        &harness.dir,
        &script,
        &["--dir", material.to_str().unwrap()],
    );
    let text = stdout_of(&out);
    assert!(
        !out.status.success(),
        "https 不带 TLS 参数必须拒绝：\n{text}"
    );
    assert!(
        text.contains("--insecure") && text.contains("--cacert"),
        "{text}"
    );
    assert!(!material.exists(), "拒绝时不该创建材料目录：\n{text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stack_root_refuses_outside_identity_and_keeps_the_ticket() {
    let harness = start("stack").await;
    let script = harness.fetch_script(&harness.dir.join("join.sh"));

    // 造一个“部署栈”的现场：栈根有 sys-prj.yml + identity/。
    let stack = harness.dir.join("stack");
    std::fs::create_dir_all(stack.join("identity")).expect("stack dirs");
    std::fs::write(stack.join("sys-prj.yml"), "system: {}\n").expect("sys-prj");

    let out = Harness::run_script(&stack, &script, &[]);
    let text = stdout_of(&out);
    assert!(!out.status.success(), "栈里不带 --dir 必须失败：\n{text}");
    assert!(text.contains("身份材料要落在 identity/ 下"), "{text}");
    // 管道进来的调用者没法“加个参数再跑”：报错必须自带完整命令，
    // 且重跑命令带上显式的 TLS 选择（不再静默 -k）。
    assert!(
        text.contains("curl -fsSLk '") && text.contains("| bash -s -- --insecure --dir"),
        "没给出可直接重跑的完整命令：\n{text}"
    );
    assert!(
        !stack.join("wist-cred").exists(),
        "失败时不该创建任何目录：\n{text}"
    );

    // 关键：券没被烧掉 —— 同一条命令加 --dir 还能跑通。
    let out = Harness::run_script(&stack, &script, &["--dir", "./identity/cred-client"]);
    let text = stdout_of(&out);
    assert!(out.status.success(), "补上 --dir 应当成功：\n{text}");
    assert!(text.contains("▶ 完成"), "没走到最后：\n{text}");
    assert!(
        stack.join("identity/cred-client/cred.toml").is_file(),
        "{text}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stack_with_one_identity_dir_suggests_the_dir_its_consumer_expects() {
    let harness = start("suggest").await;
    let script = harness.fetch_script(&harness.dir.join("join.sh"));

    // 栈里已经有一个服务身份目录（center-stack 的真实布局：identity/center）。
    let stack = harness.dir.join("stack-suggest");
    std::fs::create_dir_all(stack.join("identity/center")).expect("stack dirs");
    std::fs::write(stack.join("sys-prj.yml"), "system: {}\n").expect("sys-prj");

    let out = Harness::run_script(&stack, &script, &[]);
    let text = stdout_of(&out);
    assert!(!out.status.success(), "{text}");
    // 建议 = 唯一子目录 + /cred，而不是写死的 ./identity/<peer>。
    assert!(text.contains("--dir ./identity/center/cred"), "{text}");

    // 把建议原样拿来重跑：券还在，必须跑通，且材料落在消费方会看的位置。
    let out = Harness::run_script(&stack, &script, &["--dir", "./identity/center/cred"]);
    let text = stdout_of(&out);
    assert!(out.status.success(), "按建议重跑应当成功：\n{text}");
    assert!(
        stack.join("identity/center/cred/cred.toml").is_file(),
        "{text}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stored_material_dir_makes_the_bare_command_work_inside_a_stack() {
    // 用户视角的底线：页面给的那张券换来的 `join.sh` **原样粘过去就能跑**，不需要自己拼 --dir。
    //
    // 材料目录只在种子 / 栈声明时给（`/peers/{name}/setup` 接口 0.6.3 删除）：
    // 这里走部署栈的真实路径 —— `CRED_PEER_DIRS` 对应的 `seed_install_dirs`。
    let harness = start("stored-dir").await;
    harness
        .peers
        .seed_install_dirs(&[(
            "wist-center".to_string(),
            "./identity/center/cred".to_string(),
        )])
        .expect("seed peer dirs");

    let script = harness.fetch_script(&harness.dir.join("join-stored.sh"));
    let stack = harness.dir.join("stack-stored");
    std::fs::create_dir_all(stack.join("identity")).expect("stack dirs");
    std::fs::write(stack.join("sys-prj.yml"), "system: {}\n").expect("sys-prj");

    let out = Harness::run_script(&stack, &script, &[]);
    let text = stdout_of(&out);
    assert!(out.status.success(), "裸命令应当直接跑通：\n{text}");
    assert!(
        stack.join("identity/center/cred/cred.toml").is_file(),
        "材料应当落在声明的目录里：\n{text}"
    );
    assert!(
        !stack.join("wist-cred").exists(),
        "不该再回退到默认目录：\n{text}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn config_outside_the_material_dir_is_refused() {
    let harness = start("config").await;
    let script = harness.fetch_script(&harness.dir.join("join.sh"));

    let material = harness.dir.join("materials");
    let elsewhere = harness.dir.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).expect("elsewhere");

    let out = Harness::run_script(
        &harness.dir,
        &script,
        &[
            "--dir",
            material.to_str().unwrap(),
            "--config",
            elsewhere.join("cred.toml").to_str().unwrap(),
        ],
    );
    let text = stdout_of(&out);
    assert!(
        !out.status.success(),
        "跨目录写 cred.toml 必须失败：\n{text}"
    );
    assert!(text.contains("必须与材料同目录"), "{text}");
    assert!(
        !elsewhere.join("cred.toml").exists(),
        "失败时不该写任何文件"
    );
}

/// 「注册成功了，但什么都不动」—— 之前就是这样把错藏起来的。
///
/// 地址被撤销的系统：脚本跑得下去，但登记会被拒（`endpoint_required`），
/// 券不烧；把地址补回去后，同一张券能接着跑。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enrollment_is_refused_when_no_address_is_registered() {
    let harness = start_with("no-endpoint", false).await;
    let script = harness.fetch_script(&harness.dir.join("join.sh"));
    let material = harness.dir.join("materials");

    let out = Harness::run_script(
        &harness.dir,
        &script,
        &["--dir", material.to_str().unwrap()],
    );
    let text = stdout_of(&out);
    assert!(!out.status.success(), "没地址时必须拒：\n{text}");
    // 脚本把 cred 的拒绝翻成一句能处理的话（而不是只回显后端原文）。
    assert!(text.contains("收数地址"), "要明说缺什么：\n{text}");
    assert!(
        !material.join("cred.toml").exists(),
        "拒时必须不落材料：\n{text}"
    );

    // 管理员在控制台补上地址；同一张券后仍可用。
    harness
        .peers
        .set_endpoint(
            "wist-center",
            Some("https://center.internal:19443/api/v1/internal/credentials"),
        )
        .expect("set endpoint");
    let out = Harness::run_script(
        &harness.dir,
        &script,
        &["--dir", material.to_str().unwrap()],
    );
    let text = stdout_of(&out);
    assert!(out.status.success(), "补上地址后应当跑通：\n{text}");
    assert!(text.contains("▶ 完成"), "{text}");
}

/// 接入命令里**不能有任何收数地址**：地址是部署登记的事实，不是命令行参数。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_command_carries_no_address_and_keeps_the_registered_one() {
    let harness = start("no-address-in-command").await;
    let script = harness.fetch_script(&harness.dir.join("join.sh"));
    let material = harness.dir.join("materials");

    let text = std::fs::read_to_string(&script).expect("read join.sh");
    assert!(
        !text.contains("center.internal:19443"),
        "收数地址不该随命令下发：\n{text}"
    );
    assert!(!text.contains("--advertise"), "{text}");

    let out = Harness::run_script(
        &harness.dir,
        &script,
        &["--dir", material.to_str().unwrap()],
    );
    let text = stdout_of(&out);
    assert!(out.status.success(), "应当跑通：\n{text}");

    // 注册表里的地址一个字节没变（既没被清，也没被覆盖）。
    let stored = std::fs::read_to_string(harness.dir.join("peers.json")).expect("peers.json");
    assert!(
        stored.contains("https://center.internal:19443/api/v1/internal/credentials"),
        "登记不该改动已登记的地址：\n{stored}"
    );
}
