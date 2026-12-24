//! 分层配置：主配置 + `${VAR}` 展开（与 center / console 同口径，fail-closed）。
//!
//! 人机面（页面）的认证只有两种模式，**由服务自己验，永不信任请求头里的身份**：
//!
//! - `mode = "token"`（发布态）：页面输口令，请求带 `Authorization: Bearer <口令>`；
//!   配置里只放口令的 **sha256**（`server.admin_password = "${SEC_CRED_WEB_PASSWORD}"`，
//!   加载时算完就把明文丢掉），与 gateway / center 的管理面同一个形状。
//! - `mode = "oidc"`：留给用户中心 / 钉钉，**本期不实现** —— 显式写出来会直接拒绝启动。
//!
//! 历史上还有一个 `mode = "ingress"`（身份由内网反代注入 `x-wist-operator`），0.7.0 已删除：
//! 它把“谁在操作”变成一个**客户端可伪造的头**，安全性完全押在拓扑与反代剥头上；
//! 而要按人区分身份，正路是 OIDC，不是信任一个头。
//!
//! 几条**加载期就拒绝启动**的约束（设计文档 §3.4 的 S1）：
//!
//! - listener 不得绑 `0.0.0.0` / `[::]`——同一份代码绑到公网就是后门；
//! - `mode = "token"` 时 `admin_password` 不能为空，否则等于谁都能进页面签发凭据；
//! - `mode = "oidc"` 是留给用户中心 / 钉钉的位置，**本期不实现**：显式写出来会直接拒绝启动；
//! - 签发 CA 与推送信任锚必须是同一把 CA，否则会签出自己认不了的证书。
//!
//! 认证系统（验证方 X）**不在配置里**：它落在 `state/peers.json`，运行期可增删（见 `peers`）。

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use orion_sec::sec::NoSecConv;
use orion_sec::{SecFileFmt, load_sec_dict, load_secfile_by};
use orion_variate::vars::{EnvChecker, EnvDict, EnvEvaluable, ValueType};
use serde::Deserialize;
use wist_auth::signing::SignatureAlgorithm;

const SEC_FILE_ENV: &str = "WIST_CRED_SEC_FILE";
const CONFIG_ENV: &str = "WIST_CRED_CONFIG";

const SUPPORTED_DIGEST: &str = "sha256";

#[derive(Debug, Clone)]
pub struct Config {
    pub server: ServerConfig,
    pub storage: StorageConfig,
    pub issue: IssueConfig,
    /// `None` = 不推送（P2 人工分发）。
    pub push: Option<PushConfig>,
    pub onboarding: OnboardingConfig,
    pub trust: TrustConfig,
    pub secret_schema: SecretSchemaConfig,
}

#[derive(Debug, Clone)]
pub struct SecretSchemaConfig {
    /// 主动拉取订阅者集合定义表的周期（秒）；0 = 关闭自动拉取（仍可手动触发）。
    pub pull_interval_seconds: u64,
    /// 允许声明集合定义表的订阅者（默认仅主订阅者 `wist-center`）。
    /// 空列表 = 不接受任何定义表（失败关闭）。
    pub allowed_peers: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct TrustConfig {
    pub store_path: PathBuf,
    pub expiry_warn_days: u64,
    /// 长期方案开关：bundle 内嵌 root 签名的 `issuer_keys`（默认关，升级阶段再开）。
    pub include_issuer_keys_in_bundle: bool,
    /// 主动拉取认证系统信任锚的周期（秒）；0 = 关闭后台自动拉取（仍可手动触发）。
    pub pull_interval_seconds: u64,
    /// trust bundle 签名钥（P-384 起步；独立于 credential 签名钥）。
    pub signing_key: Option<BundleKeyConfig>,
}

#[derive(Debug, Clone)]
pub struct BundleKeyConfig {
    pub path: PathBuf,
    pub alg: String,
    pub kid: String,
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub listen_addr: String,
    pub mode: AuthMode,
    /// `mode = token` 时页面口令的 **sha256**（十六进制）。明文只在密钥文件里，加载后就丢。
    /// `mode = oidc` 时为空（身份改由 IdP 断言给出）。
    pub admin_password_hash: String,
    /// 允许到达人机面的对端（unix socket 路径 / CIDR / 回环）。可选（可用的第二道锁）。
    pub trusted_peers: Vec<String>,
    /// 对外基址（如 `https://cred.example.com:4444`，不带末尾 `/`）。
    ///
    /// 接入脚本里的“交 CSR”地址是**绝对地址**：机器拿到脚本时并不知道自己是从哪个入口取的，
    /// 只能由服务端拼。不配 = 用请求头推（`Host` + `X-Forwarded-Proto`）。
    /// **走反代时建议配**：nginx 默认的 `$host` 不带端口，会把 `:4444` 丢掉。
    pub public_base_url: Option<String>,
}

/// `token`：页面输口令，服务自己验（发布态）；
/// `oidc`：将来接用户中心 / 钉钉（本期不实现）。
///
/// 曾经还有一个 `ingress`（身份由反代注入头），0.7.0 删除：那等于信任一个客户端可伪造的头。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    Token,
    Oidc,
}

#[derive(Debug, Clone)]
pub struct StorageConfig {
    /// 自己的小表；**不复用 center 的 PG**（那个库在接入区）。
    pub path: PathBuf,
    /// 安全资源（集合 / 订阅者 / 密文信封）的落盘位置。
    pub secrets_path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct IssueConfig {
    pub digest: String,
    pub max_ttl_seconds: u64,
    pub break_glass_max_ttl_seconds: u64,
    pub overlap_seconds: u64,
    /// 授权记录的签发私钥（Ed25519，PKCS#8）。`None` = 不签名（下游开了
    /// `require_signature` 时会拒收，所以生产必须配）。
    pub signing_key: Option<SigningKey>,
    /// issuer keyset 目录（keyset 文件 + 动态生成的凭据钥）。`None` = keyset 未启用。
    pub signing_dir: Option<PathBuf>,
    /// keyset 签名用的 root 私钥（可多把，过渡期全部参与签名）。
    pub issuer_roots: Vec<IssuerRootConfig>,
    /// 自动 root 轮换周期（天）；0 = 关闭（仍可手动触发）。
    pub issuer_root_rotate_days: u64,
}

/// keyset 签名 root：`kid` 只用于签名消息的域分离（验证方按 pinned root 公钥验）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerRootConfig {
    pub path: PathBuf,
    pub alg: SignatureAlgorithm,
    pub kid: String,
}

/// 授权记录的**签发钥**。私钥只在内存里，`Debug` 永远不打印内容。
#[derive(Clone)]
pub struct SigningKey {
    alg: SignatureAlgorithm,
    kid: String,
    pkcs8: Vec<u8>,
    public: Vec<u8>,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("kid", &self.kid)
            .field("alg", &self.alg.as_str())
            .field("public_hex", &self.public_hex())
            .field("private", &"<redacted>")
            .finish()
    }
}

impl SigningKey {
    /// 读 PKCS#8 私钥（PEM 或 DER），自动识别 Ed25519 / ECDSA P-384，kid 固定 `legacy-1`。
    pub fn load(path: &std::path::Path) -> anyhow::Result<Self> {
        let der = read_private_key_der(path)?;
        if let Ok(key) =
            Self::from_pkcs8_with_alg(der.clone(), SignatureAlgorithm::Ed25519, "legacy-1")
        {
            return Ok(key);
        }
        Self::from_pkcs8_with_alg(der, SignatureAlgorithm::EcdsaP384Sha384, "legacy-1").map_err(
            |err| {
                anyhow::anyhow!(
                    "unsupported signing key algorithm (expected Ed25519 or ECDSA P-384): {err}"
                )
            },
        )
    }

    /// 读 PKCS#8 私钥（PEM 或 DER）并指定算法与 kid。
    pub fn load_with_alg(
        path: &std::path::Path,
        alg: SignatureAlgorithm,
        kid: &str,
    ) -> anyhow::Result<Self> {
        let der = read_private_key_der(path)?;
        Self::from_pkcs8_with_alg(der, alg, kid)
    }

    /// 从 PKCS#8 DER 构造（旧 API：Ed25519 `legacy-1`，也供测试用）。
    pub fn from_pkcs8(der: Vec<u8>) -> anyhow::Result<Self> {
        Self::from_pkcs8_with_alg(der, SignatureAlgorithm::Ed25519, "legacy-1")
    }

    pub fn from_pkcs8_with_alg(
        der: Vec<u8>,
        alg: SignatureAlgorithm,
        kid: &str,
    ) -> anyhow::Result<Self> {
        let public = wist_auth::signing::public_key_from_pkcs8_with_alg(alg, &der)
            .map_err(|err| anyhow::anyhow!("invalid signing key: {err}"))?;
        Ok(Self {
            alg,
            kid: kid.to_string(),
            pkcs8: der,
            public,
        })
    }

    pub fn alg(&self) -> SignatureAlgorithm {
        self.alg
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// 对一条授权记录签名（小写 hex）。
    pub fn sign(&self, entry: &wist_auth::credential::CredentialEntry) -> anyhow::Result<String> {
        wist_auth::signing::sign_entry(entry, self.alg, &self.pkcs8)
            .map_err(|err| anyhow::anyhow!(err))
    }

    /// 对任意规范字节签名（信封推送等新契约复用同一把签发钥）。
    pub fn sign_bytes(&self, message: &[u8]) -> anyhow::Result<String> {
        wist_auth::signing::sign_message(message, self.alg, &self.pkcs8)
            .map_err(|err| anyhow::anyhow!(err))
    }

    /// 裸公钥的 hex（Ed25519 32 字节；P-384 97 字节未压缩点）。
    pub fn public_hex(&self) -> String {
        wist_auth::signing::encode_hex(&self.public)
    }

    pub fn public_bytes(&self) -> &[u8] {
        &self.public
    }

    pub fn pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }

    /// 公钥行：Ed25519 保持旧裸 hex；其它算法带 `alg:` 前缀。
    pub fn public_line(&self) -> String {
        if self.alg == SignatureAlgorithm::Ed25519 {
            self.public_hex()
        } else {
            format!("{}:{}", self.alg.as_str(), self.public_hex())
        }
    }
}

fn read_private_key_der(path: &std::path::Path) -> anyhow::Result<Vec<u8>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = std::fs::metadata(path) {
            let mode = metadata.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                log::warn!(
                    "signing key {} is accessible by group/others (mode {mode:o}); chmod 600",
                    path.display()
                );
            }
        }
    }
    let raw =
        std::fs::read(path).with_context(|| format!("read signing key {}", path.display()))?;
    if raw.starts_with(b"-----BEGIN") {
        // 只做最小 PEM 包装剥离：私钥是单段 base64，无加密头。
        let text = String::from_utf8(raw)
            .with_context(|| format!("{} is not UTF-8 PEM", path.display()))?;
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
        base64_decode(&base64).with_context(|| format!("decode PEM body of {}", path.display()))
    } else {
        Ok(raw)
    }
}

/// 最小 base64 解码（只用在本文件的 PEM 读取上，避免多一个依赖）。
fn base64_decode(text: &str) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for ch in text.chars() {
        let value = match ch {
            'A'..='Z' => ch as u32 - 'A' as u32,
            'a'..='z' => ch as u32 - 'a' as u32 + 26,
            '0'..='9' => ch as u32 - '0' as u32 + 52,
            '+' => 62,
            '/' => 63,
            '=' | '\n' | '\r' | ' ' | '\t' => continue,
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

/// 推送：每个认证系统共用这一套身份与信任锚，只有 URL 不同。
#[derive(Debug, Clone)]
pub struct PushConfig {
    /// CA-I 签的客户端证书（证明"我是 cred"）。
    pub client_cert: PathBuf,
    pub client_key: PathBuf,
    /// CA-S 信任锚（校 X 的服务器证书）。
    pub ca: PathBuf,
    pub timeout_seconds: u64,
}

/// 接入：签发验证方服务器证书 + 一次性券。
#[derive(Debug, Clone)]
pub struct OnboardingConfig {
    /// 部署态种子目录（`scripts/gen-pki.sh` 的产物），首次启动导入一次。
    pub dir: Option<PathBuf>,
    /// 注册表落点（`state/peers.json`）。运行期可写。
    pub store_path: PathBuf,
    /// 一次性接入券的有效期。
    pub script_ttl_seconds: u64,
    /// 签 X 服务器证书的 CA（CA-S）。
    pub ca_cert: Option<PathBuf>,
    pub ca_key: Option<PathBuf>,
    /// 交给 X 的信任锚（CA-I 的**公开证书**），签 CSR 时一起下发。
    pub client_ca: Option<PathBuf>,
    /// 签给 X 的服务器证书有效期。
    pub peer_cert_ttl_seconds: u64,
    /// 心跳间隔；`0` = 关闭心跳（页面会一直显示"未知"）。
    pub heartbeat_seconds: u64,
    /// 部署栈声明的「认证系统 → 材料目录」。
    ///
    /// 为什么由栈声明而不是靠人填：接入脚本在**对方的栈**里跑，而落点取决于那个栈的
    /// 目录布局（如 `wist-center-stack` 是 `identity/center/cred`，不是 `identity/<peer>`）。
    /// 猜不出来，只能拦（护栏）—— 拦一次就烧一张券。让部署方在 `values` 里写一遍，
    /// 启动时填进注册表，页面生成的接入命令就自带 `--dir`。
    ///
    /// **只补空**：页面上已经存过的值优先（人可能更清楚）。
    pub peer_dirs: Vec<(String, String)>,
}

impl Config {
    pub fn load(path: Option<&Path>) -> anyhow::Result<Self> {
        let path = match path {
            Some(path) => path.to_path_buf(),
            None => match std::env::var_os(CONFIG_ENV).filter(|value| !value.is_empty()) {
                Some(value) => PathBuf::from(value),
                None => PathBuf::from("cred.toml"),
            },
        };
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("read config {}", path.display()))?;
        let raw: RawConfig =
            toml::from_str(&raw).with_context(|| format!("parse config {}", path.display()))?;
        let env = secret_dict()?;
        raw.resolve(&env)
    }
}

fn expand(env: &EnvDict, value: &str) -> anyhow::Result<String> {
    let expanded: String = value.to_string().env_eval(env);
    if expanded.needs_env_eval() {
        bail!(
            "unresolved environment variable(s) in {value:?}: {}",
            expanded.list_env_vars().join(", ")
        );
    }
    Ok(expanded)
}

fn secret_dict() -> anyhow::Result<EnvDict> {
    let mut dict = match std::env::var_os(SEC_FILE_ENV).filter(|path| !path.is_empty()) {
        Some(path) => load_sec_file(Path::new(&path))?,
        None => load_sec_dict().map_err(|err| anyhow::anyhow!("failed to load secrets: {err}"))?,
    };
    for (key, value) in std::env::vars() {
        dict.insert(key, ValueType::from(value.as_str()));
    }
    Ok(dict)
}

fn load_sec_file(path: &Path) -> anyhow::Result<EnvDict> {
    if !path.exists() {
        bail!(
            "secrets file not found: {} ({SEC_FILE_ENV})",
            path.display()
        );
    }
    let space = load_secfile_by(path.to_path_buf(), SecFileFmt::Yaml)
        .map_err(|err| anyhow::anyhow!("failed to load secrets {}: {err}", path.display()))?;
    let mut dict = EnvDict::new();
    for (key, value) in space.no_sec() {
        dict.insert(key, value);
    }
    Ok(dict)
}

/// listener 的 host 部分（去掉端口）。
fn listener_host(addr: &str) -> &str {
    match addr.rfind(':') {
        Some(idx) => &addr[..idx],
        None => addr,
    }
}

/// `0.0.0.0` / `::` / `*` —— 表示"任何对端都能来"。
fn is_unspecified_host(host: &str) -> bool {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if host == "*" {
        return true;
    }
    // 按 IP 解析而不是字面比对：`0:0:0:0:0:0:0:0` 也是“任何地址”。
    host.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_unspecified())
        .unwrap_or(false)
}

/// 比 PEM 内容时忽略行尾空白与末尾空行：同一张证书经常被不同工具写出不同的尾部。
fn normalize_pem(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    server: RawServer,
    #[serde(default)]
    storage: RawStorage,
    #[serde(default)]
    issue: RawIssue,
    #[serde(default)]
    push: Option<RawPush>,
    #[serde(default)]
    onboarding: RawOnboarding,
    #[serde(default)]
    trust: RawTrust,
    #[serde(default)]
    secret_schema: RawSecretSchema,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSecretSchema {
    #[serde(default = "default_secret_schema_pull_interval")]
    pull_interval_seconds: u64,
    #[serde(default = "default_secret_schema_allowed_peers")]
    allowed_peers: Vec<String>,
}

impl Default for RawSecretSchema {
    fn default() -> Self {
        Self {
            pull_interval_seconds: default_secret_schema_pull_interval(),
            allowed_peers: default_secret_schema_allowed_peers(),
        }
    }
}

fn default_secret_schema_pull_interval() -> u64 {
    300
}

fn default_secret_schema_allowed_peers() -> Vec<String> {
    vec!["wist-center".to_string()]
}

fn normalize_schema_peers(values: Vec<String>) -> Vec<String> {
    let mut peers: Vec<String> = values
        .into_iter()
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty())
        .collect();
    peers.sort();
    peers.dedup();
    peers
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTrust {
    #[serde(default = "default_trust_store_path")]
    store_path: PathBuf,
    #[serde(default = "default_expiry_warn_days")]
    expiry_warn_days: u64,
    #[serde(default)]
    include_issuer_keys_in_bundle: bool,
    #[serde(default = "default_trust_pull_interval")]
    pull_interval_seconds: u64,
}

impl Default for RawTrust {
    fn default() -> Self {
        Self {
            store_path: default_trust_store_path(),
            expiry_warn_days: default_expiry_warn_days(),
            include_issuer_keys_in_bundle: false,
            pull_interval_seconds: default_trust_pull_interval(),
        }
    }
}

fn default_trust_pull_interval() -> u64 {
    300
}

fn default_trust_store_path() -> PathBuf {
    PathBuf::from("state/trust-anchors.json")
}

fn default_expiry_warn_days() -> u64 {
    30
}

fn default_bundle_signing_alg() -> String {
    "ecdsa-p384-sha384".to_string()
}

fn default_bundle_signing_kid() -> String {
    "trust-bundle-1".to_string()
}

fn default_issuer_root_alg() -> String {
    "ecdsa-p384-sha384".to_string()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServer {
    #[serde(default = "default_listen")]
    listen_addr: String,
    #[serde(default = "default_mode")]
    mode: String,
    /// 0.7.0 删除了 `mode = "ingress"`，这个键也跟着没了。
    ///
    /// 留一个“墓碑字段”只为一件事：让带着它的老配置得到一句说得清的报错，
    /// 而不是 serde 的 `unknown field` —— 现场看到后者只会去翻配置格式，
    /// 想不到是模式被删了。
    #[serde(default)]
    ingress_header: Option<String>,
    /// `mode = token` 时的人人面口令。写 `${SEC_CRED_WEB_PASSWORD}`，真值只在密钥文件里。
    #[serde(default)]
    admin_password: Option<String>,
    #[serde(default)]
    trusted_peers: Vec<String>,
    /// 对外基址（`https://host[:port]`）。不配 = 用请求头推。
    #[serde(default)]
    public_base_url: Option<String>,
}

impl Default for RawServer {
    fn default() -> Self {
        Self {
            listen_addr: default_listen(),
            mode: default_mode(),
            ingress_header: None,
            admin_password: None,
            trusted_peers: Vec::new(),
            public_base_url: None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStorage {
    #[serde(default = "default_storage_path")]
    path: PathBuf,
    #[serde(default = "default_secrets_path")]
    secrets_path: PathBuf,
}

impl Default for RawStorage {
    fn default() -> Self {
        Self {
            path: default_storage_path(),
            secrets_path: default_secrets_path(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIssue {
    #[serde(default = "default_digest")]
    digest: String,
    #[serde(default = "default_max_ttl")]
    max_ttl_seconds: u64,
    #[serde(default = "default_break_glass_ttl")]
    break_glass_max_ttl_seconds: u64,
    #[serde(default = "default_overlap")]
    overlap_seconds: u64,
    /// 授权记录的签发私钥（Ed25519，PKCS#8 / PEM）。
    #[serde(default)]
    signing_key: Option<PathBuf>,
    /// issuer keyset 目录（keyset 文件 + 动态生成的凭据钥）。
    #[serde(default)]
    signing_dir: Option<PathBuf>,
    /// keyset 签名 root 私钥（PKCS#8 / PEM）；配了才启用 keyset 管理（首次 bootstrap）。
    #[serde(default)]
    issuer_root_key: Option<PathBuf>,
    #[serde(default = "default_issuer_root_alg")]
    issuer_root_alg: String,
    /// 自动 root 轮换周期（天）；0 = 关闭（仍可手动触发）。
    #[serde(default)]
    issuer_root_rotate_days: u64,
    /// trust bundle 签名钥（P-384 PKCS#8 / PEM）；未配 = 不能生成/下发 bundle。
    #[serde(default)]
    trust_bundle_signing_key: Option<PathBuf>,
    #[serde(default = "default_bundle_signing_alg")]
    trust_bundle_signing_alg: String,
    #[serde(default = "default_bundle_signing_kid")]
    trust_bundle_signing_kid: String,
}

impl Default for RawIssue {
    fn default() -> Self {
        Self {
            digest: default_digest(),
            max_ttl_seconds: default_max_ttl(),
            break_glass_max_ttl_seconds: default_break_glass_ttl(),
            overlap_seconds: default_overlap(),
            signing_key: None,
            signing_dir: None,
            issuer_root_key: None,
            issuer_root_alg: default_issuer_root_alg(),
            issuer_root_rotate_days: 0,
            trust_bundle_signing_key: None,
            trust_bundle_signing_alg: default_bundle_signing_alg(),
            trust_bundle_signing_kid: default_bundle_signing_kid(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPush {
    client_cert: PathBuf,
    client_key: PathBuf,
    ca: PathBuf,
    #[serde(default = "default_push_timeout")]
    timeout_seconds: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOnboarding {
    #[serde(default)]
    dir: Option<PathBuf>,
    #[serde(default = "default_peers_path")]
    store_path: PathBuf,
    #[serde(default = "default_script_ttl")]
    script_ttl_seconds: u64,
    #[serde(default)]
    ca_cert: Option<PathBuf>,
    #[serde(default)]
    ca_key: Option<PathBuf>,
    #[serde(default)]
    client_ca: Option<PathBuf>,
    #[serde(default = "default_peer_cert_ttl")]
    peer_cert_ttl_seconds: u64,
    #[serde(default = "default_heartbeat")]
    heartbeat_seconds: u64,
    /// `"wist-center=./identity/center/cred,wist-ingest=..."`（与 `CRED_PKI_PEERS` 同一种写法）。
    ///
    /// 用字符串而不是 TOML 数组：这个值由栈的模板变量直接展开（`CRED_PEER_DIRS`），
    /// 数组要把引号也塞进模板，模板引擎一转义就坏了。逗号分隔在两侧都稳。
    #[serde(default)]
    peer_dirs: String,
}

impl Default for RawOnboarding {
    fn default() -> Self {
        Self {
            dir: None,
            store_path: default_peers_path(),
            script_ttl_seconds: default_script_ttl(),
            ca_cert: None,
            ca_key: None,
            client_ca: None,
            peer_cert_ttl_seconds: default_peer_cert_ttl(),
            heartbeat_seconds: default_heartbeat(),
            peer_dirs: String::new(),
        }
    }
}

/// `"name=dir,name=dir"` → `[(name, dir)]`。在**加载期**就把格式错误爆出来：
/// 写成 `"wist-center"`（忘了 `=目录`）在启动后就只是一条“没生效的声明”，很难查。
fn parse_peer_dirs(raw: &str) -> anyhow::Result<Vec<(String, String)>> {
    let mut out: Vec<(String, String)> = Vec::new();
    for item in raw.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let Some((name, dir)) = item.split_once('=') else {
            bail!("onboarding.peer_dirs entry {item:?} must look like \"<auth system>=<dir>\"");
        };
        let name = name.trim();
        let dir = dir.trim();
        if name.is_empty() || dir.is_empty() {
            bail!("onboarding.peer_dirs entry {item:?} must have both a name and a dir");
        }
        if dir.chars().any(char::is_control) {
            bail!("onboarding.peer_dirs entry {item:?} must not contain control characters");
        }
        if out.iter().any(|(existing, _)| existing == name) {
            bail!("onboarding.peer_dirs lists {name:?} twice");
        }
        out.push((name.to_string(), dir.to_string()));
    }
    Ok(out)
}

fn default_listen() -> String {
    "127.0.0.1:8443".to_string()
}

fn default_mode() -> String {
    // 默认 token：它需要 `admin_password`，缺了就拒启。默认成“不需要任何身份”的模式
    // 是 fail-open，宁可起不来。
    "token".to_string()
}

fn default_storage_path() -> PathBuf {
    PathBuf::from("state/credentials.db")
}

fn default_secrets_path() -> PathBuf {
    PathBuf::from("state/secrets.json")
}

fn default_peers_path() -> PathBuf {
    PathBuf::from("state/peers.json")
}

fn default_digest() -> String {
    SUPPORTED_DIGEST.to_string()
}

fn default_max_ttl() -> u64 {
    30 * 24 * 60 * 60
}

fn default_break_glass_ttl() -> u64 {
    90 * 24 * 60 * 60
}

fn default_overlap() -> u64 {
    300
}

fn default_script_ttl() -> u64 {
    15 * 60
}

fn default_peer_cert_ttl() -> u64 {
    90 * 24 * 60 * 60
}

fn default_heartbeat() -> u64 {
    30
}

fn default_push_timeout() -> u64 {
    10
}

impl RawConfig {
    fn resolve(self, env: &EnvDict) -> anyhow::Result<Config> {
        let mode = match self.server.mode.trim() {
            "token" => AuthMode::Token,
            // 位置留在这里，但本期不做：写出来就拒绝启动，避免静默退化成"不校验"。
            "oidc" => bail!("server.mode = \"oidc\" is not implemented yet"),
            // 0.7.0 删除了这个模式。给出明确出路，而不是一句“取值不对”。
            "ingress" => bail!(
                "server.mode = \"ingress\" was removed in 0.7.0: cred no longer trusts an identity \
                 header; use mode = \"token\" (or wait for mode = \"oidc\")"
            ),
            other => bail!("server.mode must be token|oidc, got {other:?}"),
        };

        if self.server.ingress_header.is_some() {
            bail!(
                "server.ingress_header was removed in 0.7.0 together with mode = \"ingress\"; \
                 delete the key (identity comes from the page password / OIDC only)"
            );
        }

        let listen_addr = expand(env, &self.server.listen_addr)?;
        if listen_addr.trim().is_empty() {
            bail!("server.listen_addr must not be empty");
        }

        // S1：绑 unspecified 地址的 listener 就是一个“谁都能来”的后门。
        if is_unspecified_host(listener_host(&listen_addr)) {
            bail!(
                "S1: server.listen_addr must not bind an unspecified address ({listen_addr}); \
                 bind the private address of the proxy instead"
            );
        }

        // 页面口令：配置里只有 sha256（跟 gateway / center 的管理面同一个形状）。
        // 明文从 `${SEC_CRED_WEB_PASSWORD}` 来（密钥文件），算完就丢。
        if mode != AuthMode::Token && self.server.admin_password.is_some() {
            // 写了但不生效 —— 与“写错了键”一样危险：现场会以为它已经生效。
            bail!("server.admin_password only applies to mode = token (current mode: {mode:?})");
        }
        let admin_password_hash = if mode == AuthMode::Token {
            let raw = self.server.admin_password.as_deref().unwrap_or("").trim();
            if raw.is_empty() {
                bail!(
                    "server.admin_password must be set when mode = token \
                     (write `${{SEC_CRED_WEB_PASSWORD}}` here, never the literal)"
                );
            }
            let password = expand(env, raw)?;
            if password.trim().is_empty() {
                bail!("server.admin_password resolved to an empty value");
            }
            // 两端空白会被裁掉（`wist_auth::bearer_token` 与页面输入都 trim）。
            // 接受它等于接受一个“看着多一个空格、实际不生效”的口令 —— 直接拒掉。
            if password != password.trim() {
                bail!(
                    "server.admin_password has leading/trailing whitespace; \
                     it is trimmed on both ends, so a password with spaces can never match"
                );
            }
            wist_auth::sha256_hex(&password)
        } else {
            String::new()
        };

        // 两条路都要把写错的规则打回去：否则错一个 CIDR 就是“所有人 401”，
        // 而且每个请求都会刷一条 warn。（token 模式下 trusted_peers 可为空 = 不做第二道锁。）
        if !self.server.trusted_peers.is_empty() {
            for rule in &self.server.trusted_peers {
                let rule = rule.trim();
                if rule.is_empty() {
                    bail!("server.trusted_peers must not contain empty entries");
                }
                if !crate::api::trusted_peer_rule_is_valid(rule) {
                    bail!(
                        "server.trusted_peers entry {rule:?} is not an IP, a CIDR, or unix:<path>"
                    );
                }
            }
        }

        let storage_path = expand(env, &self.storage.path.to_string_lossy())?;
        if storage_path.trim().is_empty() {
            bail!("storage.path must not be empty");
        }
        let secrets_path = expand(env, &self.storage.secrets_path.to_string_lossy())?;
        if secrets_path.trim().is_empty() {
            bail!("storage.secrets_path must not be empty");
        }

        let digest = expand(env, &self.issue.digest)?;
        if digest != SUPPORTED_DIGEST {
            bail!("issue.digest must be {SUPPORTED_DIGEST}, got {digest:?}");
        }
        if self.issue.max_ttl_seconds == 0 {
            bail!("issue.max_ttl_seconds must be > 0");
        }
        if self.issue.break_glass_max_ttl_seconds < self.issue.max_ttl_seconds {
            bail!("issue.break_glass_max_ttl_seconds must be >= issue.max_ttl_seconds");
        }

        let path_of = |value: &PathBuf| -> anyhow::Result<PathBuf> {
            Ok(PathBuf::from(expand(env, &value.to_string_lossy())?))
        };

        let signing_key = match self.issue.signing_key.as_ref() {
            Some(path) => Some(SigningKey::load(&path_of(path)?)?),
            None => None,
        };
        let signing_dir = match self.issue.signing_dir.as_ref() {
            Some(path) => {
                let expanded = expand(env, &path.to_string_lossy())?;
                if expanded.trim().is_empty() {
                    None
                } else {
                    Some(PathBuf::from(expanded))
                }
            }
            None => None,
        };
        let issuer_root_key = match self.issue.issuer_root_key.as_ref() {
            Some(path) => Some(path_of(path)?),
            None => None,
        };
        let issuer_root_alg_text = expand(env, &self.issue.issuer_root_alg)?;
        let issuer_root_alg = SignatureAlgorithm::parse(&issuer_root_alg_text)
            .map_err(|err| anyhow::anyhow!("issue.issuer_root_alg: {err}"))?;
        let issuer_roots: Vec<IssuerRootConfig> = issuer_root_key
            .into_iter()
            .map(|path| IssuerRootConfig {
                path,
                alg: issuer_root_alg,
                kid: "root-1".to_string(),
            })
            .collect();
        if !issuer_roots.is_empty() && signing_dir.is_none() {
            bail!("issue.issuer_root_key requires issue.signing_dir (keyset directory)");
        }
        let trust_store = expand(env, &self.trust.store_path.to_string_lossy())?;
        if trust_store.trim().is_empty() {
            bail!("trust.store_path must not be empty");
        }
        let bundle_alg = expand(env, &self.issue.trust_bundle_signing_alg)?;
        wist_auth::signing::SignatureAlgorithm::parse(&bundle_alg)
            .map_err(|err| anyhow::anyhow!("issue.trust_bundle_signing_alg: {err}"))?;
        let bundle_kid = expand(env, &self.issue.trust_bundle_signing_kid)?;
        if bundle_kid.trim().is_empty() {
            bail!("issue.trust_bundle_signing_kid must not be empty");
        }
        let bundle_signing = match self.issue.trust_bundle_signing_key.as_ref() {
            Some(path) => Some(BundleKeyConfig {
                path: path_of(path)?,
                alg: bundle_alg,
                kid: bundle_kid,
            }),
            None => None,
        };

        let push = match self.push {
            Some(raw) => {
                if raw.timeout_seconds == 0 {
                    bail!("push.timeout_seconds must be > 0");
                }
                Some(PushConfig {
                    client_cert: path_of(&raw.client_cert)?,
                    client_key: path_of(&raw.client_key)?,
                    ca: path_of(&raw.ca)?,
                    timeout_seconds: raw.timeout_seconds,
                })
            }
            None => None,
        };

        if self.onboarding.script_ttl_seconds == 0 {
            bail!("onboarding.script_ttl_seconds must be > 0");
        }
        // 上限压到 1 小时：一次性凭据不该有长窗口。
        if self.onboarding.script_ttl_seconds > 3600 {
            bail!("onboarding.script_ttl_seconds must be <= 3600");
        }
        if self.onboarding.peer_cert_ttl_seconds == 0 {
            bail!("onboarding.peer_cert_ttl_seconds must be > 0");
        }
        let onboard_ca = match (&self.onboarding.ca_cert, &self.onboarding.ca_key) {
            (Some(cert), Some(key)) => Some((path_of(cert)?, path_of(key)?)),
            (None, None) => None,
            _ => bail!("onboarding.ca_cert and onboarding.ca_key must be set together"),
        };

        let store_path = expand(env, &self.onboarding.store_path.to_string_lossy())?;
        if store_path.trim().is_empty() {
            bail!("onboarding.store_path must not be empty");
        }

        // 对外基址：拼接入脚本里的绝对地址用。末尾 `/` 去掉，否则会拼出 `//enroll/...`；
        // 必须是绝对 http(s) —— 相对值拼出来的脚本只能在那台机器上碰巧能用。
        let public_base_url = match self.server.public_base_url.as_deref() {
            Some(raw) => {
                let trimmed = raw.trim().trim_end_matches('/');
                if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
                    bail!("server.public_base_url must be an absolute http(s) URL");
                }
                Some(trimmed.to_string())
            }
            None => None,
        };
        let onboarding_dir = match &self.onboarding.dir {
            Some(path) => Some(path_of(path)?),
            None => None,
        };
        let peer_dirs = parse_peer_dirs(&self.onboarding.peer_dirs)?;
        let client_ca = match &self.onboarding.client_ca {
            Some(path) => Some(path_of(path)?),
            None => None,
        };

        // 签证书用的 CA 必须就是推数时验证对方的那把 —— 否则会签出自己认不了的证书。
        if let (Some((cert_path, _)), Some(push)) = (&onboard_ca, &push) {
            let signing = std::fs::read_to_string(cert_path)
                .with_context(|| format!("read onboarding.ca_cert {}", cert_path.display()))?;
            let anchoring = std::fs::read_to_string(&push.ca)
                .with_context(|| format!("read push.ca {}", push.ca.display()))?;
            if normalize_pem(&signing) != normalize_pem(&anchoring) {
                bail!(
                    "onboarding.ca_cert and push.ca are different CAs; \
                     certificates signed by one cannot be verified with the other"
                );
            }
        }

        Ok(Config {
            server: ServerConfig {
                listen_addr,
                mode,
                admin_password_hash,
                trusted_peers: self.server.trusted_peers,
                public_base_url,
            },
            storage: StorageConfig {
                path: PathBuf::from(storage_path),
                secrets_path: PathBuf::from(secrets_path),
            },
            issue: IssueConfig {
                digest,
                max_ttl_seconds: self.issue.max_ttl_seconds,
                break_glass_max_ttl_seconds: self.issue.break_glass_max_ttl_seconds,
                overlap_seconds: self.issue.overlap_seconds,
                signing_key,
                signing_dir,
                issuer_roots,
                issuer_root_rotate_days: self.issue.issuer_root_rotate_days,
            },
            push,
            onboarding: OnboardingConfig {
                dir: onboarding_dir,
                store_path: PathBuf::from(store_path),
                script_ttl_seconds: self.onboarding.script_ttl_seconds,
                ca_cert: onboard_ca.as_ref().map(|(cert, _)| cert.clone()),
                ca_key: onboard_ca.map(|(_, key)| key),
                client_ca,
                peer_cert_ttl_seconds: self.onboarding.peer_cert_ttl_seconds,
                heartbeat_seconds: self.onboarding.heartbeat_seconds,
                peer_dirs,
            },
            trust: TrustConfig {
                store_path: PathBuf::from(trust_store),
                expiry_warn_days: self.trust.expiry_warn_days,
                include_issuer_keys_in_bundle: self.trust.include_issuer_keys_in_bundle,
                pull_interval_seconds: self.trust.pull_interval_seconds,
                signing_key: bundle_signing,
            },
            secret_schema: SecretSchemaConfig {
                pull_interval_seconds: self.secret_schema.pull_interval_seconds,
                allowed_peers: normalize_schema_peers(self.secret_schema.allowed_peers),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> anyhow::Result<Config> {
        let raw: RawConfig = toml::from_str(text).expect("raw config");
        raw.resolve(&EnvDict::new())
    }

    /// 带环境（密钥文件 / env）的解析：`mode = token` 的口令就是从这里来的。
    fn parse_with_env(text: &str, env: &[(&str, &str)]) -> anyhow::Result<Config> {
        let raw: RawConfig = toml::from_str(text).expect("raw config");
        let mut dict = EnvDict::new();
        for (key, value) in env {
            dict.insert((*key).to_string(), ValueType::from(*value));
        }
        raw.resolve(&dict)
    }

    const MINIMAL: &str = r#"
        [server]
        listen_addr = "10.0.20.11:8443"
        mode = "token"
        admin_password = "0123456789abcdef01234567"
        trusted_peers = ["10.0.20.10/32"]
    "#;

    #[test]
    fn accepts_private_listener() {
        let config = parse(MINIMAL).expect("valid config");
        assert_eq!(config.server.mode, AuthMode::Token);
        assert_eq!(config.issue.digest, "sha256");
        assert_eq!(config.issue.max_ttl_seconds, 30 * 24 * 60 * 60);
        assert!(config.push.is_none());
        assert_eq!(config.onboarding.heartbeat_seconds, 30);
        assert_eq!(config.trust.pull_interval_seconds, 300);
        assert_eq!(config.onboarding.script_ttl_seconds, 900);
    }

    #[test]
    fn secret_schema_sources_default_to_primary_subscriber_and_can_be_narrowed() {
        let config = parse(MINIMAL).expect("valid config");
        assert_eq!(config.secret_schema.allowed_peers, vec!["wist-center"]);
        let custom = parse(&format!(
            "{MINIMAL}\n[secret_schema]\nallowed_peers = [\" other \", \"wist-center\", \"\"]\n"
        ))
        .expect("custom config");
        assert_eq!(
            custom.secret_schema.allowed_peers,
            vec!["other", "wist-center"]
        );
        let empty = parse(&format!("{MINIMAL}\n[secret_schema]\nallowed_peers = []\n"))
            .expect("empty config");
        assert!(empty.secret_schema.allowed_peers.is_empty());
    }

    #[test]
    fn accepts_a_loopback_listener_because_it_is_not_unspecified() {
        let text = "[server]\nlisten_addr = \"[::1]:8443\"\nmode = \"token\"\nadmin_password = \"x\"\ntrusted_peers = [\"127.0.0.1/32\"]\n";
        assert!(parse(text).is_ok(), "loopback must be allowed");
    }

    #[test]
    fn rejects_trusted_peers_entries_that_would_never_match() {
        // 写错一个 CIDR 的结果是“所有人 401”，且每个请求刷一条 warn —— 加载期就拦。
        for rule in ["10.0.0.0/33", "not-an-ip", "", "10.0.0.0/"] {
            let text = format!(
                "[server]\nlisten_addr = \"10.0.20.11:8443\"\nmode = \"token\"\nadmin_password = \"x\"\ntrusted_peers = [\"{rule}\"]\n"
            );
            let err = parse(&text).expect_err("must reject {rule:?}");
            assert!(
                err.to_string().contains("trusted_peers"),
                "unexpected error for {rule:?}: {err}"
            );
        }
    }

    const TOKEN_MINIMAL: &str = r#"
        [server]
        listen_addr = "10.0.20.11:8443"
        mode = "token"
        admin_password = "${SEC_CRED_WEB_PASSWORD}"
    "#;

    #[test]
    fn token_mode_loads_the_password_from_the_secret_file() {
        let password = "0123456789abcdef01234567";
        let config = parse_with_env(TOKEN_MINIMAL, &[("SEC_CRED_WEB_PASSWORD", password)])
            .expect("valid token config");
        assert_eq!(config.server.mode, AuthMode::Token);
        // 配置里只留 sha256：明文算完就丢（结构体里根本没有存明文的字段）。
        assert_eq!(
            config.server.admin_password_hash,
            wist_auth::sha256_hex(password)
        );
        assert_ne!(config.server.admin_password_hash, password);
        // token 模式下 trusted_peers 可为空（要第二道锁时再写）。
        assert!(config.server.trusted_peers.is_empty());
    }

    #[test]
    fn token_mode_without_a_usable_password_fails_closed() {
        for text in [
            "[server]\nlisten_addr = \"10.0.20.11:8443\"\nmode = \"token\"\n",
            "[server]\nlisten_addr = \"10.0.20.11:8443\"\nmode = \"token\"\nadmin_password = \"\"\n",
        ] {
            let err = parse(text).expect_err("token mode needs a password");
            assert!(
                err.to_string().contains("admin_password"),
                "unexpected error: {err}"
            );
        }

        // 密钥文件里没这个键（展开失败）：必须当场报错，不能静默成空口令。
        let err = parse("[server]\nlisten_addr = \"10.0.20.11:8443\"\nmode = \"token\"\nadmin_password = \"${SEC_MISSING}\"\n")
            .expect_err("unresolved secret must fail");
        assert!(
            err.to_string().contains("SEC_MISSING"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn token_mode_still_refuses_to_bind_an_unspecified_address() {
        let text =
            "[server]\nlisten_addr = \"0.0.0.0:8443\"\nmode = \"token\"\nadmin_password = \"x\"\n";
        let err = parse(text).expect_err("S1 must reject");
        assert!(err.to_string().contains("S1"), "unexpected error: {err}");
    }

    #[test]
    fn token_mode_rejects_a_password_with_padding() {
        // 两端空白在 `bearer_token` 与页面输入里都会被裁掉：接受它 = 接受一个
        // “看着多一个空格、实际永远对不上”的口令。这里走密钥文件那条路（真实现场就是这么写的）——
        // 写在配置里的字面值本身就会被 trim，真正带空白的是密钥值。
        let text = "[server]\nlisten_addr = \"10.0.20.11:8443\"\nmode = \"token\"\nadmin_password = \"${PW}\"\n";
        let err =
            parse_with_env(text, &[("PW", " abc ")]).expect_err("padded secret must be rejected");
        assert!(
            err.to_string().contains("whitespace"),
            "unexpected error: {err}"
        );

        // 不带空白的密钥值照常可用（对照组，避免上面是因为别的原因才失败）。
        assert!(parse_with_env(text, &[("PW", "abc")]).is_ok());
    }

    #[test]
    fn token_mode_still_validates_trusted_peers() {
        let text = "[server]\nlisten_addr = \"10.0.20.11:8443\"\nmode = \"token\"\nadmin_password = \"x\"\ntrusted_peers = [\"not-an-ip\"]\n";
        let err = parse(text).expect_err("bogus CIDR must be rejected in token mode too");
        assert!(
            err.to_string().contains("trusted_peers"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn allows_unix_entries_beside_ip_entries() {
        let text = "[server]\nlisten_addr = \"10.0.20.11:8443\"\nmode = \"token\"\nadmin_password = \"x\"\ntrusted_peers = [\"10.0.20.10/32\", \"unix:/run/wist/cred.sock\"]\n";
        let config = parse(text).expect("unix entries are allowed in the list");
        assert_eq!(config.server.trusted_peers.len(), 2);
    }

    #[test]
    fn rejects_unspecified_listener() {
        for addr in [
            "0.0.0.0:8443",
            "[::]:8443",
            "*:8443",
            // IPv6 的长写：字面比对会漏掉它，按 IP 解析才拦得住。
            "[0:0:0:0:0:0:0:0]:8443",
            "[::0]:8443",
        ] {
            let text = format!(
                "[server]\nlisten_addr = \"{addr}\"\nmode = \"token\"\nadmin_password = \"x\"\ntrusted_peers = [\"10.0.0.1/32\"]\n"
            );
            let err = parse(&text).expect_err("S1 must reject");
            assert!(err.to_string().contains("S1"), "unexpected error: {err}");
        }
    }

    #[test]
    fn removed_ingress_mode_fails_closed_with_an_explanation() {
        // 老配置/老文档里会出现它：报“取值不对”等于让人去猜，直接说出它被删了以及该怎么办。
        let text = "[server]\nlisten_addr = \"10.0.20.11:8443\"\nmode = \"ingress\"\ntrusted_peers = [\"10.0.0.1/32\"]\n";
        let err = parse(text).expect_err("ingress must not start");
        assert!(
            err.to_string().contains("was removed in 0.7.0"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn a_leftover_ingress_header_gets_a_real_explanation() {
        // 只删了 mode、留着 ingress_header 的配置（手写的、或从旧示例拷的）也要说清，
        // 而不是甩一句 serde 的 unknown field。
        let text = "[server]\nlisten_addr = \"10.0.20.11:8443\"\nmode = \"token\"\nadmin_password = \"x\"\ningress_header = \"x-wist-operator\"\n";
        let err = parse(text).expect_err("stale key must be rejected");
        assert!(
            err.to_string()
                .contains("ingress_header was removed in 0.7.0"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn public_base_url_must_be_absolute_and_keeps_its_port() {
        // 接入脚本里的“交 CSR”地址是服务端拼的绝对地址；相对值拼出来只会在
        // 那台机器上碰巧能用。端口必须原样保留 —— 反代默认的 `$host` 就是把它弄丢的那个。
        let ok = "[server]\nlisten_addr = \"10.0.20.11:8443\"\nmode = \"token\"\nadmin_password = \"x\"\npublic_base_url = \"  https://cred.example.com:4444/  \"\n";
        let config = parse(ok).expect("absolute URL is accepted");
        assert_eq!(
            config.server.public_base_url.as_deref(),
            Some("https://cred.example.com:4444"),
            "两端空白与末尾的 `/` 都要去掉，否则会拼出 `//enroll/...`"
        );

        // http 也允许（入口没终止 TLS 的现场）；默认端口的写法不强迫。
        let plain_http = "[server]\nlisten_addr = \"10.0.20.11:8443\"\nmode = \"token\"\nadmin_password = \"x\"\npublic_base_url = \"http://10.0.20.10\"\n";
        assert_eq!(
            parse(plain_http)
                .expect("http is accepted")
                .server
                .public_base_url
                .as_deref(),
            Some("http://10.0.20.10")
        );

        // 不给就不拼（回落到请求头）。
        let absent = "[server]\nlisten_addr = \"10.0.20.11:8443\"\nmode = \"token\"\nadmin_password = \"x\"\n";
        assert_eq!(
            parse(absent)
                .expect("absent is fine")
                .server
                .public_base_url,
            None
        );

        for bad in ["cred.example.com:4444", "ftp://cred.example.com", "", "   "] {
            let text = format!(
                "[server]\nlisten_addr = \"10.0.20.11:8443\"\nmode = \"token\"\nadmin_password = \"x\"\npublic_base_url = {bad:?}\n"
            );
            let err = parse(&text).expect_err("non-absolute base must be rejected");
            assert!(
                err.to_string().contains("public_base_url"),
                "base={bad:?} 的错误信息应指向这个键，got: {err}"
            );
        }
    }

    #[test]
    fn rejects_oidc_until_implemented() {
        let text = "[server]\nlisten_addr = \"10.0.20.11:8443\"\nmode = \"oidc\"\n";
        let err = parse(text).expect_err("oidc must fail closed");
        assert!(
            err.to_string().contains("not implemented"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn peer_dirs_are_parsed_into_pairs() {
        let text = format!(
            "{MINIMAL}\n[onboarding]\npeer_dirs = \"wist-center=./identity/center/cred, wist-ingest = ./identity/ingest/cred \"\n"
        );
        let config = parse(&text).expect("parse");
        assert_eq!(
            config.onboarding.peer_dirs,
            vec![
                (
                    "wist-center".to_string(),
                    "./identity/center/cred".to_string()
                ),
                (
                    "wist-ingest".to_string(),
                    "./identity/ingest/cred".to_string()
                ),
            ]
        );
    }

    #[test]
    fn a_malformed_peer_dir_fails_at_load_time() {
        // 写成“忘了 =目录”在启动后只是一条没生效的声明，很难查 —— 必须在加载期就爆。
        for bad in ["wist-center", "wist-center=", "=./identity/center/cred"] {
            let text = format!("{MINIMAL}\n[onboarding]\npeer_dirs = \"{bad}\"\n");
            let err = parse(&text).expect_err(bad);
            assert!(
                err.to_string().contains("peer_dirs"),
                "{bad}: unexpected error: {err}"
            );
        }
    }

    #[test]
    fn a_peer_dir_with_control_characters_is_rejected() {
        // 目录会直接进配置渲染和接入命令；换行会把后面的内容变成别的东西。
        let err = parse_peer_dirs("wist-center=./a\nb").expect_err("newline");
        assert!(err.to_string().contains("control"), "{err}");
    }

    #[test]
    fn listing_the_same_auth_system_twice_is_rejected() {
        let text = format!("{MINIMAL}\n[onboarding]\npeer_dirs = \"a=./x, a=./y\"\n");
        let err = parse(&text).expect_err("duplicate");
        assert!(err.to_string().contains("twice"), "unexpected error: {err}");
    }

    #[test]
    fn rejects_onboarding_ttl_above_one_hour() {
        let text = format!("{MINIMAL}\n[onboarding]\nscript_ttl_seconds = 7200\n");
        let err = parse(&text).expect_err("long-lived ticket must be rejected");
        assert!(err.to_string().contains("3600"), "unexpected error: {err}");
    }

    #[test]
    fn issuer_root_rotate_days_defaults_off_and_parses_bootstrap_root() {
        let default = parse(MINIMAL).expect("default config");
        assert_eq!(default.issue.issuer_root_rotate_days, 0);
        assert!(default.issue.issuer_roots.is_empty());

        let dir = tempdir::TempDirGuard::new();
        let signing_dir = dir.path.join("signing");
        let text = format!(
            "{MINIMAL}\n[issue]\nsigning_dir = {:?}\nissuer_root_key = \"/r0.key\"\nissuer_root_alg = \"ecdsa-p384-sha384\"\nissuer_root_rotate_days = 90\n",
            signing_dir.to_string_lossy()
        );
        let config = parse(&text).expect("single bootstrap root");
        assert_eq!(config.issue.issuer_root_rotate_days, 90);
        assert_eq!(config.issue.issuer_roots.len(), 1);
        assert_eq!(config.issue.issuer_roots[0].kid, "root-1");
        assert_eq!(
            config.issue.issuer_roots[0].alg,
            SignatureAlgorithm::EcdsaP384Sha384
        );
    }

    #[test]
    fn signing_key_load_auto_detects_ed25519_and_p384() {
        let dir = tempdir::TempDirGuard::new();
        let ed_path = dir.path.join("ed.key");
        let (ed_pkcs8, _) =
            wist_auth::signing::generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        std::fs::write(&ed_path, ed_pkcs8).unwrap();
        assert_eq!(
            SigningKey::load(&ed_path).expect("load ed").alg(),
            SignatureAlgorithm::Ed25519
        );

        let p384_path = dir.path.join("p384.key");
        let (p384_pkcs8, _) =
            wist_auth::signing::generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
        std::fs::write(&p384_path, p384_pkcs8).unwrap();
        let key = SigningKey::load(&p384_path).expect("load p384");
        assert_eq!(key.alg(), SignatureAlgorithm::EcdsaP384Sha384);
        assert!(key.public_line().starts_with("ecdsa-p384-sha384:"));
    }

    #[test]
    fn rejects_half_a_signing_ca() {
        let text = format!("{MINIMAL}\n[onboarding]\nca_cert = \"/x/ca.crt\"\n");
        let err = parse(&text).expect_err("half CA must be rejected");
        assert!(
            err.to_string().contains("ca_key"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rejects_a_signing_ca_that_differs_from_the_push_anchor() {
        let dir = tempdir::TempDirGuard::new();
        let signing = dir.path.join("signing.crt");
        let anchoring = dir.path.join("anchor.crt");
        std::fs::write(
            &signing,
            "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        std::fs::write(
            &anchoring,
            "-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let key = dir.path.join("ca.key");
        std::fs::write(&key, "KEY").unwrap();

        let text = format!(
            "{MINIMAL}\n[push]\nclient_cert = \"/x/c.crt\"\nclient_key = \"/x/c.key\"\nca = {:?}\n\n[onboarding]\nca_cert = {:?}\nca_key = {:?}\n",
            anchoring.display().to_string(),
            signing.display().to_string(),
            key.display().to_string()
        );
        let err = parse(&text).expect_err("different CAs must be rejected");
        assert!(
            err.to_string().contains("different CAs"),
            "unexpected error: {err}"
        );
    }

    mod tempdir {
        use std::path::PathBuf;

        pub struct TempDirGuard {
            pub path: PathBuf,
        }

        impl TempDirGuard {
            pub fn new() -> Self {
                let mut bytes = [0u8; 8];
                getrandom::fill(&mut bytes).expect("entropy");
                let name: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
                let path = std::env::temp_dir().join(format!("wist-cred-config-{name}"));
                std::fs::create_dir_all(&path).expect("create temp dir");
                Self { path }
            }
        }

        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.path);
            }
        }
    }
}
