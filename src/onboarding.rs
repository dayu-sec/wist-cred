//! 接入包（onboarding）：把「验证方 X 接入双向认证」压成一条 `curl … | bash`。
//!
//! 口径与 `wist-center` ↔ `wist-gwlinkd` 的入场流程一致（那是平台上成熟的一套）：
//!
//! - **私钥在 X 本机生成，永不上送**。X 只交一张 CSR（只含公钥），本服务按 CSR 签。
//! - **一次性券门控签发**。券 32 字节随机、只存 `sha256`、分钟级 TTL、兑现即废。
//! - **主体由签发方填**。CSR 里声明的 subject / 扩展一律忽略，CN 与 DNS SAN 取自
//!   `peer.json`，做不到「自己给自己申请一个别人的名字」。
//! - **坏 CSR 不消耗券**：先做无状态的 CSR 解析，再原子兑现券。
//! - **失败不区分原因**：券不存在 / 过期 / 已兑现 / peer 消失，对外都是同一个响应，
//!   避免把公开端点变成券的枚举接口。
//!
//! 与 center 的差异（有意为之，不是照抄）：
//!
//! - 券是**随机数**，不是 HMAC 派生 —— 派生会让同一个明文可以被重复签发成多行，
//!   把「一次性」变脆（center 里 enrollment token 就是这个形态）。
//! - **peer 绑在券里**，兑现时从券本身取，不做「外部声称的 id + 表查询」两段式，
//!   从根上消掉「券有效但对象不存在」这个探测面。
//! - TTL 与链接同一量级（分钟），不给 30 天。
//! - 不引入任何「看起来是第二因子、实际只是盐」的东西。

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::peers::Peer;

/// 接入脚本模板（`bash` 方言；占位符是 `__NAME__`，不用 `{}`——bash 里到处都是花括号）。
const TEMPLATE: &str = include_str!("../assets/onboarding.sh.tpl");

/// 票据状态：`Pending` 可取脚本、可兑现；`Consumed` 两种都不行。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketState {
    Pending,
    Consumed,
}

/// 一次性票据。`peer` 绑在票里——兑现时不再信任请求方声称的任何身份。
#[derive(Debug, Clone)]
pub struct Ticket {
    pub peer: String,
    pub expires_at: i64,
    pub state: TicketState,
}

/// 票据表：**只活在进程内存里**。
///
/// 落盘没有意义：重启最坏是让运维重开一条链接，而磁盘上多一份「能换出证书的摘要」
/// 是净损失。TTL 本身只有分钟级。
pub struct TicketStore {
    ttl_seconds: u64,
    tickets: Mutex<BTreeMap<String, Ticket>>,
}

impl TicketStore {
    pub fn new(ttl_seconds: u64) -> Self {
        Self {
            ttl_seconds,
            tickets: Mutex::new(BTreeMap::new()),
        }
    }

    /// 签发一张票，返回 `(token, expires_in_seconds)`。
    pub fn mint(&self, peer: &str) -> (String, u64) {
        let now = now_secs();
        let token = format!("wot_{}", random_hex(32));
        let mut tickets = self.lock();
        // 顺手清掉过期的：表很小，但没必要让它长起来。
        tickets.retain(|_, ticket| ticket.expires_at > now);
        tickets.insert(
            digest_hex(&token),
            Ticket {
                peer: peer.to_string(),
                expires_at: now + self.ttl_seconds as i64,
                state: TicketState::Pending,
            },
        );
        (token, self.ttl_seconds)
    }

    /// 取脚本时用：券必须存在、未过期、**尚未兑现**。不改变状态（脚本可重取，
    /// 它只有公开材料 + 自己的券，重取一次无害）。
    pub fn peek(&self, token: &str) -> Option<Ticket> {
        let now = now_secs();
        let tickets = self.lock();
        let ticket = tickets.get(&digest_hex(token))?;
        (ticket.expires_at > now && ticket.state == TicketState::Pending).then(|| ticket.clone())
    }

    /// 登记时用：`Pending → Consumed`，原子。已兑现 / 过期 / 未知都返回 `None`。
    ///
    /// 先兑现再签发：两个并发请求不能都拿到证书。
    pub fn consume(&self, token: &str) -> Option<Ticket> {
        let now = now_secs();
        let mut tickets = self.lock();
        let ticket = tickets.get_mut(&digest_hex(token))?;
        if ticket.expires_at <= now || ticket.state != TicketState::Pending {
            return None;
        }
        ticket.state = TicketState::Consumed;
        Some(ticket.clone())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Ticket>> {
        self.tickets.lock().unwrap_or_else(|err| err.into_inner())
    }
}

/// 把接入脚本渲染成一段自包含的 bash。
///
/// `enroll_url` 是**绝对地址**（页面按请求的 Host / X-Forwarded-Proto 拼出来），
/// 脚本里可以用 `--endpoint <base>` 覆盖。
pub fn render_script(
    peer: &Peer,
    client_ca_pem: &str,
    enroll_url: &str,
    issuer_public_line: Option<&str>,
    config_path: Option<&str>,
    restart_cmd: Option<&str>,
) -> anyhow::Result<String> {
    render_script_with_trust(
        peer,
        client_ca_pem,
        enroll_url,
        issuer_public_line,
        None,
        None,
        config_path,
        restart_cmd,
    )
}

/// 同 [`render_script`]，并带上 trust bundle 验签公钥与 issuer root 公钥（均为可选，公钥行格式）。
#[allow(clippy::too_many_arguments)]
pub fn render_script_with_trust(
    peer: &Peer,
    client_ca_pem: &str,
    enroll_url: &str,
    issuer_public_line: Option<&str>,
    trust_bundle_public_line: Option<&str>,
    issuer_root_public_line: Option<&str>,
    config_path: Option<&str>,
    restart_cmd: Option<&str>,
) -> anyhow::Result<String> {
    if !client_ca_pem.contains("-----BEGIN") {
        anyhow::bail!("client CA is not a PEM");
    }
    validate_public_key_line("issuer signing public key", issuer_public_line)?;
    validate_public_key_line("trust bundle signing public key", trust_bundle_public_line)?;
    validate_public_key_lines("issuer root public key", issuer_root_public_line)?;
    let issuer_public_line = issuer_public_line
        .map(str::trim)
        .filter(|line| !line.is_empty());
    let trust_bundle_public_line = trust_bundle_public_line
        .map(str::trim)
        .filter(|line| !line.is_empty());
    let issuer_root_public_line = issuer_root_public_line
        .map(str::trim)
        .filter(|line| !line.is_empty());
    Ok(TEMPLATE
        .replace("__PEER_NAME__", &shell_single_quoted(&peer.name))
        .replace("__PEER_HOST__", &shell_single_quoted(peer.host()))
        .replace(
            "__PEER_ROLES__",
            &shell_single_quoted(&peer.roles.join(",")),
        )
        .replace("__ENROLL_URL__", &shell_single_quoted(enroll_url))
        .replace(
            "__ISSUER_SIGNING_PUB__",
            &shell_single_quoted(issuer_public_line.unwrap_or("")),
        )
        .replace(
            "__TRUST_BUNDLE_SIGNING_PUB__",
            &shell_single_quoted(trust_bundle_public_line.unwrap_or("")),
        )
        .replace(
            "__ISSUER_ROOT_PUB__",
            &shell_single_quoted(issuer_root_public_line.unwrap_or("")),
        )
        .replace("__CRED_TOML__", &cred_toml(peer, issuer_public_line))
        .replace(
            "__INSTALL_DIR__",
            // 材料目录是 peer 自己的属性（页面上为该认证系统存的），直接从 peer 取。
            &shell_single_quoted(peer.install_dir.as_deref().unwrap_or("")),
        )
        .replace(
            "__CONFIG_FILE__",
            &shell_single_quoted(config_path.unwrap_or("")),
        )
        .replace(
            "__RESTART_CMD__",
            &shell_single_quoted(restart_cmd.unwrap_or("")),
        )
        .replace("__CLIENT_CA_PEM__", client_ca_pem.trim_end()))
}

/// 公钥行校验：空 = 不下发；非空必须是裸 64-hex（Ed25519）或 `<alg>:<hex>`（含 P-384）。
fn validate_public_key_line(label: &str, value: Option<&str>) -> anyhow::Result<()> {
    let Some(line) = value.map(str::trim).filter(|line| !line.is_empty()) else {
        return Ok(());
    };
    wist_auth::signing::parse_verifier_key_line(line)
        .map(|_| ())
        .map_err(|err| anyhow::anyhow!("{label} is invalid: {err}"))
}

/// 多行公钥文件内容校验（每行一把；空行/`#` 注释忽略）：用于 root 轮换期多 root pin。
fn validate_public_key_lines(label: &str, value: Option<&str>) -> anyhow::Result<()> {
    let Some(text) = value.map(str::trim).filter(|text| !text.is_empty()) else {
        return Ok(());
    };
    let keys = wist_auth::signing::parse_verifier_keys(text)
        .map_err(|err| anyhow::anyhow!("{label} is invalid: {err}"))?;
    if keys.is_empty() {
        anyhow::bail!("{label} contains no public key");
    }
    Ok(())
}

/// 渲染 `cred.toml` 的正文（脚本里只用 `cat > … <<'EOF'` 原样落盘，不再运行时拼 TOML）。
///
/// 只写与程序无关的两件事：我是谁（`[identity]`）、我认什么（`[verify]`）。
/// 监听地址 / 存储 / 管理角色这些是各家自己的事，不进来。
///
/// 两个刻意的决定：
///   * **没下发签名公钥就不写 `require_signature = true`**：否则验证方会拿一个不存在的
///     文件去验签，然后拒绝一切（比“不验”更难查）。
///   * 角色为空就**留成注释**，不写成 `roles = []`：空数组在有些消费方等于“一个角色都不发”。
fn cred_toml(peer: &Peer, issuer_public_hex: Option<&str>) -> String {
    let mut body = String::new();
    body.push_str(&format!(
        "# >>> wist-cred · {} · 本文件由接入脚本维护，重跑会整份重写 >>>\n",
        peer.name
    ));
    body.push_str("# 消费方式：程序启动时加一行 —— --credentials <本文件路径>（挂进容器后就是容器内路径）。\n");
    body.push_str("# 下面的相对路径按**本文件所在目录**解 —— 整个目录一起挂进容器即可。\n");
    body.push_str("[identity]\n");
    body.push_str("cert      = \"server.crt\"\n");
    body.push_str("key       = \"server.key\"\n");
    body.push_str("client_ca = \"client-ca.pem\"\n\n");
    body.push_str("[verify]\n");
    body.push_str(&format!("audience        = \"{}\"\n", peer.name));
    body.push_str("allowed_issuers = [\"wist-cred\"]\n");
    match issuer_public_hex {
        Some(_) => {
            body.push_str("require_signature = true\n");
            body.push_str("issuer_public_key_file = \"issuer-signing.pub\"\n");
        }
        None => {
            body.push_str("# 本部署没有配置签发方签名钥，验签开不了；让管理员补上后重跑接入，\n");
            body.push_str("# 再打开下面两行（不打开 = 接受未签名的授权记录）。\n");
            body.push_str("# require_signature = true\n");
            body.push_str("# issuer_public_key_file = \"issuer-signing.pub\"\n");
        }
    }
    if peer.roles.is_empty() {
        body.push_str("# 本机没上报角色（接入时带 --roles a,b），先留空\n");
        body.push_str("# roles = [\"admin\", \"read\"]\n");
    } else {
        // 角色在写入注册表前已过白名单（不允许引号/空格），这里直接拼 TOML 数组是安全的。
        let list = peer
            .roles
            .iter()
            .map(|role| format!("\"{role}\""))
            .collect::<Vec<_>>()
            .join(", ");
        body.push_str(&format!("roles = [{list}]\n"));
    }
    body.push_str(&format!("# <<< wist-cred · {} <<<\n", peer.name));
    body
}

/// 单引号字面量里的值：把 `'` 变成 `'\''`，其余原样。
///
/// 模板里每个占位符都包在一对单引号里（`PEER_HOST='__PEER_HOST__'`），
/// 所以这里只需处理“跳出字面量”的那一个字符。上游已经限了字符集（host / endpoint /
/// roles 都是白名单），这一层是**冗余但便宜**的兜底：少一层校验就多一个命令注入面。
fn shell_single_quoted(value: &str) -> String {
    value.replace('\'', r"'\''")
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    if getrandom::fill(&mut buffer).is_err() {
        // 拿不到熵就不要发票：宁可 500，也不要可预测的一次性凭据。
        panic!("system entropy unavailable");
    }
    buffer.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn digest_hex(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> TicketStore {
        TicketStore::new(900)
    }

    #[test]
    fn ticket_is_single_use_for_enrollment() {
        let store = store();
        let (token, ttl) = store.mint("wist-ingest");
        assert_eq!(ttl, 900);
        assert_eq!(
            store.consume(&token).expect("first consume").peer,
            "wist-ingest"
        );
        assert!(store.consume(&token).is_none(), "second consume must fail");
    }

    #[test]
    fn script_can_be_fetched_until_the_ticket_is_consumed() {
        let store = store();
        let (token, _) = store.mint("wist-ingest");

        // 重取脚本是允许的：脚本里没有长期秘密。
        assert!(store.peek(&token).is_some());
        assert!(store.peek(&token).is_some());

        store.consume(&token).expect("consume");
        assert!(
            store.peek(&token).is_none(),
            "consumed ticket serves nothing"
        );
    }

    #[test]
    fn unknown_token_is_rejected() {
        let store = store();
        assert!(store.consume("wot_nope").is_none());
        assert!(store.peek("wot_nope").is_none());
    }

    #[test]
    fn expired_ticket_is_rejected() {
        let store = store();
        let (token, _) = store.mint("wist-ingest");
        // 直接改过期时间，避免测试真的睡。
        {
            let mut tickets = store.lock();
            for ticket in tickets.values_mut() {
                ticket.expires_at = now_secs() - 1;
            }
        }
        assert!(store.consume(&token).is_none());
        assert!(store.peek(&token).is_none());
    }

    #[test]
    fn mint_returns_distinct_tokens() {
        let store = store();
        let (first, _) = store.mint("a");
        let (second, _) = store.mint("a");
        assert_ne!(first, second, "tokens must be random, not derived");
        assert!(first.starts_with("wot_"));
        assert_eq!(first.len(), "wot_".len() + 64);
    }

    #[test]
    fn render_embeds_public_material_only() {
        let peer = Peer {
            name: "wist-ingest".to_string(),
            host: Some("ingest.internal".to_string()),
            endpoint: Some("https://ingest.internal:19443/api/v1/internal/credentials".to_string()),
            healthz: None,
            roles: vec![],
            created_at: 0,
            created_by: "alice".to_string(),
            config_path: None,
            install_dir: None,
            restart_cmd: None,
        };
        let ca = "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n";
        let script = render_script(
            &peer,
            ca,
            "https://cred.internal/onboarding/enroll/wot_x",
            Some(&"ab".repeat(32)),
            None,
            None,
        )
        .expect("render");

        assert!(script.contains("PEER_NAME='wist-ingest'"));
        assert!(script.contains("PEER_HOST='ingest.internal'"));
        // 受众写进 cred.toml（不再是个裸 shell 变量）。
        assert!(script.contains("audience        = \"wist-ingest\""));
        // 收数地址**不进脚本**：它是部署登记的事实，不是在对方机器上传的参数。
        assert!(
            !script.contains("ingest.internal:19443"),
            "the ingest address must not travel with the command"
        );
        assert!(!script.contains("--advertise"));
        assert!(script.contains("ENROLL_URL='https://cred.internal/onboarding/enroll/wot_x'"));
        assert!(script.contains("-----BEGIN CERTIFICATE-----"));
        assert!(!script.contains("__PEER_NAME__"), "placeholder left behind");
        assert!(
            !script.contains("__PEER_ENDPOINT__"),
            "placeholder left behind"
        );
        assert!(
            !script.contains("PRIVATE KEY"),
            "the link must never carry a private key"
        );
        assert!(script.starts_with("#!/usr/bin/env bash"));
        assert!(
            script.contains("ec_paramgen_curve:P-384"),
            "join.sh must generate a P-384 key"
        );
        assert!(
            !script.contains("rsa_keygen_bits"),
            "join.sh must not generate RSA keys"
        );
    }

    #[test]
    fn install_dir_never_demands_root() {
        // 能不能装只取决于目录写不写得进去；在栈目录下跑不该提权。
        let peer = Peer {
            name: "wist-center".to_string(),
            host: Some("center.internal".to_string()),
            endpoint: None,
            healthz: None,
            roles: Vec::new(),
            created_at: 0,
            created_by: "alice".to_string(),
            config_path: None,
            install_dir: None,
            restart_cmd: None,
        };
        let ca = "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n";
        let script =
            render_script(&peer, ca, "https://cred.internal/x", None, None, None).expect("render");

        assert!(!script.contains("请用 root 运行"), "脚本不得硬性要求 root");
        assert!(
            script.contains("INSTALL_DIR=\"./wist-cred/$PEER_NAME\""),
            "非 root 默认应当落在当前目录下"
        );
        assert!(
            script.contains("INSTALL_DIR=\"/etc/wist/$PEER_NAME\""),
            "root 仍默认 /etc（systemd 部署不回退）"
        );
        assert!(
            script.contains("[[ -w \"$INSTALL_DIR\" ]]"),
            "改用可写性闸门"
        );
        assert!(script.contains("WIST_CRED_INSTALL_DIR"), "环境变量仍可覆盖");
    }

    #[test]
    fn the_manual_hint_teaches_the_pipe_syntax() {
        // 现场踩过：提示写“加 --config” → 人写成 `curl … | bash --config`，
        // bash 把 --config 当成自己的参数，报 invalid option。管道时必须 `-s --`。
        let peer = Peer {
            name: "wist-center".to_string(),
            host: Some("center.internal".to_string()),
            endpoint: None,
            healthz: None,
            roles: Vec::new(),
            created_at: 0,
            created_by: "alice".to_string(),
            config_path: None,
            install_dir: None,
            restart_cmd: None,
        };
        let ca = "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n";
        let script =
            render_script(&peer, ca, "https://cred.internal/x", None, None, None).expect("render");
        assert!(
            script.contains("bash -s -- --config"),
            "提示里必须给出带 `-s --` 的形式"
        );
        assert!(
            !script.contains("重跑本脚本并加 --config"),
            "旧提示会让人写成 `bash --config`"
        );
    }

    #[test]
    fn script_writes_a_uniform_cred_toml() {
        // 不往“每个程序自己的配置”里写：只产出一份与程序无关的 cred.toml。
        let peer = peer_for("wist-center", &[]);
        let ca = "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n";
        let script =
            render_script(&peer, ca, "https://cred.internal/x", None, None, None).expect("render");

        assert!(
            script.contains(r#"CRED_FILE="${CONFIG_FILE:-$INSTALL_DIR/cred.toml}""#),
            "默认落在材料目录的 cred.toml"
        );
        assert!(script.contains("[identity]") && script.contains("[verify]"));
        // 相对名 + 同目录约束：容器只挂一个目录就能用。
        assert!(script.contains("cert      = \"server.crt\""));
        assert!(script.contains("cred.toml 必须与材料同目录"));
        assert!(
            !script.contains("[ctrl."),
            "不得再往目标程序自己的配置里写（schema 各不相同）"
        );
    }

    #[test]
    fn script_exits_non_zero_when_it_aborts_midway() {
        // bash 3.2 在 EXIT trap 存在时会把脚本中断（如 `set -u` 展开失败）记成退出码 0。
        // 必须靠显式“跑完了”标记兜底；而且 trap / cleanup **只能有一个** ——
        // 重复定义会让后一个覆盖前一个，兜底静默失效（本次 review 真踩到过）。
        let peer = peer_for("wist-center", &[]);
        let ca = "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n";
        let script =
            render_script(&peer, ca, "https://cred.internal/x", None, None, None).expect("render");
        assert_eq!(script.matches("trap cleanup EXIT").count(), 1, "trap 重复");
        assert_eq!(script.matches("cleanup() {").count(), 1, "cleanup 重复");
        assert!(script.contains("finished=0"));
        assert!(script.contains("finished=1"));
    }

    #[test]
    fn stack_roots_refuse_identity_outside_identity_dir() {
        // 部署栈里身份材料要进 identity/（contract/备份 + .gitignore）；
        // 落在 ./wist-cred/<peer> 时私钥直接出现在 `git status` 里 —— 现场真发生过。
        // 这里改成**硬失败**（在登记之前，券不会白烧），另留一个显式逃生门。
        let peer = peer_for("wist-center", &[]);
        let ca = "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n";
        let script =
            render_script(&peer, ca, "https://cred.internal/x", None, None, None).expect("render");
        assert!(script.contains("身份材料要落在 identity/ 下"));
        assert!(script.contains("WIST_CRED_ALLOW_UNSAFE_DIR=1"));
        assert!(script.contains("券还没用掉"));
        // 管道进来的调用者没法“加个参数再跑”：必须给出**整条**可粘的命令。
        assert!(
            script.contains("curl -fsSLk '${ENROLL_URL}' | bash -s -- --insecure --dir"),
            "报错里要带可直接重跑的完整命令"
        );
        assert!(
            script.contains("bash -s -- --cacert '${CA_CERT}' --dir"),
            "有 --cacert 时重跑命令也要带上 CA"
        );
        assert!(
            script.contains("suggest_identity_dir"),
            "落点建议由栈里的实际目录决定，不能写死"
        );
    }

    #[test]
    fn https_requires_an_explicit_tls_choice() {
        // 不再静默默认 -k：https 入口必须明确选 --cacert 或 --insecure。
        let peer = peer_for("wist-center", &[]);
        let ca = "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n";
        let script =
            render_script(&peer, ca, "https://cred.internal/x", None, None, None).expect("render");
        assert!(script.contains("https 入口必须校验 TLS"), "{script}");
        assert!(script.contains("--cacert <cred 入口 CA>"), "{script}");
        assert!(script.contains("--insecure"), "{script}");
        assert!(script.contains("--cacert 与 --insecure 互斥"), "{script}");
    }

    #[test]
    fn script_never_puts_a_bare_variable_next_to_wide_characters() {
        // bash 在 UTF-8 locale 下会把紧跟的**多字节字符**当成变量名的一部分：
        // `say "（$CRED_FILE）"` 会被解成 `$CRED_FILE（` → unbound variable。
        // 所以变量后面接中文/全角标点时一律写 `${VAR}`。
        let peer = peer_for("wist-center", &["admin"]);
        let ca = "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n";
        let script = render_script(
            &peer,
            ca,
            "https://cred.internal/x",
            Some(&"ab".repeat(32)),
            None,
            None,
        )
        .expect("render");

        for (idx, _) in script.match_indices('$') {
            let rest = &script[idx + 1..];
            let name_len = rest
                .chars()
                .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
                .count();
            if name_len == 0 || rest.starts_with('{') {
                continue;
            }
            if let Some(next) = rest[name_len..].chars().next() {
                assert!(
                    next.is_ascii(),
                    "变量后面紧跟宽字符（会被 bash 吃进变量名）：…{} …",
                    &script[idx..(idx + 1 + name_len + next.len_utf8())]
                );
            }
        }
    }

    #[test]
    fn cred_toml_only_requires_signature_when_the_key_is_shipped() {
        // 没下发签名公钥却写 `require_signature = true`，验证方会拿一个不存在的文件验签，
        // 结果拒绝一切 —— 比“不验”更难查。所以这两行必须跟着公钥一起出现。
        let peer = peer_for("wist-center", &[]);
        let ca = "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n";

        let with_key = render_script(
            &peer,
            ca,
            "https://cred.internal/x",
            Some(&"ab".repeat(32)),
            None,
            None,
        )
        .expect("render");
        assert!(
            with_key
                .lines()
                .any(|line| line == "require_signature = true")
        );
        assert!(
            with_key
                .lines()
                .any(|line| line == "issuer_public_key_file = \"issuer-signing.pub\"")
        );

        let without_key =
            render_script(&peer, ca, "https://cred.internal/x", None, None, None).expect("render");
        assert!(
            !without_key
                .lines()
                .any(|line| line == "require_signature = true"),
            "没公钥不能开出必验签的配置"
        );
        assert!(
            without_key.contains("# require_signature = true"),
            "要把开关留在注释里，补上公钥后一改就行"
        );
        assert!(without_key.contains("本部署没有配置签发方签名钥"));
    }

    #[test]
    fn the_script_rewrites_roles_at_runtime() {
        // 内嵌的 cred.toml 是签发瞬间的快照；`--roles` 在登记时才更新注册表。
        // 脚本必须在落盘后用本次 `PEER_ROLES` 覆盖 `[verify] roles`，否则
        // “命令里带了调用方却还是旧的/空的”会一直复现。
        let ca = "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n";
        let script = render_script(
            &peer_for("wist-center", &[]),
            ca,
            "https://cred.internal/x",
            None,
            None,
            None,
        )
        .expect("render");

        assert!(
            script.contains("if [[ -n \"$PEER_ROLES\" ]]; then"),
            "runtime override must be guarded by --roles"
        );
        assert!(
            script.contains("line=\"roles = ${roles_json}\""),
            "must rewrite the roles line from the runtime flag"
        );
        assert!(
            script.contains("/^[[:space:]]*#?[[:space:]]*roles[[:space:]]*=/ "),
            "must replace both the real and the commented placeholder"
        );
    }

    #[test]
    fn cred_toml_carries_reported_roles_when_any() {
        let ca = "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n";

        let with_roles = render_script(
            &peer_for("wist-center", &["admin", "read"]),
            ca,
            "https://cred.internal/x",
            None,
            None,
            None,
        )
        .expect("render");
        assert!(
            with_roles
                .lines()
                .any(|line| line == "roles = [\"admin\", \"read\"]"),
            "上报了角色就写进 cred.toml"
        );

        // 没上报 → 留注释，不能写成空数组（空数组在某些消费方 = 一个角色都不发）。
        let without = render_script(
            &peer_for("wist-center", &[]),
            ca,
            "https://cred.internal/x",
            None,
            None,
            None,
        )
        .expect("render");
        assert!(
            !without.lines().any(|line| line.starts_with("roles = [")),
            "不能写空数组"
        );
        assert!(without.contains("# roles = [\"admin\", \"read\"]"));
    }

    fn peer_for(name: &str, roles: &[&str]) -> Peer {
        Peer {
            name: name.to_string(),
            host: Some("center.internal".to_string()),
            endpoint: None,
            healthz: None,
            roles: roles.iter().map(|role| (*role).to_string()).collect(),
            created_at: 0,
            created_by: "alice".to_string(),
            config_path: None,
            install_dir: None,
            restart_cmd: None,
        }
    }

    #[test]
    fn setup_target_is_embedded_into_the_script() {
        // 「自带 --config」的实现点：落点存在认证系统上，签发时烘进脚本，
        // 所以命令永远就一行，不用为了补参数再开一张券。
        let peer = Peer {
            name: "wist-center".to_string(),
            host: Some("center.internal".to_string()),
            endpoint: None,
            healthz: None,
            roles: Vec::new(),
            created_at: 0,
            created_by: "alice".to_string(),
            config_path: None,
            install_dir: None,
            restart_cmd: None,
        };
        let ca = "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n";
        let script = render_script(
            &peer,
            ca,
            "https://cred.internal/x",
            None,
            Some("/etc/wist/center/control-center.toml"),
            Some("systemctl restart wist-center"),
        )
        .expect("render");

        assert!(
            script.contains(
                "CONFIG_FILE=\"${WIST_CRED_CONFIG_FILE:-/etc/wist/center/control-center.toml}\""
            ),
            "配置文件应当作为默认值内嵌"
        );
        assert!(
            script.contains(
                "RESTART_CMD=\"${WIST_CRED_RESTART_CMD:-systemctl restart wist-center}\""
            ),
            "重启命令应当作为默认值内嵌"
        );

        // 没配就不带（保持“只落材料 + 打印片段”的旧行为）。
        let plain =
            render_script(&peer, ca, "https://cred.internal/x", None, None, None).expect("render");
        assert!(plain.contains("CONFIG_FILE=\"${WIST_CRED_CONFIG_FILE:-}\""));
        assert!(plain.contains("RESTART_CMD=\"${WIST_CRED_RESTART_CMD:-}\""));
        assert!(
            plain.contains("INSTALL_DIR=\"${WIST_CRED_INSTALL_DIR:-}\""),
            "没配材料目录时不能凭空写一个进去"
        );
    }

    #[test]
    fn the_material_dir_is_embedded_so_the_bare_command_works() {
        // 部署栈里默认落点一定会被护栏拦下，而正确落点只有操作者知道。
        // 存在认证系统上、签发时烘进脚本之后，`curl … | bash` 裸跑也能落对地方 ——
        // 不需要人把 --dir 拼回命令里。
        let peer = Peer {
            install_dir: Some("./identity/center/cred".to_string()),
            ..peer_for("wist-center", &[])
        };
        let ca = "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n";
        let script =
            render_script(&peer, ca, "https://cred.internal/x", None, None, None).expect("render");

        assert!(
            script.contains("INSTALL_DIR=\"${WIST_CRED_INSTALL_DIR:-./identity/center/cred}\""),
            "材料目录应当作为默认值内嵌"
        );
        // 命令行/环境变量仍然优先（同一条命令可以临时换落点）。
        assert!(script.contains("--dir)"));
    }

    #[test]
    fn setup_target_escapes_single_quotes() {
        let peer = Peer {
            name: "wist-ingest".to_string(),
            host: Some("ingest.internal".to_string()),
            endpoint: None,
            healthz: None,
            roles: Vec::new(),
            created_at: 0,
            created_by: "alice".to_string(),
            config_path: None,
            install_dir: None,
            restart_cmd: None,
        };
        let ca = "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n";
        let script = render_script(
            &peer,
            ca,
            "https://cred.internal/x",
            None,
            Some("/etc/o'brien/x.toml"),
            None,
        )
        .expect("render");
        assert!(
            script.contains(r"WIST_CRED_CONFIG_FILE:-/etc/o'\''brien/x.toml"),
            "单引号必须转义（否则跳出 shell 字面量）"
        );
    }

    #[test]
    fn render_escapes_single_quotes_in_embedded_values() {
        // 上游已经限了字符集；万一漏进来一个 `'`，也不能让它跳出 shell 字面量。
        let peer = Peer {
            name: "wist-ingest".to_string(),
            host: Some("ingest.internal".to_string()),
            endpoint: Some("https://ingest.internal:19443/x'y".to_string()),
            healthz: None,
            roles: vec!["read".to_string(), "weird'role".to_string()],
            created_at: 0,
            created_by: "alice".to_string(),
            config_path: None,
            install_dir: None,
            restart_cmd: None,
        };
        let ca = "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n";
        let script =
            render_script(&peer, ca, "https://cred.internal/x", None, None, None).expect("render");
        assert!(
            script.contains(r"PEER_ROLES='read,weird'\''role'"),
            "role quote must be escaped, got: {script}"
        );
        assert!(
            !script.contains("x'y"),
            "the endpoint must not be embedded at all, got: {script}"
        );
    }

    #[test]
    fn render_rejects_a_non_pem_client_ca() {
        let peer = Peer {
            name: "wist-ingest".to_string(),
            host: Some("h".to_string()),
            endpoint: None,
            healthz: None,
            roles: vec![],
            created_at: 0,
            created_by: "alice".to_string(),
            config_path: None,
            install_dir: None,
            restart_cmd: None,
        };
        let err = render_script(&peer, "not a pem", "https://x/y", None, None, None)
            .expect_err("must reject");
        assert!(err.to_string().contains("not a PEM"), "unexpected: {err}");
    }

    #[test]
    fn trust_bundle_and_root_public_keys_are_embedded_with_dual_format_validation() {
        let peer = peer_for("wist-center", &[]);
        let ca = "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n";
        let p384 = format!("ecdsa-p384-sha384:04{}", "ab".repeat(96));
        let root = "cd".repeat(32);
        let script = render_script_with_trust(
            &peer,
            ca,
            "https://cred.internal/x",
            Some(&"ab".repeat(32)),
            Some(&p384),
            Some(&root),
            None,
            None,
        )
        .expect("render");
        assert!(
            script.contains(&format!("TRUST_BUNDLE_PUB_LINE='{p384}'")),
            "trust bundle public key must be embedded as a line"
        );
        assert!(script.contains(&format!("ISSUER_ROOT_PUB_LINE='{root}'")));
        assert!(script.contains("trust-bundle-signing.pub"));
        assert!(script.contains("issuer-root.pub"));
        assert!(!script.contains("__TRUST_BUNDLE_SIGNING_PUB__"));
        assert!(!script.contains("__ISSUER_ROOT_PUB__"));

        // 过渡期多 root：允许两行（key 轮换时验证方双 pin）。
        let root2 = format!("ecdsa-p384-sha384:04{}", "cd".repeat(96));
        let multi_root = format!("{p384}\n{root2}");
        let script = render_script_with_trust(
            &peer,
            ca,
            "https://cred.internal/x",
            Some(&"ab".repeat(32)),
            Some(&p384),
            Some(&multi_root),
            None,
            None,
        )
        .expect("multi-root render");
        assert!(script.contains(&format!("ISSUER_ROOT_PUB_LINE='{multi_root}'")));
        assert!(script.contains("issuer-root.pub"));

        // 授权记录签名钥也接受 P-384 双格式行。
        render_script(
            &peer,
            ca,
            "https://cred.internal/x",
            Some(&p384),
            None,
            None,
        )
        .expect("P-384 issuer line");

        // 非法算法 / 非 hex 拒绝。
        assert!(
            render_script_with_trust(
                &peer,
                ca,
                "https://cred.internal/x",
                None,
                Some("ecdsa-p384-sha384:zz"),
                None,
                None,
                None,
            )
            .is_err()
        );
        assert!(
            render_script_with_trust(
                &peer,
                ca,
                "https://cred.internal/x",
                None,
                Some("not-a-key"),
                None,
                None,
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn issuer_public_key_is_embedded_and_validated() {
        let peer = Peer {
            name: "wist-ingest".to_string(),
            host: Some("ingest.internal".to_string()),
            endpoint: None,
            healthz: None,
            roles: Vec::new(),
            created_at: 0,
            created_by: "alice".to_string(),
            config_path: None,
            install_dir: None,
            restart_cmd: None,
        };
        let ca = "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n";
        let hex = "ab".repeat(32);
        let script = render_script(&peer, ca, "https://cred.internal/x", Some(&hex), None, None)
            .expect("render");
        assert!(script.contains(&hex), "public key must be embedded");
        let err = render_script(&peer, ca, "https://cred.internal/x", Some("zz"), None, None)
            .expect_err("must reject");
        assert!(err.to_string().contains("hex"), "unexpected: {err}");
    }
}
