# Changelog

## [0.13.0-alpha] - 2026-12-24

### 新增：集合定义表拉取与资源对账

- 新增 `GET /api/v1/secret-schemas` 与 `POST /api/v1/peers/{name}/secret-schema/pull`：
  汇总各订阅者声明的集合定义（集合 key、展示名、已知条目 key）并支持手动拉取；
- 定义表自动拉取：启动首轮 / 心跳 revision 变化 / 周期对账（`[secret_schema] pull_interval_seconds`，
  默认 300s，0=关闭自动，仍可手动触发），复用 mTLS 通道 `GET /api/v1/internal/secret-schema`；
- `[secret_schema] allowed_peers` 限定定义表来源（默认仅主订阅者 `wist-center`，空=不接受任何定义表）；
- 定义表只保存期望快照：不自动创建集合、不写空条目、不产生投递；已有集合同步展示名；
- 资源条目视图补充待填值（pending）/ 未声明（undeclared）占位、声明者、冲突与缺少订阅者提示，
  便于按定义创建集合并逐条填值；
- 拉取失败按退避重试，对端不支持该接口（404/405）时抑制自动重试，手动拉取仍可重试。

## [0.12.0-alpha] - 2026-12-24

### 新增：安全资源托管（集合 / 订阅者 / 条目 / 自动投递）

- 资源集合与条目：`/api/v1/secret-collections[/{name}]`、`/…/items[/{key}]`、
  `/…/items/{key}/redeliver`、`/api/v1/secret-keys`、`PUT /api/v1/peers/{name}/secret-key`；
- 集合创建后订阅者固化（空订阅者拒绝；变更返回 `409 secret_collection_subscribers_locked`）；
- 发布时用订阅者 X25519 公钥做信封加密（每条目随机 CEK，每个订阅者一份 `wrapped_cek`），
  落盘只有密文；推送携带 canonical 字节签名；
- 订阅者公钥自动登记：心跳从 peer `/healthz` 拉取 `secret_public_key`（`ensure_key`）；
  订阅者可达但未上报公钥且被订阅时给一次性 warn；
- 持久化 outbox：发布/删除失败按 `5→15→30→60→120→300s` 退避自动重试，离线恢复后自动补推，
  cred 重启后续推；删除墓碑也能补推；
- 配置新增 `storage.secrets_path`（默认 `state/secrets.json`）；
- 下发到验证方的 push 契约带入规范字节签名与删除移除（信封由 `wist-auth` `envelope` 提供）。

## [0.11.0-alpha] - 2026-12-21

### 新增：主动拉取认证系统的信任证书

- 新增 `POST /api/v1/peers/{name}/trust-anchors/pull`（手动触发）与后台自动拉取：
  - 启动首轮、`/healthz` 的 `trust_anchors_revision` 变化/恢复上线、周期对账（`[trust].pull_interval_seconds`，
    默认 300s，0=关闭自动，仍可手动触发）；
  - 通过已有 mTLS 通道 `GET {peer_origin}/api/v1/internal/trust-anchors` 拉取；
  - 拉到的锚一律落候选 `enabled=false`，不自动替换/启用已启用锚；归属校验防止跨 service/来源覆盖；
  - `GET /api/v1/peers` 新增 `trust_anchors` 拉取状态（supported / revision / 上次成功/失败 / 触发源）。
- 服务侧持券上报（`POST /enroll/{ticket}/trust-anchors`）现在允许无 SAN 的 CA 证书上报，
  仍落候选且 `hosts` 绑定 `peer.host`；叶子证书 SAN 校验不变。

### 修复

- 拉取响应格式错误/超限时正确累加失败次数并指数退避（30s→600s），并标记端点受支持；
- 对端 404/405 抑制自动重试，对端升级后 `/healthz` 声明支持或换收数地址时自动解除抑制；
- 拉取 404 的错误文案不再误报为“收数地址缺推送路径”；
- 删除/重建同名认证系统时清理旧的拉取状态。

### 测试

- 新增 `tests/trust_pull_e2e.rs`（真实 TLS mock peer）：拉取落候选幂等、404 抑制与手动重试、
  响应异常退避、超限拒收、部分失败与归属保护、无地址/未知系统；
- 新增 API/状态机单测：手动拉取鉴权/404/503、CA 无 SAN 上报、心跳状态与删除清理。

## [0.10.6-alpha] - 2026-12-21

### 变更

- 发布流水线不再构建/推送 `-example` 示例验证方镜像（`vX.Y.Z-example` / `latest-example`）；
  `wist-cred-example` 二进制仍随 release tarball 发布，需要容器时用 `docker/Dockerfile.example` 自建。

## [0.10.5-alpha] - 2026-12-21

### 修复

- 轮换续跑记录保留 `removed_roots`：`issuer-roots.json` 记录 final 阶段实际移除的旧 root
  （final 超时/重启后续跑完成时，completed 记录不再丢掉已移除的旧 root）。
- 新一轮轮换开始时先清掉 `root_rotation_last_error`，避免把上次失败原因当成当前状态。

### 测试

- 新增：异步启动 + 并发返回 `409 root_rotation_in_progress`；轮换进行中定时 tick 跳过
  （`SchedulerStep::InProgress`）；final 超时续跑后 completed 记录保留 `removed_roots`；
  `pending_removed_roots` 跨重启持久化。

## [0.10.4-alpha] - 2026-12-21

### 变更

- 手动轮换改为**异步任务**：`POST /api/v1/issuer-keys/rotate-root` 立即返回 202
  （`started=true`），后台继续执行「加新 root → 等依赖 keyset 的认证系统确认 → 收缩旧 root」；
  已有轮换在跑时返回 409 `root_rotation_in_progress`。进度/结果从 `GET /api/v1/issuer-keys` 读。
- `GET /api/v1/issuer-keys` 新增 `root_rotation_running`（后台轮换是否在跑）。
- 定时轮换与手动轮换互斥：已有任务在跑时定时 tick 直接跳过（`InProgress`），不再在锁上排队后
  重复触发新轮换。

## [0.10.3-alpha] - 2026-12-21

### 修复

- 拆分「增加 root 公钥」与「收缩到新 root」：
  - 新增 `POST /api/v1/issuer-keys/roots`：生成新 root + 旧/新双签 keyset（写进 roots 元数据），
    **不检查 peer、不等确认**；已有 pending 时幂等返回（200）。
  - `POST /api/v1/issuer-keys/rotate-root` 总是先把新 root 加上，再检查能否收缩；
    有不可达 / 未探测过的 peer 时返回 409，但保留双 root 的 pending（安全）。
  - 等确认只针对上报了 `root_rotation=true` 的 keyset 消费方；可达的旧版 peer（healthz 没上报
    root 能力）不再阻塞收缩。
  - 自动轮换到期先加 root（无前置条件），超时保留 pending，下个周期续跑。

## [0.10.2-alpha] - 2026-12-21

### 变更

- 重新发布（相对 0.10.1 **无代码行为变更**）：版本火车跟一个新 tag，镜像由 CI 照常推 ghcr。

## [0.10.1-alpha] - 2026-12-20

### Fixed

- 修复 clippy `-D warnings` 门禁失败：
  - `reason_from` 的 `Err` 改用小的 `Denied` 结构（消除 `result_large_err`）；
  - 多处 `iter().any()` 改为 `contains()`；
  - 去掉无意义的 `format!` 与测试里的多余借用 / `clone`；
  - `render_script_with_trust` 标注 `too_many_arguments`。

无行为变更。

## [0.10.0-alpha] - 2026-12-20

### 新增

- **trust bundle 与 issuer keyset**：
  - 信任锚管理 API（`GET/POST/PUT/DELETE /api/v1/trust-anchors`，启用/禁用/删除，候选锚确认，过期预警）；
  - `GET /api/v1/trust-bundle` 生成/摘要与签名，推送到各认证系统（mTLS），
    `[trust] include_issuer_keys_in_bundle` 灰度开关与 `GET/PUT /api/v1/trust-bundle/settings`；
  - issuer keyset：root 签名公钥集合、credential / trust-bundle 用途分离，
    `POST /api/v1/issuer-keys` generate / activate / retire / rotate-trust-bundle；
  - root 信任锚轮换：`POST /api/v1/issuer-keys/rotate-root` 两阶段双签→确认→收缩，
    内置定时自动轮换（`issuer_root_rotate_days`）、可观察状态与 `root-rotations.json` 历史；
  - 接入包下发 `issuer-root.pub` / `trust-bundle-signing.pub`，接入脚本与 `cred-peer` 自注册对齐 P-384。
- **P-384 签发/验签**：credential 与 trust-bundle 签名钥支持 `ecdsa-p384-sha384`，
  保留旧 Ed25519 只读兼容；keygen / onboarding 默认 P-384。

### 变更

- 推送与心跳透传 peer 能力（`bundle_issuer_keys` / `root_rotation` / `supported_sig_algs`）。
- 认证系统页面 / API 展示 trust-bundle 与 issuer keyset 状态。
- 启动错误信息补充签名目录丢失时的 `gops sys restore` 恢复指引。

## [0.9.0-alpha] - 2026-12-14

### 新增

- `GET /enroll/{token}/peer`：券授权的只读登记信息（`host` / `endpoint` / `healthz` /
  `roles` / `install_dir`），**不消耗**券。接入前可以直接核对 cred 侧的收数地址与
  证书 SAN，不必先拿管理面口令。

### 修复

- **接入脚本现在会把 `--roles` 落到 `cred.toml`**：以前内嵌的 `cred.toml` 是**签发瞬间**按
  cred 里已登记角色渲染的，首次带 `--roles` 只更新了 cred 侧注册表，本地文件仍是空的（注释态）；
  开开放面时 `cred_role_any` 会判失败，只能再开一张券重跑。现在脚本按本次上报的
  `PEER_ROLES` 替换/补上 `[verify] roles` 一行。

## [0.8.2-alpha] - 2026-11-07

### 变更（破坏性）：推送失败分成三类，错误体改用生态统一形状

以前推送失败一律 `502 credential_delivery_pending` + “nothing changed, retry later”：
把「对方说不认识这个受众（改配置才好）」和「连不上（稍后重试才有意义）」压成同一句，
现场会反复重推一条永远不会成功的凭据，而真正原因只躺在容器日志里。

- 错误体升级成 `wist-shared` 的 `ProtocolError`（与 gateway / center 同一份定义）：
  `code` / `message` / `retryable` / `severity` / `correlation_id` / `fields`；
  响应头带同一个 `x-request-id`，页面报错可以直接对上容器日志。
- **`credential_delivery_pending` 拆成三个码**：
  - `verifier_rejected`（`409`，`retryable=false`）：对方收到并拒绝（4xx）；
    `fields.upstream_status` / `fields.upstream_code` 带对方的原话，例如 `audience_mismatch`；
  - `verifier_unreachable`（`502`，`retryable=true`）：DNS / TCP / TLS / 超时；
  - `push_internal`（`502`，`retryable=false`）：本地签名 / 序列化失败 —— 确定性故障。
- 上游 5xx 仍归 `verifier_rejected`，但 `retryable=true`（它确实可能自己恢复）。
- **`retryable` 的默认值与 gateway / center 对齐**：`429/502/503/504` 可重试，其余 4xx 不可，
  其它 5xx（`500`）**不出这个字段**。`enrollment_disabled`（503，本部署没配 CA）显式
  `retryable=false` —— 本次之前它是 `true`，页面会给一个永远不会成功的重试按钮。
- **内部原因不进响应体**（设计文档 §6）：source / detail 只写单行日志，带同一个 correlation id。
- 一次失败**只记一行**日志（`api error: … request_id=… category=… cause=…`）；推送层只记成功，
  不再重复记。`502/503/504` 记 `warn`，其余 5xx 记 `error`。
- 稳定码与分类只有一处来源：`PushError` 的 `ErrorIdentityProvider` 实现；API 层不再手写码。

### 其他修正（同一版）

- `POST /api/v1/credentials` 成功（`201`）与推送失败（`409/502`）的响应都带
  `Cache-Control: no-store` —— 它们带着只出现一次的明文令牌。
- 未匹配路由（`404 unknown_route`）与错误方法（`405 method_not_allowed`）也回统一错误信封
  （之前是空 body，页面只能报 `unknown_error`）。
- `onboarding_material_unreadable` 不再把内部错误原文当 `message` 返回，改为固定文案 + 日志 cause。

### 修复：推送失败时凭据的明文被永久丢弃

- `POST /api/v1/credentials` 在推送失败时，旧口径**不给明文**、也没有凭据内容。
  而明文只在这一刻存在 —— 这条凭据随后既没法用、也没法“重推后就能用”（重推只补送达）。
- 现在错误响应里仍带 `credential`（摘要 + `token` + `delivery: "pending"`）：页面照常显示令牌，
  并提示“已签发但没送达”。状态码与错误码按上面的分类走。

**升级注意**：解析 `credential_delivery_pending` 的脚本 / 告警要同时接受新码；
页面请跟版 `wist-cred-web >= 0.6.2`（它按 `retryable` 决定给“重试”还是“去修配置”）。

## [0.8.0-alpha] - 2026-11-06

### 新增：`DELETE /api/v1/peers/{name}`（删除认证系统）

- 删除只是把它从注册表里去掉：net 不再推送、不再探活；它**已签发的凭据不跟随吊销** ——
  cred 没有“吊销整套系统”的概念，要停用请逐条撤销。
- 名字进**墓碑**（`peers.json` 的 `removed`）：部署种子（`identity/cred/onboarding/*/peer.json`）
  是只读挂载、删不掉文件，没有墓碑的话重启时 `import_dir` 会把它“新导入”回来 ——
  删除等于没删。同名重新创建会清掉墓碑。
- 落盘失败把内存退回：页面不会出现“删了、重启又回来”。
- 与其它管理面路由同一套鉴权（`authorize`），404 用 `unknown_peer`、落盘失败用 `store_unavailable`。

## [0.7.0-alpha] - 2026-11-06

### 删除（破坏性）：`mode = "ingress"`（身份由反代注入 `x-wist-operator`）

逻辑上它是一个**认证外包的接口**：入口已经验过人，cred 只消费结论。问题在于结论是
**一个客户端可伪造的请求头** —— 安全边界从“代码正确”被搬到了“拓扑 + 反代剥头正确”，
而且失守时是**静默放行**。要按人区分身份，正路是 OIDC（`mode = "oidc"` 已留位），不是信任头。

- `AuthMode::Ingress`、`server.ingress_header`、`authorize_ingress()`、“ingress 必须配
  `trusted_peers`”那条加载期约束全部删除；`server.mode` 只剩 `token`（默认）与 `oidc`（未实现）。
- 老配置里写 `mode = "ingress"` 现在会**拒绝启动**，且报错直接说明它被删了、该换成什么 ——
  而不是一句“取值不对”让人去猜。
- 错误码 `untrusted_ingress_peer` → **`untrusted_peer`**（它本来两种模式都在用，名字一直是误导）。
- 不变：“页面口令 + `Authorization: Bearer`”、`trusted_peers` 的第二道锁、两条无鉴权面
  （`GET /api/v1/version`、`/enroll/{token}/…`）全部保留。

**升级注意**（三条都改完再升）：

1. 现场的 cred 配置若还有 `mode = "ingress"` / `ingress_header`：删掉它们，
   换成 `mode = "token"` + `admin_password = "${SEC_CRED_WEB_PASSWORD}"`（部署栈一直是 token，
   栈用户无感）；
2. 开发态（`dev/svc.sh`）已改成 token + `DEV_PASSWORD`（默认 `dev-only-password`），
   `wist-cred-web` 的 vite 代理也改成在页面**没带**口令时补 `Authorization: Bearer`；
3. 解析 `untrusted_ingress_peer` 的脚本/告警规则需要改名为 `untrusted_peer`。

## [0.6.3-alpha] - 2026-11-06

### 删除（破坏性）：`POST /api/v1/peers/{name}/setup`

“接入落点”（材料目录 / `config_path` / `restart_cmd`）曾经可以在页面上随时改、下次签发
就烘进脚本。页面自 `wist-cred-web 0.4.2` 起已经不再提供入口（接入口只剩自注册 + 令牌），
这条路径就只剩下“旧页面还在调”和“curl 手工调”两种用法 —— 留着它只会让人以为改完就生效。

- 路由、处理器与 `PeerRegistry::set_setup` 一并删除；改它现在返回 `404`，而不是静默成功。
- 落点仍然**可以给**，只是变成部署时的事：种子的 `identity/…/peer.json`，
  或栈声明的 `CRED_PEER_DIRS`（只覆盖材料目录）。新建接口本来就不收这三个字段。
- 三个字段的校验（去两端空白、拒换行 —— 它们会进脚本的单行赋值）随入口搬到新建，
  用例同步改写；`join.sh` 仍然会把它们写成 `WIST_CRED_INSTALL_DIR` /
  `WIST_CRED_CONFIG_FILE` / `WIST_CRED_RESTART_CMD` 的默认值。
- **跟版要求**：页面请用 `wist-cred-web >= 0.4.2-alpha`（更旧的页面会在这条路由上拿到 404，
  不影响其它功能）；部署栈 `wist-cred-stack 0.6.4-alpha` 已把两边钉在一起。

## [0.6.2-alpha] - 2026-11-06

### 新增：公开的 `GET /api/v1/version`（页面右上角的三个版本号）

- 返回 `{name, version, stack_version?}`：`version` 是二进制（`CARGO_PKG_VERSION`）；
  `stack_version` 读部署栈的 `version.txt` —— 环境变量 `WIST_CRED_STACK_VERSION` 优先，
  其次 `WIST_CRED_STACK_VERSION_FILE`（默认 `/config/stack-version.txt`），与网关同一套取值规则。
- **无鉴权**（与 `/healthz`、`/version` 同一口径）：页面要答“我连的是哪版”，
  挂在口令后面反而答不出来；响应不含凭据、也不含业务数据。
- 读不到栈版本就**不返回**该字段（页面显示 `—`），不编值；老的 `/version` 探针保持不变。

### 变更：签发接入券时**单独**返回 `ticket`

- `POST /api/v1/peers/{name}/enrollment-tickets` 的响应多一个 `ticket`（与 `path`
  `/enroll/<券>/join.sh` 里的是同一个券）。自注册要的是券本身，之前只能从 `path` 里抠字符串
  —— 等于把展示格式当契约用；页面也就只能给一整行命令，让人自己找券。
- `path` 保持不变，旧调用方无感；该接口本来就在操作者认证后面，不新增暴露面。

## [0.6.1-alpha] - 2026-11-05

### 文档

- `enroll` 请求里的 `endpoint` 字段：原注释写着“已废弃，留着只为了明着拒”，但实现是
  **对端自注册上报的地址只在空槽时写入**（`wist-cred-peer` 初始化就是这么用的），
  而且要先过“地址主机名 = 证书 SAN”。按注释字面读会以为自注册上报被拒。
  现在注释与实现一致，并说清它与已删除的接入脚本参数 `--advertise` 的区别：
  前者是**对端自己的部署事实**，后者是**人在命令行随手指定**。

无功能变更。

## [0.6.0-alpha] - 2026-11-05

### 新增：自注册接线（对端自己报收数地址）

`wist-cred-peer` 0.3.0 的初始化页要自己完成注册，需要 cred 这边两件事：

1. **地址可以随注册进来**（对端部署配置渲染，且必须带一张一次性券）；
2. **公开材料得有不靠脚本的取法**——以前只能内嵌在 `join.sh` 里。

所以：

- `POST /api/v1/peers` 的 `endpoint` 回到**可选**：建完未注册的记录如实显示 `no_endpoint`；
- `enroll` 接受上报的 `endpoint`，但**只在券校验通过后**，且**只补空**（人工 / 种子设过的优先）；
  另加一条硬约束：上报地址的主机名必须等于证书 SAN（`400 invalid_enrollment`，不烧券）；
- 新增 `GET /enroll/{券}/bundle`：券授权、**不消耗**、可重复取，返回
  `{peer, client_ca_pem, issuer_signing_pub, enroll_path}`。
  它**不返回 cred 的证书指纹** —— cred 的 TLS 在入口 nginx 终结，它根本不知道那张证书。
- 上报地址与已登记值不一致时以已登记为准，并打一条 `warn`（对端很可能以为自己在另一个地址上，
  心跳马上会红）。

升级注意：`400 endpoint_not_accepted` 不再存在（0.5.0 的过渡错误码）；
带 `endpoint` 的登记现在是被接受的。

## [0.5.0-alpha] - 2026-11-05

### 变更（破坏性）：收数地址是**部署登记的事实**，接入脚本不再接受地址

上一版把地址做成了接入脚本的必填参数（`--advertise`，后来又给了个 `--manual` 退化）。
这是错的：地址是不是真的，命令行管不了 —— 结果只是把“地址从哪儿来”换了个地方让人猜。

现在：

- **地址只能登记，不能传入**：
  - 建系统必须给地址（`POST /api/v1/peers`，缺失 `400 endpoint_required`）；
  - 部署栈里写 `CRED_PKI_PEERS` 的第三个字段（`name=host=https://…`，`gen-pki.sh` 缺地址直接报错）；
  - 接入时带 `endpoint` 一律拒（`400 endpoint_not_accepted`），不静默忽略。
- **接入脚本删了 `--advertise` 与 `--manual`**：它只上报自己的主机名（`--host` > `hostname -f`）与角色。
- **没有登记地址的系统不允许接入**：`400 endpoint_required`，**券不烧**；补上地址后同一张券继续用。
  之前是“先发证书、运行期永远收不到推送”，人看到的却是“接好了”。
- 建系统时 `host` 与地址主机名不一致直接拒（`400 invalid_peer`）：证书 SAN 必须对上推数时连的地址。
- 页面（`wist-cred-web` 0.3.0）新建表单变成「名称 + 收数地址」，命令面板不再问地址。

升级注意：`--advertise` / `--manual` 已不存在；旧命令重跑会得到 `endpoint_not_accepted`（不会烧券）。
部署栈必须给 `CRED_PKI_PEERS` 补上地址，否则 `gops sys localize` 阶段就报错。

## [0.4.17-alpha] - 2026-11-05

### 修复：没有收数地址的系统不再显示成「未探测」（错误不能隐藏）

以前不给 `--advertise` 也能接入：cred 存下一条**没有 endpoint** 的记录，心跳直接跳过它，
状态永远是 `unknown`。页面显示「未探测」，和「刚建好、等第一次心跳」一模一样 ——
于是现场看到的是“接入成功，然后什么都不动”，凭据签了也送不到。

现在这条错误在三处显式暴露：

- **接入脚本**：没地址且没 `--manual` 就在生成材料之前拒跑（**券不消耗**），
  并给出两条出路。确实只做人工分发时必须显式 `--manual`，脚本会打印“不会探活，也不会收到推送”。
- **运行期状态**：新增 `no_endpoint`（与 `unknown` 分开）。它是从注册表推导的事实，
  重启不丢，补上地址后下一轮心跳才转 `up` / `down`；清空地址会退回它。
- **日志**：启动时逐条告警，心跳循环每个 peer 只告警一次（不刷屏）。

页面（`wist-cred-web` 0.2.9）同步：红标「缺收数地址」+ 原因 + 就地补地址；
为这种系统签接入命令时提前警告。

升级注意：`GET /api/v1/peers` 的 `health` 多了一个取值 `no_endpoint`。
只看 `up` / `down` 的消费方不受影响；按白名单校验 `health` 的需跟版。

## [0.4.16-alpha] - 2026-11-04

### 新增：部署栈可以声明「认证系统 → 材料目录」（`peer_dirs`）

上一版把落点做成了认证系统的属性，但**初始值还是要人填**，而且静态预置里我写的
`./identity/<peer>/cred` 对某些栈是错的（`wist-center-stack` 用的是 `identity/center/cred`，
服务目录名和 peer 名对不上）。猜不出来，只能拦 —— 而拦一次就烧一张券。

现在由**部署栈自己声明**（`wist-cred-stack` 的 `CRED_PEER_DIRS` →
`[onboarding] peer_dirs = "name=目录,name=目录"`），cred 启动时写进注册表：

- **只补空**：页面上存过的优先（人可能更清楚，且重启不应该改回去）；
- 声明了还没注册的系统：告警 + 跳过，不拦启动；
- 值不一致：告警，保留现有值；
- **加载期校验格式**：忘写 `=目录` / 名字为空 / 重复 / 带控制字符 → 启动就报，
  而不是变成一条“没生效的声明”。

写法：用逗号分隔的字符串而不是 TOML 数组 —— 这个值要穿过栈的模板变量，
数组得把引号也塞进模板，模板引擎一转义就坏了。

用例：`peer_dirs_are_parsed_into_pairs`、`a_malformed_peer_dir_fails_at_load_time`、
`a_peer_dir_with_control_characters_is_rejected`、`listing_the_same_auth_system_twice_is_rejected`、
`declared_peer_dirs_fill_only_the_empty_slot`（含未注册系统跳过 + 落盘）、
`seeding_the_same_value_again_is_a_no_op`（不重复 bump revision）。

> 升级注意：`[onboarding]` 是 `deny_unknown_fields` 的 —— 新版模板 + 旧版镜像会拒启，
> 两者必须一起升（栈 0.4.16 钉的就是本版）。

## [0.4.15-alpha] - 2026-11-04

### 新增：材料目录成了认证系统的属性（`install_dir`）

上一版只是把「护栏报错」改得好用了一点，但命令还是得人自己拼 `--dir` —— 那不对：
落点是这个系统的**事实**，该跟名称 / 收数地址 / 重启命令一样存下来。

- `POST /api/v1/peers/{name}/setup` 新增 `install_dir`（材料目录），随 peer 落 `state/peers.json`；
  `GET /api/v1/peers` 回显它。
- **签发时烘进脚本**：`INSTALL_DIR="${WIST_CRED_INSTALL_DIR:-<存的目录>}"`。
  所以页面给的那行 `curl … | bash` **裸跑就落对地方**，不必再补参数；
  命令行 `--dir` / 环境变量 `WIST_CRED_INSTALL_DIR` 仍然优先。
- 校验：单行、≤512 字节（无控制字符）—— 与 `config_path` 同一条口径。

web 侧（`wist-cred-web` 0.2.7）在「接入命令」面板加了「材料目录」输入框，
生成的命令自带 `--dir '…'`。

用例：`setup_fields_round_trip_and_reject_control_characters`（存 / 重开 / 清空 / 拒换行）、
`the_material_dir_is_embedded_so_the_bare_command_works`、
以及 e2e `a_stored_material_dir_makes_the_bare_command_work_inside_a_stack`
（起真 cred → 存落点 → 在栈根**不带任何参数**跑 → 必须落在 `identity/center/cred/cred.toml`）。

## [0.4.14-alpha] - 2026-11-04

### 修复：部署栈里的接入命令把人顶死了

在部署栈（栈根有 `sys-prj.yml` + `identity/`）里直接粘页面给的命令，脚本会硬失败 ——
护栏本身是对的（私钥不能进 `git status`），但报错只说「加 `--dir ./identity/<peer>` 重跑」，
而**管道进来的调用者没法“加个参数再跑”**：整条 `curl … | bash -s -- …` 得自己拼回去。

现在报错直接给**整条可粘的命令**，并且落点是按栈里的实际目录推的：

- `identity/` 下**只有一个**子目录 → 建议 `./identity/<那个>/cred`
  （正好是 `wist-center-stack` 的真实布局 `identity/center/cred`）；
- 多个或没有 → 退回 `./identity/<peer>`，并注明以该栈 README 为准。

仍然**不自动落盘**：猜错的话材料会放在消费方不看的地方，而那时券已经烧掉了。
失败仍然发生在登记之前（券可重跑）。

用例：单元 `stack_roots_refuse_identity_outside_identity_dir` 补了「必须带完整命令」；
新增 e2e `a_stack_with_one_identity_dir_suggests_the_dir_its_consumer_expects`
（造一个只有 `identity/center` 的栈 → 把报错里的建议原样重跑 → 必须成功且落在 `identity/center/cred/cred.toml`）。

## [0.4.13-alpha] - 2026-11-04

### 三轮 review 对 0.4.12 的补齐（同一条线，未发布就别留着）

| 问题 | 处置 |
|---|---|
| **种子导入绕过归一化** —— `peer.json`（`gen-pki.sh` 从 `CRED_PKI_PEERS` 写的）走 `into_peer`，只校验不归一，填裸 origin 照样「探活绿、推送 404」 | 第三条写入口也接上 `normalize_endpoint` |
| 路径字符集没约束（空白 / 控制字符） | 拒绝：这些字符会原样进推送请求、也进接入脚本 |
| `revoke` 的 404 静默当「已撤销」 —— 收数地址写错也是 404，那意味着 token 在对方那边**仍然有效** | 返回值不变（撤销必须幂等），但落一条 warn 点名这个歧义 |
| `DEFAULT_PUSH_PATH` 插错了位置，把 `origin_of` 的文档注释顶走了 | 位置修正 |
| 陈旧文档（`fill_endpoint` 早改名为 `report`；README 没写归一化行为） | 一并修正 |

新增用例：`a_path_with_whitespace_or_control_characters_is_rejected`、
`a_bare_origin_still_yields_the_host`、`a_stored_endpoint_that_is_not_a_url_does_not_block_startup`、
`a_seed_with_a_bare_origin_is_normalized_on_import`、
`a_404_points_at_the_missing_push_path`、`other_failures_keep_the_plain_message`。

## [0.4.12-alpha] - 2026-11-04

### 修复：收数地址少了路径 —— 「探活绿、推送 404」

`endpoint`（X 的收数地址）在两个地方用，口径本来就不一样：

| 用途 | 取值 |
|---|---|
| 心跳探活 | `origin` + `/healthz`（`probe_url` 会把路径剥掉） |
| 推送 register / revoke | `POST endpoint` **原样** |

而校验只看了 scheme + authority，所以 `https://host:3103` 这种只给 origin 的写法
**存得进去、探得活，但每条推送都打到根路径 → `404 Not Found`**，报错里也没有任何线索。
本地联调时就这么坑了一次（凭据建出来了但没送到，只能 `redeliver`）。

现在：

- **落库前归一化**（`create` / 接入上报 `report` / 改地址 `set_endpoint` 三条写路径统一）：
  没有路径或只有 `/` → 补上默认收数路径；**已经有路径就原样保留**（X 可以把 listener 挂在别处）。
  尾斜杠会被去掉（axum 的精确路由不认尾斜杠）。
- **加载旧存储时也迁移一次**：升级前就存进去的裸 origin 会被补上路径并回写，
  不用重跑接入命令。
- **推送 404 的报错点名原因**：直接说 endpoint 没命中收数路由、应该带上哪个路径。

默认收数路径常量复制了一份（服务二进制不引 `wist-cred-peer`，它只是示例验证方的 dev-dependency），
并由 `default_push_path_matches_the_peer_crate` 钉住两边一致。

新增用例：`a_bare_origin_gets_the_push_path`、`a_trailing_slash_is_trimmed_but_an_explicit_path_is_kept`、
`set_endpoint_normalizes_a_bare_origin`、`report_normalizes_a_bare_origin`、
`a_stored_bare_origin_is_migrated_on_open`、`default_push_path_matches_the_peer_crate`，
以及 API 层的 `an_endpoint_posted_without_a_path_comes_back_normalized`。

## [0.4.11-alpha] - 2026-11-03

### 新增：真正跑脚本的端到端测试（`tests/onboarding_e2e.rs`）

之前所有测试都只断言“渲染出来的文本”，于是运行时才有问题的那一类全部漏掉：
`$VAR（` 被 bash 吃成变量名、在部署栈里落错目录、中途崩了却返回成功。

现在起一个真 cred（真 CA + axum），用 `curl` 取脚本、用 `bash` 执行，看磁盘上留下了什么：

- `happy_path_writes_materials_and_cred_toml`：材料 + `cred.toml` 落盘，内容对；
- `stack_root_refuses_outside_identity_and_keeps_the_ticket`：栈里不带 `--dir` 拒绝，
  而且**券还能重跑**（失败发生在登记之前）；
- `config_outside_the_material_dir_is_refused`：跨目录写 `cred.toml` 拒绝。

测试里固定 `LC_ALL=en_US.UTF-8` —— 那个 `$VAR（` 的坑**只在 UTF-8 locale 下复现**，
C locale 会假绿（已做变异验证：改回 `$CRED_FILE）` 三个用例全红）。

### 修复：脚本中途失败却返回退出码 0

bash 3.2（macOS 自带）在存在 `EXIT` trap 时，会把 `set -u` 展开失败这类中断记成 **0**（
连 trap 里的 `$?` 都是 0）。表现：错误打了、文件写了一半、`bash join.sh` 却“成功”。

现在用显式的“跑完了”标记兜底：只有走到最后 / 显式 `die` / `--help` 才允许 0，
否则一律非零。另新增一条单测钉住 **`cleanup` / `trap` 只能各一个**
（重复定义会让后一个覆盖前一个，兜底静默失效）。

## [0.4.10-alpha] - 2026-11-03

### 变更：部署栈里把身份落点改成**硬失败**

0.4.9 只警告，现场仍然在栈里直接跑（不带 `--dir`）—— 结果 `./wist-cred/<peer>/` 下又出了一套私钥，
而 `identity/center/cred/` 里已经有一套：两套私钥、其中一套在 `git status` 里。

现在在部署栈里（栈根有 `sys-prj.yml` + `identity/`）而落点不在 `identity/` 下时，**登记之前就退出**：

```
这是部署栈：身份材料必须落 ./identity/<peer>（现在指向 ./wist-cred/wist-center）
  处置：用同一条命令加 --dir ./identity/<peer> 重跑（券还没用掉）；
        确实要放别处：WIST_CRED_ALLOW_UNSAFE_DIR=1 bash -s -- …
```

两个关键点：失败的时点在前置检查（**券不会被烧掉**，同一条命令加 `--dir` 就能重跑）；
确实要放别处时用环境变量显式放行。

## [0.4.9-alpha] - 2026-11-03

### 新增：部署栈里的落点警告

`./wist-cred/<peer>` 只是脚本给非 root 用的默认值，不是约定。在部署栈里（栈根有
`sys-prj.yml` + `identity/`）它**不被 `.gitignore` 挡住** —— 一行 `git status` 就能看到 `server.key`。

现在脚本会当场提醒：

```
⚠ 当前目录是一个部署栈：身份材料建议用 --dir ./identity/<peer>
  （identity/ 进 contract/备份且被 .gitignore 挡住；其它目录里的私钥会被 git 看到）
```

不拦：临时跑一次也合理；但得让人知道 `identity/` 才是它的位置。

## [0.4.8-alpha] - 2026-11-03

### 修复：`$VAR` 紧跟全角标点 → bash 把它吃进变量名

现场跑到 `cred.toml ✓（…）` 时：

```
bash: line 305: CRED_FILE（: unbound variable
```

原因：`set -u` + UTF-8 locale 下，bash 把 `$CRED_FILE（` 里的全角括号当成了变量名的一部分。
已把两处改成 `${VAR}`：

- `say "cred.toml ✓（${CRED_FILE}）"`
- `die "未知参数：${1}（-h 看用法）"`

### 测试

新增 `script_never_puts_a_bare_variable_next_to_wide_characters`：扫渲染结果里每个 `$`，
只要变量名后面紧跟非 ASCII 字符就失败 —— 这类错 shellcheck 不会报，只能靠这条钉住。

## [0.4.7-alpha] - 2026-11-03

### 修复：cred.toml 的三个真问题（review 第一/二遍）

1. **没下发签名公钥也会写 `require_signature = true`** —— 验证方会拿一个不存在的
   `issuer-signing.pub` 去验签，然后拒绝一切授权记录（比“不验”更难查）。
   现在只有真下发了公钥才写这两行；否则留成注释并说明原因。
2. **`cred.toml` 被挪出材料目录时相对路径会指到虚处**。
   现在强制同目录（`--dir` 换整个目录），并在错误信息里说清楚。
3. **`--config` 指到目录 / 父目录不存在**时 `mv` 会静默做怪事（把文件搬进目录）。
   现在先判目录 + `mkdir -p`。

### 变更：cred.toml 正文改由服务端渲染

以前正文在 bash 里用 heredoc 拼（条件分支没法测，写错一处整份不可用）。
现在 `render_script` 里的 `cred_toml()` 生成正文，脚本只负责 `cat > … <<'EOF'` 原样落盘。

- 字段名 `issuer_public_key` → **`issuer_public_key_file`**（它是路径，不是公钥本身）。
- 角色为空时**不写** `roles = []`（空数组在有些消费方 = 一个角色都不发），留成注释。
- 正文里补一句“相对路径按本文件所在目录解”。
- 删掉死变量 `AUDIENCE`（`shellcheck SC2034`）。

### 测试

- `script_writes_a_uniform_cred_toml`：正文在、没有 `[ctrl.*]`、同目录约束在。
- `cred_toml_only_requires_signature_when_the_key_is_shipped`：有/无公钥两种分支。
- `cred_toml_carries_reported_roles_when_any`：有角色写数组、没角色不写空数组。
- 共 118 passed；模板过 `shellcheck -S warning`。

## [0.4.6-alpha] - 2026-11-03

### 变更：接入不再改目标程序的配置，改产出一份统一的 `cred.toml`

以前脚本会把 `[ctrl.credentials]` / `[ctrl.tls]` 片段写进“目标程序自己的配置”。
问题是：**每个程序的 schema 都不一样**（center 是 `[credentials]` 且 TLS 并进去，ingest/console 又各不相同），
脚本既不知道、也不该知道；而栈部署的配置还是 localize 渲染的，写进去会被覆盖。

现在只产出一份**与程序无关**的文件，落在材料目录里（默认 `<dir>/cred.toml`）：

```toml
[identity]
cert      = "server.crt"      # 相对本文件所在目录
key       = "server.key"
client_ca = "client-ca.pem"

[verify]
audience          = "wist-center"
allowed_issuers   = ["wist-cred"]
require_signature = true
issuer_public_key = "issuer-signing.pub"
```

- 程序启动时加一行 `--credentials <cred.toml>` 指过来即可（服务侧支持随后接入）。
- 相对路径按**文件所在目录**解 ⇒ 把整个材料目录一起挂进容器就行，不用关心宿主机路径。
- 不再修改、不再备份目标程序自己的配置文件；`--config` 现在只是“把 cred.toml 放到别处”。
- 脚本末尾直接打印下一步：挂目录 → 加 `--credentials` → `gops run stop && gops run start`。

## [0.4.5-alpha] - 2026-11-03

### 修复：参数缺值时的报错不再只给一句“需要一个值”

现场把 `--config` 写成光杆（`| bash -s -- --config`），只得到 `--config 需要一个值`，
还得自己去翻用法。现在每个选项缺值时都直接给出**完整可粘贴的写法**：

```
--config 需要一个值（例如：bash -s -- --config /etc/x/app.toml）
--restart 需要一个值（例如：bash -s -- --restart 'systemctl restart x'）
```

（`--dir` / `--host` / `--advertise` / `--roles` / `--cacert` / `--endpoint` 同样处理。）

## [0.4.4-alpha] - 2026-11-03

### 修复：手动补参数的提示写错了语法

现场按提示写成 `curl … | bash --config`，被 bash 当成自己的参数拒掉：`--config: invalid option`。
管道执行时参数必须走 `-s --`：

```
curl -fsSLk '<url>' | bash -s -- --config /etc/x/app.toml
```

- 脚本打印的提示改成**先推页面的「接入落点」**（保存后重签一条自带参数的命令），
  再给出手动形式的准确写法（带 `-s --`）。
- `--help` 里补一段说明为什么必须 `bash -s --`。
- 测试：提示里必须出现 `bash -s -- --config`，且不得再出现旧句式（115 passed）。

## [0.4.3-alpha] - 2026-11-03

### 新增：接入命令自带「接入落点」

以前接入脚本只打印配置片段，要真写进配置得**回头重新开一张券**带 `--config` —— 面子上很难看。
现在把落点存在**认证系统**上（与 `host` / `roles` 同类事实），签发时直接烘进脚本：

- `POST /api/v1/peers/{name}/setup`：`{config_path, restart_cmd}`（两者皆可选，`null` = 清空）。
- 签发出来的脚本不再需要任何参数：`CONFIG_FILE` / `RESTART_CMD` 以内嵌默认值出现，
  命令行 `--config` / `--restart` 仍可覆盖；不配则回到旧行为（只落材料 + 打印片段）。
- 校验：两个字段都必须是**单行**、无控制字符、≤ 512 字节；重启命令是脚本里的单行赋值，
  换行会把后面的内容变成新命令。脚本侧仍走单引号字面量转义。
- 页面（≥ 0.2.3）在「接入命令」面板里可填可改；改完点「保存并更新命令」会自动重签一张券。

### 注意

- **栈部署的系统（center / ingest）不要填 `config_path`**：它们的配置由 localize 渲染、只读挂载，
  脚本写进去会被下一次渲染覆盖 —— 那些系统改模板。

## [0.4.2-alpha] - 2026-11-03

### 修复：接入脚本里的登记地址丢端口

- 现象：在 `https://cred…:4444` 下跑接入命令，取脚本、生成密钥都成功，最后一步登记拿到 **404**。
- 原因：脚本里的 `ENROLL_URL` 是 cred 按请求头拼的绝对地址，而入口 nginx 用的是
  `proxy_set_header Host $host` —— **`$host` 不带端口**，于是拼成 `https://cred…/enroll/<券>/certificate`，
  机器把 CSR 打到了 443 上（那里不是 cred，所以是空体 404，而不是券过期的 410）。
- 新增 `[server].public_base_url`（如 `https://cred.example.com:4444`）：配了就原样用它，
  不配才回落到请求头。与网关的 `[server] public_base_url` 同一个口径。
- 加载期校验：必须是绝对 `http(s)` URL；末尾 `/` 会去掉（否则拼出 `//enroll/…`）。
- 部署侧配合：`wist-cred-stack` 把 nginx 的 `/enroll/` 改成转发 `$http_host`（兜底），
  并在 localize 时用 `WEB_DOMAIN` + `WEB_HOST_PORT` 渲染 `public_base_url`。

## [0.4.1-alpha] - 2026-11-03

### 修复：接入脚本不再要求 root

- 以前不管 `--dir` 指到哪，脚本开头都 `[[ "$(id -u)" == "0" ]] || die`，在容器栈目录下
  跑必须先 sudo（`wist-cred-stack/dev/svc.sh` 甚至为此伪造了一个 `id`）。
- 改为**只看目录可不可写**（`mkdir -p` + `[[ -w ]]`）。默认目录按身份取：
  root → `/etc/wist/<peer>`（systemd 部署的老行为不变），普通用户 → `./wist-cred/<peer>`。
- `--dir` / `WIST_CRED_INSTALL_DIR` 仍然优先；错误提示直接给出三种出路。

### 变更：接入面改成语义化的路径（破坏性，但券 ≤ 1h）

| 旧 | 新 |
|---|---|
| `GET  /api/v1/onboarding/peers` | `GET  /api/v1/peers` |
| `POST /api/v1/onboarding/peers` | `POST /api/v1/peers` |
| `POST /api/v1/onboarding/peers/{name}/endpoint` | `POST /api/v1/peers/{name}/endpoint` |
| `POST /api/v1/onboarding/peers/{name}/script` | `POST /api/v1/peers/{name}/enrollment-tickets` |
| `GET  /onboarding/script/{token}` | `GET  /enroll/{token}/join.sh` |
| `POST /onboarding/enroll/{token}` | `POST /enroll/{token}/certificate` |

- 划法：`/api/v1/peers*` 是**人在管理面**对资源做的事；`/enroll/{token}/*` 是**机器拿着券**
  兑换的具体产物。两套鉴权不同，路径上也分得开；`script` 是实现名、`onboarding` 是过程名，
  两者都不该当资源名。
- 机器面**不留别名**：券寿命 ≤ 1h 且一次即废，升级窗口内的在途链接最多失效一小时。
- 管理面 `/api/v1/onboarding/peers*` 保留**一版别名**：cred 与 cred-web 是两个镜像，
  灰度期页面可能还在调旧路径；下个版本删。
- 入口反代的白名单路径同步从 `/onboarding/` 改为 `/enroll/`（`wist-cred-stack` 侧）。

### 升级注意

- `wist-cred-stack` ≥ 0.4.1（nginx 的白名单路径跟版）；`wist-cred-web` ≥ 0.2.1（调新路径）。
- 已经生成、尚未使用的接入命令在升级后会 404，回页面重新生成一条即可。

## [0.4.0-alpha] - 2026-11-03

### 新增：授权记录签名（Ed25519）

- `[issue].signing_key`：授权记录的签发私钥（PKCS#8/PEM，推荐 Ed25519）。
  推送 `register` 时对整条授权内容签名；`revoke` 也对“已撤销的记录”重新签名。
- 签名覆盖：凭据指纹、程序名、角色、资源、受众、有效期、版本号、撤销状态。
  验证方改任何一项都无法通过验签（收到的和磁盘上加载的各验一次）。
- 接入脚本追加下发 `issuer-signing.pub`（裸 32 字节 hex 公钥）——验证方只拿公开材料，
  私钥永远不出 cred。
- 示例验证方新增 `--issuer-public-key <hex>` / `--issuer-public-key-file <path>`：
  给了就开验签；`wist-cred-stack` 的 demo peer 已接上（缺文件时降级为不验签并提示）。
- `scripts/gen-pki.sh` 首次运行生成 `identity/cred/signing.key`（已存在不重签）；
  `scripts/init-cred.sh` 也会补生成，并派生公开的 `signing.pub`。
- 私钥文件被 group/others 可读时启动期告警（建议 `0600`）。
- 没配 `signing_key` 时仍可签发，但推送的是未签名记录：验证方开了 `require_signature`
  会拒收，启动日志会明确告警。

### 升级注意

- 配合 `wist-auth 0.3` / `wist-cred-peer 0.2`。
- **验证方要先升**（peer 0.2，先保持 `require_signature = false`），再升 cred，最后开启验签：
  peer 0.1 的撤销请求体是 `deny_unknown_fields`，新 cred 多发的字段会被旧验证方拒掉。
- 已有验证方需要**重新跑一次接入命令**，把 `issuer-signing.pub` 补下来；旧记录没有签名，
  开启验签后会被丢弃，需要在 cred 页面「重推」。

## [0.3.0-alpha] - 2026-11-03

### 新增：示例验证方（`wist-cred-example` 镜像）

- `examples/peer_example.rs`：一个真的双向认证验证方（收 register/revoke、自己存摘要表、心跳、
  联调时的 `POST /verify`），依赖 crates.io 上的 `wist-cred-peer` —— 下游接入的样板。
- **自己的镜像**：`wist-cred:vX.Y.Z-example`（同一个包名 + `-example` 后缀，ghcr / TCR 双推）。
  生态惯例是一个镜像一个二进制，所以**不**把它塞进服务镜像；名字用 tag 后缀而不是另开包，
  是因为 GHCR 只允许推本仓同名包。
- release tarball 里也带 `wist-cred-example` 二进制（不想用容器时直接跑）。

## [0.2.0-alpha] - 2026-11-03

### 新增：人机面的验证改由本服务自己做（`mode = "token"`）

以前人身份由内网反代注入 `x-wist-operator`（浏览器 basic auth 弹窗，页面上没有登录框、
没有登出，也不属于产品）。现在多一个模式，发布态用它：

- `mode = "token"`：页面输口令 → `Authorization: Bearer <口令>` → **本服务验**；
  配置里只写 `admin_password = "${SEC_CRED_WEB_PASSWORD}"`，加载时算成 `sha256`、明文丢弃。
  错误码与 gateway 管理面逐字一致（`missing_admin_bearer_token` / `invalid_admin_bearer_token`），
  页面一套 401 处理能用两处。
- 审计里的发起人：`admin:<sha256(口令) 前 12 位>`（与 gateway 的 `admin_actor()` 同形）。
- `mode = "ingress"` 保留（开发态 / 已经有入口认证的场合）。
- 加载期新增约束：`token` 模式必须有口令（缺失 / 展开不出来都拒启）；
  S1（不得绑 unspecified 地址）对两种模式都生效。
- 依赖：`wist-auth`（`bearer_token` / `token_matches` / `sha256_hex`），不再自己写比对。

### 修复（自查）

- **接入面（取脚本 / 登记）不能因为 `trusted_peers` 为空就全 401**：以前那里是“空 = 全拒”，
  而 `ingress` 模式又强制非空，所以看不出来；`token` 模式下 `trusted_peers` 是可选的，
  不统一就会出现“人机面能用、取接入脚本 401”的隐形故障。现在两处用同一个 `peer_denied()`：
  **空 = 不限**。
- `admin_password` 写在非 `token` 模式下 → **拒启**（写了但不生效比写错键更危险）。
- 口令两端带空白 → **拒启**（两端都会 trim，否则永远对不上）。
- 错口令的 warn 日志带上对端地址（不记口令）。

### 升级注意

- 页面必须跟 `wist-cred-web` ≥ 0.2.0：旧页面不会带 `Authorization`，只会看到 401。
- 弹部署栈请先写好 `cred_web_password`（栈的 `wist-cred-stack` ≥ 0.2.0 已跟进配置）。

## [0.1.1-alpha] - 2026-11-03

### 变更

- **镜像发布到腾讯云 TCR**：`dy-sec.tencentcloudcr.com/cloud/wist-cred:<tag>`，
  amd64 / arm64 多架构，部署侧从那里拉取。GitHub Release 上的 Linux tarball 不变。

## [0.1.0-alpha] - 2026-11-03

首个可部署版本：为程序签发**访问凭据**（明文只出现一次、服务端只存摘要），把摘要推给验证方，
并支持一键把验证方接进双向认证。

### 新增

- **凭据签发与撤销**：`POST /api/v1/credentials` 为程序创建凭据；明文只在响应里出现一次，
  服务端只保留 `sha256` 摘要。支持查询、幂等撤销，以及**重新投递**（投递失败或对方登记表
  丢了时补推一次，不改任何字段）。
- **镜像随 tag 发布**：`v*.*.*` 标签触发构建，多架构（amd64 / arm64）镜像推送到
  `ghcr.io/dayu-sec/wist-cred:<tag>`，同时附 Linux tarball（含 `config.example.toml`）。
- **认证系统注册表**：验证方在页面上新建即可生效，不用改配置、不用重启。它的证书主机名、
  收数地址由接入时自己上报；**角色表也由它自己声明**，签发时只能从那张表里选。
- **一键接入**：为某个认证系统生成一条可直接粘贴的 `curl … | bash` 命令。
  **私钥全程不离开对方机器**，只上交证书签名请求；命令 15 分钟有效、登记一次即作废。
- **可联通探测**：按周期用双向证书探对方，页面能看到 在线 / 不通 / 未探测 与延迟。
  证书过期、链不对、时钟偏移都会在推送失败之前先暴露出来。
- **签发策略**：`GET /api/v1/policy` 给出有效期上限（普通 / 应急），页面据此把超限选项
  标出来 —— 选「1 年」被静默压到 30 天是不应该发生的。
- `examples/closed_loop.rs`：签发 → 登记 → 验证 → 撤销 → 再验证 的完整闭环示例，可当接入参考。

### 变更

- **破坏性**：配置里的 `[[issue.targets]]` 被移除，推送目标改为认证系统注册表 + 一套共用身份。
  推送目标现在是运行期实体，写死在配置里必然与注册表脱节。
- 凭据的 `subject`（调用方身份）变成可选：页面不再问它，不给时用受众名填充；脚本仍可显式指定。
- **角色只认注册表**：一个都没登记时直接拒签（而不是让页面手填），避免签出一把
  「对方永远验不过」的钥匙。对方重新接入并声明新角色时，角色表随之更新。

### 安全

- **只信任自己的 CA**：推送通道只接受本平台 CA 签发的服务端证书 —— 某张证书被公共 CA
  信任，并不足以让它拿到凭据。
- **接入命令里没有任何私钥**；接入券是一次性随机值（分钟级有效、兑现即废），
  公开端点的失败响应不区分「没券 / 过期 / 已用」。
- 管理面要求操作者身份头 + 来源地址白名单；监听地址不得绑定全网卡，否则拒绝启动；
  来源地址白名单写错也在启动时就报错，而不是变成「所有人都 401」。
- 凭据文件 `0600`，写入走临时文件 + rename。

### 修复

- 接入脚本里的参数按 shell 字面量转义，地址 / 角色只接受安全字符集 —— 接入方上报的内容
  不能变成签发方宿主机上的命令。
- 上报值不合法（主机名 / 地址 / 角色）时不再浪费一次性接入券。
- 注册表写盘失败时回滚内存状态，不会出现「接口报错、内存里却已经有这条」或「重试撞冲突」。
- 签发时先归一化角色（去空白 / 去重 / 限字符集），避免 `" read "` 这种值发出去后被对方裁掉、
  变成一把静默少权限的钥匙。
- 撤销广播并发进行：一个响应慢的验证方不再把整次撤销拖成多倍超时；心跳也不会把旧地址的
  探测结论写回到刚改过地址的系统上。
- 受众有收数地址、而本部署没配推送时**拒绝签发**，不再「假装发出去了」。
- `purpose` / `subject` / `audience` 加上长度上限，一次请求不能把兆级内容写进表和日志。
