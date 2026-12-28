# 第六阶段部署与升级验收

[启动依赖](../README.md#本地跑通) · [账号和轮换](STAGE3.md) · [签名发布](STAGE4.md) · [恢复和容量](STAGE5.md) · [上线评审](PRODUCTION_READINESS.md)

首次接入请从[现场接入与日常操作速查](FIELD_GUIDE.md)开始。新版候选包的 `server/` 目录附带 `ops.py` 和 `FIELD_GUIDE.md`。先在受信环境完成服务端包验签，再使用其中的工具。

当前版本为 Agent `0.2.3`。服务端使用第 15 项迁移，设备消息继续使用 MQTT v1。首次安装可启用[一次性激活](AGENT_ENROLLMENT.md)。**升级服务端前先改造部署方确认流程。** 旧的 `OPS_BROKER_EVIDENCE` 文本编号不能通过 `confirm`。设备不持有数据库口令、部署管理凭据或签名密钥。

## 本地复跑

以下脚本只管理自身创建的临时进程和数据库。需要普通 Linux 用户、Python 3.10+、PyYAML、jsonschema、OpenSSL 3、Mosquitto 2、PostgreSQL 16 的服务端及客户端程序，包含 `pg_basebackup`。服务端和测试 Agent 均使用回环地址。每个 Agent 是独立进程，有独立台账、客户端证书、连接序号及本地 SQLite。

```bash
cargo build --workspace --locked
python3 scripts/demo.py --stage6 --check-contracts
```

默认启动 32 个 Agent，恢复后再观察 30 秒。`OPS_TEST_DEVICES` 范围为 1 至 512，`OPS_TEST_SOAK_SECS` 为 0 至 43200 秒。按测试机内存、进程数和临时空间逐步增加规模。加 `--keep` 保留演练后的控制台。若已安装 HAProxy 2.8，可加测回切和热备接管。当前工作区在 `target/demo-tools` 缓存了 HAProxy 与 QEMU 用户模式程序，脚本优先使用 PATH 中的工具。新环境可安装 `haproxy`、`qemu-user` 和 `libc6-arm64-cross`。

```bash
OPS_TEST_PROXY=1 OPS_TEST_DEVICES=128 OPS_TEST_SOAK_SECS=90 \
python3 scripts/demo.py --stage6 --check-contracts
```

[演练脚本](../scripts/stage6.py) 会停止临时主库、提升备库，停止测试 Broker，并在每台设备本地找到已缓存的历史窗口后启动备用 Broker。Agent 重连等待时间按指数增长，每次在当前上限的 50% 至 100% 间随机取值，上限最多 60 秒。先比对缓存 ID 是否已从设备队列移除、是否都能在新主库补传记录中找到，再检查所有设备恢复实时上报。启用代理时再启动原 Broker，验证连接迁回，随后关闭原 Broker 验证备用节点接管。日志里的主动断开、连接拒绝、已吊销证书拒绝及切库期间的依赖报错属于故障注入过程。以退出码、每步 PASS 和数据核对为准。

## 企业身份

- 生产服务单元使用 `ops-server serve-enterprise`，要求显式设置 HTTPS 的 `OPS_CONSOLE_ORIGIN`、`OPS_OIDC_CONFIG` 和独立 `OPS_METRICS_TOKEN`，清除 `OPS_SESSIONS`。缺少身份配置或启用回环测试模式时拒绝启动。原 `serve` 仍供兼容联调使用。
- 复制[登录样例](../deploy/oidc.example.json)，按[企业登录说明](STAGE5.md#企业登录)登记回调、成员映射、客户端和强制 MFA。内网 HTTPS 发行方可增加 `ca_file`，指定一个受信 CA 的 PEM 文件。该客户端仅信任指定 CA。`public_key_file` 为验签公钥，与 HTTPS 根证书用途不同。
- 发布前在每个节点执行 `ops-server oidc-check`。按 [OpenID Connect Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html) 读取固定发行方下的元数据，核对发行方、授权和令牌端点，检查是否声明授权码、S256、RS256 和 `client_secret_basic`。不提交客户端密钥，不自动导入发现的密钥或地址。未声明所需能力也会导致预检失败，需要同身份管理员核实。
- 轮换时在旧公钥之外增加 `next_public_key_file`，先统一发布双公钥配置，验证新旧登录，等旧令牌完全退出后将新公钥转为主公钥并去掉备用项。配置、公钥或 CA 变化会改变会话来源标识，所有副本应协调切换。真实租户仍要验证 `amr` 含 `mfa`、`auth_time`、回调白名单、退出、禁用用户和高风险操作的再次认证。
- 本机验收用测试 CA 签发 HTTPS 证书，在两个实例间完成回调。覆盖元数据不一致、静态或密码入口、缺少 MFA、过期、错误发行方、回调重放和新公钥验签。企业租户凭据未接入。

## 吊销与轮换

自动激活的公网设备使用[同代证书续期与自动吊销](AGENT_ENROLLMENT.md)。以下流程用于人工预置的设备、代次变更及多 Broker 的独立证明。

本阶段的部署工具面向单一直接签发客户端证书的 CA、完整 CRL 和精确 Mosquitto ACL。客户端叶证书主题仅含 CN，首代为 `dev_` 加 32 位小写十六进制字符，后续为设备编号加 `.e代次`。中间 CA 链、增量 CRL、多发行方和第三方动态 ACL 插件需要对应适配。

1. 完成[轮换申请或紧急隔离](STAGE3.md#证书轮换与紧急吊销)。从凭据记录取得待确认撤销的完整代次和序号。由企业 PKI 吊销旧证书，导出有效 CRL。在部署侧留存公共证书，私钥不进入平台。
2. 复制[证据请求样例](../deploy/rotation.example.json)。`active` 是这组 Broker 上全部应放行设备到有效代次的映射。示例只含一台演示设备，禁止直接覆盖真实 ACL。登记原始 `change_id`、工单引用及撤销叶证书。`rotate` 必须提供 `replacement`，`quarantine` 或 `disable` 必须省略它，并从清单移除目标设备。
3. 在部署侧渲染并复核完整清单差异，使用新的输出文件。下面的清单提取示例需要 `jq`。每个设备只有三个精确上报主题和一个回执读取主题。将 ACL 和 CRL 同步到主备两端，核实当前连接已断开，旧证书在所有监听器都被拒绝，新证书能正常握手。已建立的连接需要单独处理。参考 [Mosquitto 的身份和访问策略配置](https://mosquitto.org/man/mosquitto-conf-5.html)。

```bash
jq '.active' request.json > inventory.json
python3 scripts/authority.py acl inventory.json acl.next
```

4. 完成实际核查后，更新请求的 `acl_file` 指向已核对的生效文件，将 `connections_drained` 置为 `true`。在独立受信环境签发证据。工具使用 [OpenSSL 证书校验](https://docs.openssl.org/3.0/man1/openssl-verify/) 逐张检查客户端证书、CRL 签名和有效期、撤销原因返回码、替换证书及 ACL 内容。私钥为独立的 Ed25519 部署证明密钥，和 CA、程序发布密钥分开保管。

```bash
python3 scripts/authority.py sign request.json /secure/broker-attestor.key /secure/new-proof
```

5. 传递 `statement.json` 和 `statement.sig`。在受保护的管理环境预置可信签名公钥与签发 CA，勿从待验文件自行选择信任根。沿用 `DATABASE_URL`、`OPS_ORG_ID`、`OPS_DEVICE_ID`、`OPS_CHANGE_ID`。轮换还需 `OPS_CERT_SERIAL` 为新叶证书序号。

```bash
export OPS_BROKER_PUBLIC_KEY=/etc/remote-ops/attestor.der
export OPS_BROKER_ISSUER=/etc/remote-ops/issuer.crt
export OPS_BROKER_EVIDENCE_FILE=/secure/new-proof/statement.json
export OPS_BROKER_SIGNATURE=/secure/new-proof/statement.sig
ops-server confirm
```

签名公钥为 Ed25519 SPKI DER。签发 CA 按文件字节核对摘要。证据最长有效 10 分钟，且不超过 CRL 生效截止时间。[服务端验证](../apps/server/src/evidence.rs) 绑定组织、设备、待办变更、类型、撤销集合和替代证书。失败保留隔离状态，成功在同一事务确认并留存审计摘要。**连接已清退由授权部署人员证明。** 服务端没有企业 CA 或 Broker 的管理员凭据。隔离测试会实际重启自建 Broker，并校验已吊销证书收到 TLS 撤销告警。

## 高可用部署

| 层次 | 对应配置和边界 |
| --- | --- |
| 管理服务 | 每台主机运行[服务单元](../deploy/ops-server.service)，按[环境样例](../deploy/server.env.example)配置独立回环端口。外部 HTTPS 代理转给当地服务，实例共用数据库和同一个公开来源。数据库租约只选出一个 MQTT 接收者 |
| 数据库 | PostgreSQL 16 流复制。生产需要独立仲裁及旧主隔离。若采用 Patroni，[代理样例](../deploy/ha/haproxy.cfg) 使用 [Patroni 主节点检查](https://patroni.readthedocs.io/en/latest/rest_api.html) 确认写入口。管理端口只允许受信健康检查。证书 SAN 覆盖稳定数据库域名，客户端启用完整主机名校验 |
| MQTT | [Broker 样例](../deploy/ha/mosquitto.conf) 使用相同 CA、CRL 和 ACL，各自持有包含服务域名的独立证书。客户端与接收服务必须经过同一有效入口。避免两台互相独立的代理同时把流量送到不同 Broker |
| 代理 | 采用一个有效 VIP。替换文档地址，运行 `haproxy -c -f deploy/ha/haproxy.cfg`。TCP 透传，主节点恢复后清退备用连接，见 [HAProxy 配置手册](https://docs.haproxy.org/2.8/configuration.html)。四层探活只反映端口状态，需要叠加订阅、数据新鲜度、证书和应用回执监控 |
| 定时维护 | 只在一个指定节点配置[定时器](../deploy/ops-maintenance.timer)和[维护服务](../deploy/ops-maintenance.service)。独立账号和 `maintenance.env` 仅用于续建分区和汇总。删除数据仍需独立授权和显式指定日期 |

数据库演练用 `pg_basebackup -R` 创建物理备库，检查 WAL 已回放到备份之后的测试写入点，停止旧主并核查退出后提升备库，切换临时 Unix 套接字路径。验证原 HTTP 服务进程继续访问数据库和处理有效会话。正式切换须先完成旧主隔离，核查复制位置、可接受的数据缺口和新主可写状态，再重新建立备库，参见 [PostgreSQL 16 故障切换](https://www.postgresql.org/docs/16/warm-standby-failover.html)。本轮没有在真实 Patroni 集群执行自动选主。

## 构建与交付

[持续集成脚本](../scripts/ci.sh) 串行运行 Rust 检查、签名交付测试、代理及监控规则检查、常规回归和第四至六阶段联调。[GitHub Actions 工作流](../.github/workflows/remote-ops.yml) 在推送和 PR 时验收，手动运行时才额外生成无生产签名的候选文件。当前工作区未连接 Git 远端，未触发托管流水线。

Linux x86_64 构建机需要 Rust 目标 `aarch64-unknown-linux-gnu` 和 `x86_64-pc-windows-gnu`、对应 GNU 交叉工具链和 Python。目标包分开产出。每次指定全新的输出目录。构建机不接触生产私钥。

```bash
bash scripts/candidates.sh target/candidates-0.2.3
(cd target/candidates-0.2.3 && sha256sum -c SHA256SUMS)
```

**同一个版本只批准一组确定的文件字节。** 即使源码相同，重复链接也可能改变 Windows PE 文件摘要。留存不可变归档，登记、部署和回退都使用验收过的同一包。`target` 下的本地文件会随 `cargo clean` 清除。校验和只防止意外损坏，生产信任来自受保护的签名公钥。

### Agent 包

每个目标目录包含 `agent.zip`、`bundle.json` 和 `agent.manifest`。压缩包包含相应程序、配置示例及 Linux 服务模板或 Windows 环境示例，不含设备身份。受信签名环境复核后分别签名，签名操作示例如下。

```bash
openssl pkeyutl -sign -rawin -inkey /secure/release.key -in bundle.json -out bundle.sig
openssl pkeyutl -sign -rawin -inkey /secure/release.key -in agent.manifest -out agent.sig
```

使用受信工具副本在安装端校验摘要、架构、版本、固定文件清单和两份签名。输出目录必须不存在。示例中的 `source` 指向单个目标的已签名目录。

```bash
python3 scripts/distribute.py stage linux_arm64 0.2.3 source /etc/remote-ops/release.der /srv/staging/new-agent
```

登记时使用解出的程序和独立的 `agent.sig`，经[发布审批和部署准备](STAGE4.md#一次发布)再核对导出文件、程序摘要与 `profile.json`。安装人员按[服务部署指南](STAGE2.md)切换程序和重启，保留原身份与状态目录。只有新的完整遥测和连续健康观察通过后才完成发布。回退遵循[单台签名回退](STAGE5.md#单台签名回退)。

### 服务端包

在签名环境用独立服务端发布密钥签署根目录的 `SHA256SUMS`，将签名作为外部文件传递。从可信工具目录执行 [stage_server.py](../scripts/stage_server.py)，不要直接执行未经验证的候选包内的脚本。使用由管理人员持有且组和其他用户不可写的本地目录。先在非活动节点校验，再明确切换。

```bash
python3 scripts/stage_server.py candidates sums.sig /etc/remote-ops/controller.der /opt/remote-ops
python3 scripts/stage_server.py candidates sums.sig /etc/remote-ops/controller.der /opt/remote-ops --activate
```

已经暂存过的版本会再次校验文件内容和清单。发现额外文件、符号链接或组及其他用户可写的成员时拒绝切换。`--activate` 原子替换 `current` 符号链接，不修改数据库或重启正在运行的进程。保留上一版本。更新前先核对迁移和备份、外部签名工具、CA 及身份配置。摘除一个节点，切换链接，复核服务单元和配置，用服务管理器重启。验证 `/livez`、`/readyz`、企业登录、审计写入与新鲜遥测，恢复流量再更新下一节点。验收失败时停止推进，仅在数据库兼容的情况下切回已批准的旧服务端。

## 跨平台演练

[平台脚本](../scripts/platforms.py) 读取 `target/test-releases/0.2.1/<平台>/ops-agent` 或 `ops-agent.exe`，以及 `target/candidates-0.2.3/<平台>`。旧程序需独立核实并提前留存。隔离演练只使用临时密钥，故意改动压缩包并确认拒绝，再对原包签名、准备审批、切换部署、验证新鲜 CPU 和内存及连续健康观察。默认只启动 Linux x86_64，下面的命令另需 QEMU、ARM64 用户态库和启用 Windows 互操作的 WSL 环境。

```bash
OPS_TEST_TARGETS=linux_x86_64,linux_arm64,windows_x86_64 \
python3 scripts/demo.py --platforms --check-contracts
```

Windows 使用当前用户临时目录中的 SQLite 和原生前台进程，测试结束清理。ARM64 由 QEMU 用户模式运行，采样来自宿主机。Linux x86_64 另有 `--systemd` 临时用户服务演练。真实 ARM64 硬件、Windows SCM 服务账号、系统重启、主机断电与磁盘写满仍需现场验收。
