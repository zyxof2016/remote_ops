# 一次性激活与自动注册

系统级签名安装包可包含更新组件。已有设备请先执行[存量迁移检查](AGENT_AUTO_UPDATE.md#存量迁移)，确认就绪后在「升级与回退」申请自动发布。旧版仍可人工交接。

[控制台上传与版本切换](CONSOLE_ADMIN.md) 支持三平台。签名命令在交付目录旁生成同名加 `-uploads` 后缀的目录，内含每个平台一份 `.rops`。已有完整签名交付目录可用 `scripts/portable.py` 转换。安装人员只使用对应平台的 ZIP 和一次性激活码。

适用于首次安装只读监控 Agent。设备可在内网，需允许出站 HTTPS 和 MQTT over TLS，设备端无需入站端口。后台只常驻一个 Agent。启用该功能的管理员明确将首次启用权限授予手持激活码的安装人员。

## 现场操作

1. 设备管理员登录控制台，进入 **设备台账 → 登记设备**，填写资产编号、分组、负责人和实际系统平台。保存后出现安装指引。也可从「待启用 → 继续接入」重新打开。
2. 点击 **下载安装包**。浏览器校验 ZIP 摘要与 Ed25519 发布签名。把完整 ZIP 交给对应平台的设备，解压全部文件。安装工具还会校验签名清单及程序、脚本和说明文件的摘要。请使用支持 Web Crypto Ed25519 的浏览器。
3. 核对实体设备后点击 **生成激活码**。该码只显示一次，有效期 15 分钟。单独通过受控渠道交付。可主动撤销或重新生成。编辑设备版本或撤销发码人的授权后，旧码无法兑换。
4. 在解压后的目录中执行下表所列操作。只在隐藏输入提示中输入激活码。设备本地生成私钥，发送证书签名请求。首次兑换自动绑定设备、签发首代客户端证书、登记部署并启用。
5. 控制台会检查激活进度。关闭详情查看台账，确认设备在线，心跳持续更新，CPU 和内存数据新鲜。首次启动需等待完整采样窗口。业务健康需单独配置本机只读探针。

| 系统 | 安装方式 | 状态检查 |
| --- | --- | --- |
| Linux x86_64、ARM64 | `sudo bash install.sh` | `systemctl status remote-ops-agent.service` |
| Linux 用户服务 | `bash install.sh --user` | `systemctl --user status remote-ops-agent.service` |
| Windows x86_64 | 以管理员身份运行 `install.cmd` | `Get-Service RemoteOpsAgent` |

Linux 需要兼容的 glibc、Bash、systemd、sha256sum，系统安装需 useradd、runuser。标准系统目录为 `/var/lib/remote-ops-agent`，用户模式为 `~/.local/share/remote-ops-agent`。用户服务是否随系统启动取决于用户管理器。专用平台服务器可在上述系统安装命令后追加 `--server`，放在 `/data/remote-ops/agent`。Windows 需 PowerShell 5.1 及允许执行受信本地脚本的策略。程序在 Program Files 下，身份及状态在 ProgramData 下的 RemoteOpsAgent 目录。服务使用 LocalService 和独立服务 SID。

### 故障处理

- 没有安装按钮时，检查设备管理权限、设备是否已预置或已启用，以及平台是否配置自动接入。保留原有手动预置流程。
- 遇到网络中断时，保留设备身份目录，在同一设备重试相同安装包。若兑换已经提交，24 小时内可在激活提示处按回车，使用本机保留的申请和恢复随机数取回同一份公钥证书。恢复不会生成新的设备或私钥。若尚未兑换，输入有效激活码。
- 激活失败先检查系统时间、设备平台和 HTTPS 可达性。兑换成功但离线时，检查 MQTT 出站、防火墙、证书和服务日志。Linux 可用 `journalctl -u remote-ops-agent.service -n 60`。不要删除身份目录重试。
- 已完成安装时，再次运行安装脚本会拒绝覆盖。卸载前先确认是系统安装还是用户安装，停用对应服务并按资产流程撤销凭据。妥善处理设备密钥和离线缓存。新设备不得使用其他设备的身份目录。
- 如果设备直到凭据过期也未联网，续期将无法通过双向认证。请按人工核验身份、重新预置凭据的流程处理。私钥丢失、身份代次变更或主机失陷时保留审批及紧急隔离流程。

## 发布签名

三种平台的安装 ZIP、包内文件清单、升级包、Agent 可执行文件的发布清单和服务端交付清单均使用项目 Ed25519 发布密钥签名。Windows 使用平台验签和 PowerShell 执行策略，未附带受 Windows 信任的 Authenticode 发布者证书。组织要求 Authenticode 时应在生成候选包之前完成 Windows 代码签名，再对最终字节制作本项目的清单。

- 发布公钥位于 `deploy/trust/installer.der`，采用 SPKI DER 格式。通过独立可信渠道核对 SHA-256 指纹 `a5cfdbbdb892a0d83cce5a229d628a739492216a3f32064f44f4fcc668dd806d`。安装助手内置该公钥，浏览器的公钥在 `console.js`，服务端从受保护的 `OPS_RELEASE_PUBLIC_KEY` 路径读取。轮换发布密钥时同步更新三处并通过独立渠道分发信任根。
- 签名前审查候选包清单和构建来源。构建机无需接触私钥。当前发布端用 Windows 当前用户的 DPAPI 加密持久化私钥，签名时短暂解密到进程内存。按组织密钥管理要求独立备份并演练恢复。DPAPI 文件依赖该用户的解密环境，单独复制文件无法保证恢复。不得将签名私钥上传至平台、提交到仓库或写入 CI 日志。
- 首装签名绑定格式标识 `remote-ops-installer-v1`、目标平台、版本、HTTPS 来源、MQTT 主机、十进制端口和 ZIP 的小写 SHA-256，每项一行 UTF-8，最后一行也以 LF 结束。签名为 64 字节，配置和 API 中使用 Base64。服务启动与每次下载时校验。包内 `contents.json` 与 `contents.sig` 便于离线验证。离线分发时使用独立可信的验签工具和公钥检查签名、文件列表及每个文件摘要，避免信任来源不明的解压脚本。
- 使用新的输出目录。交叉工具链见 STAGE6.md。先在构建环境生成候选包，审核后在受信发布环境运行签名命令。已存在的发布密钥不得重新初始化。

```bash
OPS_PUBLIC_ORIGIN=https://ops.example.org:18443 OPS_DEVICE_PORT=28883 \
  bash scripts/candidates.sh new-candidates
python3 -B scripts/sign_delivery.py "$HOME/.local/share/remote-ops/release-v1.dpapi" \
  deploy/trust/installer.der --sign new-candidates
openssl pkeyutl -verify -pubin -keyform DER -inkey deploy/trust/installer.der \
  -rawin -in new-candidates/SHA256SUMS -sigfile new-candidates/SHA256SUMS.sig
(cd new-candidates && sha256sum -c SHA256SUMS)
```

生成的首次安装包位于 `server/installers`。升级包继续使用 `scripts/distribute.py stage` 验签，服务端交付使用可信副本 `scripts/stage_server.py` 验签。生产环境替换示例地址并核对服务证书的 SAN。服务器仅保存发布公钥。

## 设备证书续期和吊销

1. 0.2.3 首次激活时启用 `OPS_AUTO_RENEW=1`。Agent 在启动时及之后每小时检查叶证书，剩余 30 天时自动生成新 P-256 私钥和签名请求。设备连接现有 MQTT TLS 端口，使用 ALPN `ops-renew/1` 协商续期。失败约 60 秒后重试。外层代理须保留原始 TLS。
2. 旧凭据通过双向认证后，服务端校验设备状态、序号和有效期。签发器校验 CSR 的签名，使用台账设备编号签发一年期证书。候选凭据仅可完成持钥验证，24 小时内同一新公钥可恢复。设备先将新密钥对持久写入受限状态目录，再用新证书通过 mTLS 确认。服务端在事务中替换有效序号，记录审计并刷新接入策略。确认响应丢失可重复提交。新证书生效时只有该设备需要重建 MQTT 连接。
3. 续期保持原设备编号、部署记录和消息代次。应用级隔离、禁用和撤销使旧序号退出有效清单。单入口网关每秒刷新清单，关闭对应活动连接，并在 TLS 握手期间阻止旧序号。策略数据超过 12 秒未刷新时拒绝接入并关闭存量连接。恢复数据库后会重新加载当前授权。应保留并核对最新撤销记录，避免从旧备份直接开放公网。
4. 对自动激活、只有首代凭据且处于停用或隔离流程的设备，确认没有活动连接后由网关签发 `remote-ops-live-gate-v1` 回执。变更详情保存 `statement` 和 `signature`。验证方以独立的 `etc/edge-proof.der` 验证原始 UTF-8 字符串和 Base64 解码后的签名，核对组织、设备、序号、操作、变更编号、检查时间和 `drained`。发布密钥、签发 CA 及回执密钥各自独立。
5. 上述回执覆盖本部署的单一公网入口。若存在额外的设备入口、人工 PKI 或多代凭据，继续使用 STAGE6.md 中的 CRL 和人工签名证据流程。禁止绕过网关直接对外提供设备 MQTT。服务端 TLS 证书、平台身份、内部桥接证书和 CA 由运维另行更新。

## 服务器部署

- 先备份，使用新版本 `ops-server migrate` 迁移至 15。分离运行角色时应用 [控制台授权脚本](../deploy/console-grants.sql) 和[运维授权脚本](../deploy/workflow-grants.sql)。授予运行角色对 `ops.agent_activation` 和 `ops.device_renewals` 的 SELECT、INSERT、UPDATE，并核对原有设备、凭据、变更及审计权限。回滚时必须使用与迁移版本匹配的程序。避免覆盖新凭据和已撤销记录。
- 配置 `OPS_ENROLLMENT_CONFIG=/data/remote-ops/current/installers/config.json`、`OPS_RELEASE_PUBLIC_KEY=/data/remote-ops/etc/release.der`，来源与 `OPS_CONSOLE_ORIGIN` 完全一致。签发器按需从 `remote-ops-issuer.socket` 启动，使用 Python cryptography 和 systemd LoadCredential。保存设备专用 CA 至 `etc/agent-issuer.crt`，私钥保存在 `private/agent-issuer.key`。通过独立 Ed25519 回执密钥生成 `private/edge-proof.key`（PKCS#8 DER）和 `etc/edge-proof.der`（SPKI DER）。两份私钥只允许 root 读取。
- 独立 Nginx 负责 HTTPS 和 MQTT 透明转发。TCP 28883 连接到回环 28885 的 `ops-server device-edge`。入口根据客户端证书、设备状态、代次及序号放行，校验 MQTT v5 CONNECT 中的客户端编号与证书 CN 完全相同。禁止启用旧 28884 直连监听模板。首装 API 沿用 `deploy/enrollment/activation-location.conf`，禁止记录正文。
- 使用 `deploy/lifecycle` 的两项服务、`device.conf` 和 `device.acl`。设备 Mosquitto 只监听受限 Unix 套接字。创建专用组 `rops-devices`，仅授权设备 Broker 和网关进程使用套接字。用平台内部 CA 签发独立桥接证书 `ops_device_link`，将 `bridge.acl` 的授权合并至原平台 Broker 的 ACL。桥接只转发首代遥测与回执。平台 Broker 仅保留内部 18883。核对连接和消息流后再启用公网入口。
- 将数据库连接配置放入受限的 `etc/server/edge.env`。核对 systemd 路径、服务账号及凭据文件后启动 `remote-ops-devices.service` 和 `remote-ops-device-edge.service`。全新部署无需 legacy 兼容单元。旧主机的临时迁移步骤见服务器私有交接手册。
- 逻辑备份保留设备、部署、已签发凭据元数据、续期记录和审计，排除临时激活授权、登录会话与激活恢复数据。数据库备份不包含证书私钥。设备需保留私有状态目录，禁止复制到另一台机器。

## 回归测试

安装 PostgreSQL 16、Mosquitto 2、OpenSSL 3、Python cryptography、paho-mqtt 2、PyYAML 和 jsonschema。使用普通用户和临时数据库运行。

```bash
cargo build --workspace --locked
OPS_TEST_INSTALLERS="$PWD/new-candidates/server/installers" python3 -B scripts/test_enrollment.py --check-contracts
```

测试环境使用临时验签密钥和测试 CA。覆盖一次性激活、权限变化、并发兑换、跨设备 ACL、短证书换钥、提交恢复、吊销拒连、活动连接关闭和签名回执。正式发布包需另用预置公钥验签并进行公网验收。

## 0.3.1 控制台接入检查

「设备台账 → 继续接入 → 安装前检查与故障定位」展示当前 HTTPS 和 MQTT TLS 出站端口。Windows 安装前在目标设备核对 x64 架构、管理员权限和脚本策略。使用确认过的策略与签名包，不要放宽本机安全设置。激活前可看安装指引，激活后核对有效凭据、心跳和首个完整指标窗口。缺少心跳或监控数据时可点「重新检查接入」。浏览器下载成功不能证明软件已安装。

Windows CI 在独立运行器上解析脚本、检查权限声明和 PowerShell 命令、只读查询 SCM，并在 Windows 上运行 Agent 单元测试。真实安装、重启、休眠恢复和企业策略兼容性仍需在专机单独验收。
