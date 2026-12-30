# Remote Ops 设备运维平台

[Agent 0.2.8 巡检与可插拔审计通道](docs/MAINTENANCE_SESSIONS.md) 覆盖按设备申请、故障分类、前后核验和授权回放。升级前先部署接收端。

[Agent 0.2.7 原生服务管理与自动处置](docs/AUTOMATIC_REMEDIATION.md) 说明处置方案、本地授权、单次审批、恢复验收和人工核实。

[日常运维与变更验收](docs/P0_WORKFLOW.md) 包含工作台、站内通知、故障工单、独立审批、现场实施、恢复结单和 Agent 升级回退。参见[控制台跨页操作验收](docs/console/FLOW_ACCEPTANCE.md)。服务端数据库需迁移至 [0020](migrations/0020_workbench.sql)。

[控制台操作手册](docs/CONSOLE_ADMIN.md) · 用户邀请、首次审批、签名包上传、默认版本与设备接入。

[Agent 自动升级与失败回退](docs/AGENT_AUTO_UPDATE.md) 包含存量迁移、审批、灰度放行、验签、健康验收及保护性回退。采样缓存和补报机制见[监控设计](docs/MONITORING.md)。

[远程运维](docs/CONSOLE_ADMIN.md#远程运维) 可从一级菜单和台账进入，支持审批后的只读诊断、会话报告、现场停服核验、服务恢复工单和审计回放。[维护工作台](docs/MAINTENANCE_SESSIONS.md) 可预约并限定操作范围，支持在线监管、维护文档交付与外部审计网关对接。也可在设备与控制台同机时验证[无特权隔离终端与录像回放](docs/MAINTENANCE_SESSIONS.md#控制台隔离终端试点)。沿用现有 Agent，网关默认关闭。

## 先选要做的事

| 我想做什么 | 从这里开始 |
| --- | --- |
| 独立验收 Teleport 网关 | [封闭部署、MFA 与锁定策略校验](deploy/teleport/README.md) · [工作台审计关联](docs/MAINTENANCE_SESSIONS.md#teleport-审计对接) |
| 立即体验 | 在 Linux 或 WSL 项目根目录以普通用户运行 `python3 scripts/ops.py demo`，打开输出的 `/console` |
| 查看依赖缺口 | `python3 scripts/ops.py doctor`，安装方式见[本地跑通](#本地跑通) |
| 值班排查 | [台账筛选、接手告警与审批](docs/FIELD_GUIDE.md#值班人员) |
| 下载并一键安装 Agent | [一次性激活与自动注册](docs/AGENT_ENROLLMENT.md) |
| 手动接入第一台设备 | [登记与启用](docs/FIELD_GUIDE.md#设备管理员) → [生成配置与核验](docs/FIELD_GUIDE.md#实施人员) |
| 检查平台是否就绪 | 在平台主机运行 `python3 scripts/ops.py status --port 8080`，参见[故障定位](docs/FIELD_GUIDE.md#故障定位) |
| 上线部署 | [身份、主备、交付与回退](docs/STAGE6.md) · [上线评审](docs/PRODUCTION_READINESS.md) |

快速体验自动检查依赖并构建，创建仅绑定本机的临时 PostgreSQL、Broker、平台和一台采集本机数据的 Agent。登录时自动匹配组织 `org_01`，按终端提示在另一终端读取本轮随机账号。`admin` 管理、`duty` 值班、`review` 复核、`observer` 只读。按 Ctrl+C 退出并清理。已有最新调试构建可直接用 `python3 scripts/demo.py --preview`，跳过构建。故障切换、吊销和补传测试另见下方完整联调。

查看[新版界面与操作验收截图](docs/USABILITY.md)。

## 当前交付范围

**公网安装与证书管理** 见[安装、签名与验收](docs/AGENT_ENROLLMENT.md)。0.2.3 的三个安装包使用 Ed25519 验签。支持同代换钥、按序号自动吊销、清退单台设备连接和签名回执。

**第六阶段已完成隔离演练。** [部署、升级和高可用指南](docs/STAGE6.md) 覆盖企业身份预检、签名撤权证据、数据库和 Broker 切换、三平台升级、批量断网恢复与候选包交付。当前 Agent 版本 `0.2.3`，运行库使用第 15 项迁移。旧版 `confirm` 调用须迁移到[新的证据格式](docs/STAGE6.md#吊销与轮换)。

第五阶段已接入企业 OIDC 登录与 MFA 校验、多实例 HTTP 和 MQTT 接管、经审批的单台签名回退、小时汇总、平台指标及备份恢复演练。

第四阶段已接入签名包登记、配置版本、按设备灰度发布、告警规则、值班排班与通知升级、审计查询。平台负责审批和验收，受信部署人员负责本机文件切换。原有设备登记、身份轮换、隔离和只读监控继续可用。

[第五阶段运行与恢复指南](docs/STAGE5.md) · [第四阶段操作与验收指南](docs/STAGE4.md) · [第三阶段操作与验收指南](docs/STAGE3.md) · [第二阶段监控与通知](docs/STAGE2.md) · [Linux 服务单元](deploy/ops-agent.service) · [环境变量样例](deploy/agent.env.example)

[设计总览](DESIGN.md) · [工程结构](docs/WORKSPACE.md) · [数据模型](docs/DATABASE.md) · [协议](docs/PROTOCOL.md) · [API](docs/API.md) · [上线检查](docs/PRODUCTION_READINESS.md)

联调截图可查看[灰度发布](docs/releases-preview.png)、[移动发布页](docs/releases-mobile.png)、[桌面管理控制台](docs/console-preview.png)、[手机管理控制台](docs/console-mobile.png)、[桌面监控页](docs/monitor-preview.png)和[手机监控页](docs/monitor-mobile.png)。

## 本地跑通

在 Linux 或 WSL 下用普通用户从项目根目录运行。需要 Rust 1.90 或更新版本和 C 编译器，联调使用 Python 3.10+ 标准库、OpenSSL 3、PostgreSQL 16 的 `initdb`、`pg_ctl` 和 `psql`、Mosquitto 2.0.18。当前工作区在 `target/demo-tools` 缓存了测试工具。新检出或执行 `cargo clean` 后需要自行提供系统工具，Ubuntu 24.04 对应软件包为 `build-essential python3 openssl postgresql-16 mosquitto`。脚本优先查找 PATH 和 `/usr/lib/postgresql/16/bin`。

```bash
cargo build --workspace --locked
python3 scripts/demo.py --keep
```

1. [联调脚本](scripts/demo.py) 在私有临时目录启动独立 PostgreSQL 和 Mosquitto，签发短期测试证书，创建两个组织、管理员和只读用户。数据库只使用本地 Unix 套接字。HTTP、MQTT 只监听 IPv4 回环地址，端口随机分配。可用空间充足时优先选择 `/dev/shm`，可用 `OPS_TMPDIR` 指定其他短路径。
2. 完整测试通常需要 3 分钟左右。看到“管理控制台”后打开脚本打印的 `/console` 地址。登录时自动匹配组织 `org_01`，在另一终端执行脚本显示的 `cat …/accounts` 读取本轮随机账号密码。`admin` 发起并执行申请，`review` 独立审批，`duty` 仅值守北组，`observer` 只读。根路径 `/` 仍接受临时只读令牌。
3. 按 `Ctrl+C` 停止并清理本轮数据、密钥和进程。只做自动验收可用 `python3 scripts/demo.py`，结束后自动清理。测试会故意中断连接和拒绝跨设备发布，Broker 可能记录断连和 TLS EOF。请以各项 PASS 和脚本退出码为准。

复跑第六阶段请运行 `python3 scripts/demo.py --stage6 --check-contracts`，增加 `pg_basebackup` 及契约检查依赖。默认启动 32 个独立 Agent 进程。启用 HAProxy 的热切换及跨平台升级分别见[第六阶段验收](docs/STAGE6.md#本地复跑)。

复跑第五阶段请运行 `python3 scripts/demo.py --stage5 --check-contracts`。需要 PyYAML、jsonschema、OpenSSL 3 及 PostgreSQL 的 `psql`、`pg_dump`、`pg_restore`。默认用当前包验证配置回退，可以按[第五阶段指南](docs/STAGE5.md#一次跑通)指定已存档的 0.2.0 包验证跨版本恢复。加 `--keep` 保留控制台。

复跑第四阶段请运行 `python3 scripts/demo.py --stage4 --keep`。脚本使用独立测试库，验证双人复核、两台 Agent 分批验收、健康异常自动暂停和三级告警通知。使用 `--check-contracts` 可同时校验接口响应，需安装 PyYAML 和 jsonschema。

只体验管理控制台可运行 `python3 scripts/demo.py --management-only --keep`。`--quick --keep` 跳过通知、补传和维护演练。`--systemd` 可在具备 systemd 用户管理器的环境中通过临时单元验证 Agent 启停。

**如何读页面。** CPU、内存、可切换挂载点和网卡的指标来自执行脚本的主机。`collector` 事件由模拟器生成，`api` 是 Agent 对本机测试 HTTP 服务的实际检查。设备上线后可能还要等一个完整窗口才能看到新鲜数据。曲线中的橙色圆点表示历史补传，缺样位置不连线。待确认计数来自上次心跳，通知已提交表示接收端返回成功。

## 实际运行路径

| 环节 | 当前行为 |
| --- | --- |
| 共享协议 | [ops-protocol](crates/protocol/src/lib.rs) 校验 v1、主题、设备、凭据代次、原始连接、时间、序号、采样覆盖率和 64 KiB 上限。支持状态、指标、事件、事件回执和窗口回执 |
| 管理权限 | [登录与会话](apps/server/src/http/auth.rs)、[范围检查](apps/server/src/http/manage.rs)、[独立复核](apps/server/src/http/approvals.rs)。角色授权、调组、维护和轮换均绑定审批内容 |
| 设备登记 | [管理接口](apps/server/src/http/register.rs) 先建待登记台账，部署侧独立确认凭据，管理员带版本启用。写入使用幂等键，登记和启用保留审计记录 |
| 采集与传输 | [Agent](apps/agent/src/main.rs) 每 5 秒采集 CPU、内存和网卡，每个 UTC 30 秒窗口最多 6 个样本。磁盘按分钟采集。已完成窗口和服务事件写入[持久队列](crates/agent-core/src/journal.rs)。心跳每 30 秒，90 秒未更新标失联。连接序号先持久化，连接失败后退避重试 |
| 接入与存储 | [服务端](apps/server/src/ingest.rs) 订阅三个上行主题。[事务处理](crates/server-core/src/lib.rs) 核对启用状态、有效凭据、部署和连接，更新快照与历史。事件按 ID 及原代次序号去重，事务提交后回执 |
| 告警 | 连续 10 个完整窗口的 CPU 最小值均大于 90% 触发，连续 4 个完整窗口最大值均小于 75% 恢复。缺样、跳窗和等于对应阈值会打断连续计数。服务健康变化触发或恢复服务告警，可配置[通知与重试](apps/server/src/notify.rs) |
| 只读页面 | [监控页](apps/server/src/http/monitor.html) 使用只读账号查看前 200 台设备、近 15 分钟指标和事件、最近 5 条告警。查询和写入逐次检查组织及角色，跨组织详情返回 404 |

## 分开启动各组件

以下步骤用于已有隔离测试环境。一次性联调已经执行这些步骤。服务端、部署人员、Agent 使用各自的环境和密钥，切勿把数据库连接、管理员会话或 CA 私钥分发到设备。

### 1. 初始化空库

给管理进程设置 `DATABASE_URL`，指向单独的 PostgreSQL 16 测试库。请勿在同一库重复导入 `docs/contracts/schema.sql`。下面命令创建和维护实际运行的表。

```bash
export OPS_ORG_ID=org_01 OPS_GROUP_ID=north
target/debug/ops-server migrate
OPS_USER_ID=admin OPS_ROLE=device_admin target/debug/ops-server bootstrap
OPS_USER_ID=observer OPS_ROLE=viewer target/debug/ops-server bootstrap
target/debug/ops-server partitions
```

`migrate` 执行 16 个内嵌的 SQLx 迁移，创建 59 张逻辑表和 UTC 日分区。初始区间为今天之前 7 天至之后 14 天。由迁移账号每天运行 `partitions` 续建分区，小时汇总及历史分区清理见[指标与容量](docs/STAGE5.md#指标与容量)。`bootstrap` 初始化组织、成员、组、为期一年的组织级角色和两条固定规则。重复调用不会续期或覆盖现有授权。

### 2. 启动 Broker 与平台

按 [Mosquitto 配置说明](https://mosquitto.org/man/mosquitto-conf-5.html) 和 [测试配置生成逻辑](scripts/demo.py) 配置专用监听器。要求客户端证书、禁匿名、禁保留消息，将证书 CN 映射为用户名及客户端 ID。平台证书 CN 为 `ops_server`，初代设备证书 CN 为平台分配的 `device_id`。签发方必须保证身份唯一，禁止向设备签发平台身份。设备只可发布本人 `v1/devices/{device_id}/1/{presence,metrics,events}`，允许读取本人的 `receipts`。平台权限方向相反。轮换时使用带代次的独立 CN 和精确 ACL，详见[证书切换步骤](docs/STAGE3.md#证书轮换与紧急吊销)。

| 变量 | 适用进程及取值 |
| --- | --- |
| `MQTT_HOST`、`MQTT_PORT` | 平台和 Agent。Broker 主机名或 IP 须匹配证书 SAN，端口为 TLS 监听端口 |
| `MQTT_CA`、`MQTT_CERT`、`MQTT_KEY` | 各进程使用各自的 PEM 文件路径，分别为信任根、客户端证书、对应私钥 |
| `DATABASE_URL` | 仅平台及管理进程。`serve` 启动时须能读取 `public._sqlx_migrations`，会核对版本和校验值 |
| `OPS_NOTICE_KEY_FILE` / `OPS_SMTP_HOSTS` | 可选。控制台配置企业微信、钉钉和邮件使用的独立密钥文件及邮件服务器许可列表，见[消息通知](docs/CONSOLE_ADMIN.md#038-消息通知) |
| `OPS_WEBHOOKS` | 仅平台。可选的通知端点，与数据库中的组、接收人和路由版本配合使用，见[通知配置](docs/STAGE2.md#webhook-通知) |
| `OPS_LISTEN` | 平台 HTTP 仅允许回环地址，例如 `127.0.0.1:8080` |
| `OPS_CONSOLE_ORIGIN` | 浏览器实际访问来源。本机测试可设为 `http://127.0.0.1:8080`，与监听地址一致。默认 HTTPS |
| `OPS_IDENTITY_EPOCH` | 仅设备，默认 1。按该代次分别保存序号和队列 |
| `OPS_OIDC_CONFIG` | 可选，[企业登录](docs/STAGE5.md#企业登录)配置文件。启用后关闭本地登录，移除静态令牌 |
| `OPS_METRICS_TOKEN` | 可选，独立的 `/metrics` 抓取令牌，至少 32 字符。见[平台监控](docs/STAGE5.md#平台监控) |
| `OPS_SESSIONS` | 可选，仅兼容旧静态测试令牌。正式账号环境移除。联调使用的 JSON 数组，每项含 `org_id`、`user_id`、`token`、`csrf`。为每个秘密分别生成 32 随机字节并转十六进制，例如用 `openssl rand -hex 32`。通过受限环境注入，避免写入仓库或日志 |

按[账号初始化](docs/STAGE3.md#初始化账号)配置本地登录，运行 `target/debug/ops-server serve`，浏览器打开 `/console`。`GET /readyz` 在数据库可查询且 MQTT 三个订阅均获确认时返回 200。页面和查询 API 在 Broker 不可用时仍能查看已有历史，连接可信度不足时显示未知。

### 3. 登记测试设备

`/api/v1` 下管理员写请求使用 `Cookie: ops_session=<token>`、`X-CSRF-Token`、`Content-Type: application/json` 和 `Idempotency-Key`。不同写操作使用不同键，同一请求重试复用原键。令牌与 CSRF 值均由平台环境注入。

1. 管理员向 `POST /api/v1/devices` 提交下列 JSON，保存返回的 `device_id` 和 `version`。首次返回 201，初始状态为 `pending`。

```json
{"asset_code":"pump-01","name":"测试主机","group_id":"north","owner_id":"admin","target":"linux_x86_64"}
```

2. 部署人员签发对应设备证书并确认 Broker 权限。设置 `OPS_ORG_ID`、`OPS_DEVICE_ID`、`OPS_TARGET`、`OPS_DEPLOYMENT_ID`、`OPS_CERT_SERIAL` 和 `OPS_CERT_EXPIRES`，再运行 `target/debug/ops-server provision`。目标取 `linux_x86_64`、`linux_arm64`、`windows_x86_64` 之一。部署 ID 为自定唯一标识，证书序号用十六进制，到期时间用 RFC 3339，不能晚于证书实际有效期。命令记录部署方确认，需由部署方核对证书和权限。
3. 管理员向 `POST /api/v1/devices/{device_id}/transitions` 提交 `{"action":"enroll","reason":"已核对现场证书与部署"}`，增加 `If-Device-Version` 头，值取创建时的台账版本。成功返回 202 和 `change_id`。确认后设备状态为 `enabled`。
4. 设备进程加载自己的 MQTT 变量，以及 `OPS_DEVICE_ID`、`OPS_DEPLOYMENT_ID` 和可读写的私有持久目录 `OPS_STATE_DIR`，运行 `target/debug/ops-agent`。可选 `OPS_PROBES` 仅接受本机回环 HTTP 检查。连接序号、文件锁和遥测缓存保存在设备 ID 与代次子目录。禁止多个实例共用身份，目录丢失时应停机核实身份。

### 4. 查询

从 `/console` 的设备列表点击“监控”，也可打开 `/` 输入临时 viewer 令牌。也可以使用 `Cookie: ops_session=<token>` 查询 API。只读令牌入口通过 `Authorization: Bearer <viewer-token>` 发起 GET 请求，平台明确拒绝用该方式写入或传入管理员令牌。

| GET 路径，均相对 `/api/v1` | 查询用途 |
| --- | --- |
| `/me`、`/device-groups` | 当前用户和设备组 |
| `/devices`、`/devices/{id}`、`/device-changes/{id}` | 设备列表、台账与状态、登记结果 |
| `/devices/{id}/metrics`、`/devices/{id}/events` | 必填 `from` 和 `to`，UTC RFC 3339，左闭右开。按窗口开始或事件发生时间查询，跨度分别不超过 7 天和 31 天。两者均有 `historical` 标记。指标可用 `latest=true` 每个指标和维度只取最新点 |
| `/devices/{id}/metrics/hourly` | 按小时起点查询 `[from,to)`，最多 90 天，可按指标和维度过滤，需先运行 `ops-server summarize` |
| `/alerts`、`/alerts/{id}`、`/alerts/{id}/timeline` | 告警列表、详情和触发恢复时间线 |

分页默认 50 条，`limit` 范围 1 至 200。下一页沿用原过滤条件与 `next_cursor` 返回值作为 `cursor`。当前按偏移量分页，并发变动时应重新查询。

## 验证和边界

```bash
cargo fmt --all -- --check
cargo test --workspace --all-features --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo build --workspace --locked
python3 scripts/demo.py
```

联调覆盖重复迁移、缺少登录或 CSRF、跨组织访问、同键冲突、版本冲突、证书越权、Agent 先启动、真实采样、遗嘱下线、重连、三次事件回执与两条唯一事件、告警触发和恢复。脚本在模拟器退出后验证真实 Agent 接管，使用本机 HTTP 服务测试告警、通知重试与恢复，再停掉 Broker，验证离线采样、跨进程重启补传和历史隔离。另见[队列与缺口测试](crates/agent-core/tests/outbox.rs)。另有 [连接排序](crates/domain/tests/ordering.rs)、[CPU 阈值](crates/domain/tests/alerts.rs)、[采样与持久序号](crates/agent-core/tests/sampling.rs) 和 [协议兼容性](crates/protocol/tests/v1.rs) 测试。

如环境中已安装 PyYAML 和 jsonschema 4，可运行 `python3 scripts/demo.py --check-contracts`，逐个对照 [OpenAPI](docs/contracts/openapi.yaml) 校验脚本实际调用的管理接口响应，包含错误响应及跟踪编号。普通联调无需这两个 Python 包。

**当前适合隔离环境联调。** 登录可使用本地账号或单一企业身份提供方，平台依赖 Broker 身份绑定和主机时钟同步。生产部署仍需验证多因素认证、实际 CA 吊销和 Broker 踢除、跨代缓存移交、实际值班通道、现场程序回退、数据库与 Broker 容灾和生产负载。Linux 已验证临时用户服务和 ARM64 QEMU 联调，Windows x86_64 已在原生前台进程中验证升级和上报，SCM 服务权限与重启仍需专机验证。参见[生产上线检查](docs/PRODUCTION_READINESS.md)。
