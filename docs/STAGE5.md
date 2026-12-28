# 第五阶段运行与恢复指南

[本地启动](../README.md#本地跑通) · [发布和双人复核](STAGE4.md) · [HTTP 契约](contracts/openapi.yaml) · [生产验收](PRODUCTION_READINESS.md)

本阶段验证了 Linux x86_64 上的服务进程切换、企业登录协议、签名文件切换、数据保留和逻辑恢复。接入真实身份提供方、跨机房故障恢复和三种目标机的现场安装仍需单独验收。

## 一次跑通

在 Linux 普通用户下准备 Rust、OpenSSL 3、Mosquitto 2、PostgreSQL 16 服务端和客户端工具。契约检查另需 PyYAML 和 jsonschema。

```bash
cargo build --workspace --locked
python3 scripts/demo.py --stage5 --check-contracts
```

[演练脚本](../scripts/stage5.py) 只使用临时数据库、回环地址和测试证书。在单独的回环身份服务签发测试 ID Token，先测两台服务实例间完成登录，再测接入进程退出、设备列表读取、试点失败、带在途操作的备份、恢复核账、汇总与过期分区清理、重新审批和回退。脚本在临时目录安装导出的 Agent 文件并启动，观察期缩短到 30 秒。`--check-contracts` 本轮覆盖 53 种 HTTP 响应组合，包括登录重定向、回调拒绝、小时查询和回退审批。加 `--keep` 后可按提示登录本地测试账号查看小时汇总及发布记录，按 Ctrl+C 清理。企业身份服务只在登录测试时运行。

默认以本次构建的同一个包验证配置前进与恢复。若已留存可信的 Linux x86_64 Agent 0.2.0，可额外验证程序版本回退。以下路径指向在测试机上直接运行的程序，先独立核实来源与摘要。演练使用临时签名密钥。此工作区将上阶段测试构建和 SHA256SUMS 留在 `target/test-releases/0.2.0/`。该目录不随源码分发，`cargo clean` 会清除它，不能用作生产软件仓库。

```bash
OPS_TEST_PREVIOUS_AGENT=target/test-releases/0.2.0/ops-agent \
OPS_TEST_CLIENTS=16 OPS_TEST_REQUESTS=2000 \
python3 scripts/demo.py --stage5 --check-contracts
```

并发读测试默认 8 个客户端、200 次请求，可分别设为 1 至 64、100 至 50000。每个请求新建回环 HTTP 连接，共用一个有效浏览器会话读取设备列表，任一次失败或返回空列表即失败。日志输出每秒请求数与 p95、p99 延迟。该结果受同机进程、调试构建和数据量影响，不能用于估算生产设备数量。

## 迁移与多实例

1. 对旧库按已有备份流程留存可恢复副本。停止旧服务，核对没有正在切换文件的发布。执行 `ops-server migrate`，再执行 `ops-server partitions`。第 11 项[增量迁移](../migrations/0011_operations.sql) 建立企业登录请求、接入租约、小时汇总及日处理记录，增加会话来源和回退批次引用。运行库有 44 张逻辑表。旧库升级前不能使用本阶段专用备份脚本。
2. 每台实例绑定独立的本机 `OPS_LISTEN`，由同机 HTTPS 代理提供统一入口。共享数据库、Broker、授权设置、通知路由、观察时长、`OPS_CONSOLE_ORIGIN` 和身份配置。运行账号需要读取迁移清单和租约，写接入数据与管理表。维护分区及执行保留函数的权限留给独立维护账号。数据库、服务和设备时钟需同步。实例与数据库时间偏差可能使发布观察重新计时。预留每个服务实例最多 12 个数据库连接，另计管理、备份和监控。
3. 所有实例处理 HTTP。一个实例在 PostgreSQL 原子取得 9 秒租约，每 2 秒续租，独占 `ops_server` 的 MQTT 订阅。20 秒内未收齐三个订阅确认会退出本轮连接。每次取得租约都增加 `epoch`，遥测事务锁定租约行并校验代次和有效期。新主订阅后，在收到新心跳以前，旧在线记录显示未知。历史数据仍可查询。通知和发布观察使用数据库锁协调。
4. 分开检查 `GET /livez`、`GET /readyz` 和设备数据。前者只检查进程响应。后者校验数据库查询和集群有效订阅，依赖异常返回 503，备用实例也能就绪。若需要在 Broker 中断时继续查询历史，代理应保留可访问的 HTTP 节点，单独对接入异常告警。测试切换时记录旧实例退出、备用实例订阅成功、下一次设备心跳和数据恢复四个时点。

本次测试覆盖同机进程故障。数据库、Broker 和反向代理仍需各自的冗余方案。不要让两套独立数据库同时使用同一个接入客户端身份。多实例没有增加 MQTT 写入并行度。

## 企业登录

以[配置样例](../deploy/oidc.example.json)为模板。通过离线组织初始化与现有授权流程建立成员，按身份提供方固定的 `sub` 一对一映射至现有组织与用户。没有对应成员、已停用或没有有效授权时拒绝登录。客户端密钥使用独立受限文件，签名公钥为可信渠道取得的 RSA PEM。生产端点必须为 HTTPS。代理日志应隐藏回调查询串、Cookie 和授权头。

```bash
unset OPS_SESSIONS
export OPS_CONSOLE_ORIGIN=https://ops.example.org
export OPS_OIDC_CONFIG=/etc/remote-ops/oidc.json
ops-server serve
```

- 在企业身份提供方登记回调 `https://ops.example.org/api/v1/auth/oidc/callback`，启用授权码、客户端 Basic 认证、PKCE S256 与多因素策略。控制台 `GET /api/v1/auth/oidc/start` 返回 303。浏览器持有短期 HttpOnly Cookie，数据库保存请求摘要与随机数。请求有效 5 分钟，回调在交换授权码前原子消费，同一次请求只能使用一次。流程参考 [OAuth 2.0 安全建议](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1.1)。
- 服务端只接受预置公钥签发的 RS256 ID Token，核对 `iss`、单值字符串 `aud`、可选 `azp`、`nonce` 和有效期。`iat` 和 `auth_time` 均须在最近 300 秒内，最多容忍 30 秒超前，`amr` 必须包含 `mfa`。见 [OpenID Connect ID Token 校验](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation) 与 [RFC 8176 的认证方法定义](https://www.rfc-editor.org/rfc/rfc8176.html#section-2)。若企业只返回厂商自定义字段，需要先适配并复验，当前会拒绝登录。
- 登录成功跳回 `/console`，写入本平台会话和审计记录。有效期取 ID Token 到期与 8 小时中的较早者，空闲 30 分钟失效。原有 CSRF、幂等、范围授权和独立复核继续生效。企业模式关闭本地密码登录，拒绝静态令牌配置，也拒绝旧来源的本地会话。关闭平台会话不会登出上游身份提供方。
- 所有实例使用字节一致的配置文件、公钥及相同外部来源。更新任一项会改变会话来源标识，协调切换后需重新登录。当前支持单一发行方。[第六阶段](STAGE6.md#企业身份) 增加私有 CA、双公钥过渡和元数据预检。`test_only_loopback` 仅供回环模拟环境。企业专用启动方式禁止该选项。上线前还要验证密钥轮换、禁用用户、身份服务中断和高风险操作再次认证。

## 单台签名回退

发布前必须保留原版签名包、原始配置、部署编号和可恢复的本机状态。普通发布继续禁止降级。回退只允许恢复至该设备原批次记录的程序与配置组合。目标程序需支持部署配置文件，最低版本为 0.2.0。

1. 在“灰度发布”查看原批次。若仍在运行，先暂停。确认设备仍绑定本次部署，原批次处于暂停、完成或失败，且自身并非回退。核对设备、版本、原配置和旧包摘要，选择“申请回退此设备”。缺包时按[签名登记步骤](STAGE4.md#签名包与配置)先登记可信旧包。
2. 由另一名审批人独立复核。申请人执行后生成新批次。`POST /api/v1/rollouts` 与审批参数均带原批次 `rollback_of`、单元素 `device_ids`、`max_parallel=1`、旧 `package_version`。原配置为默认 v1 时省略 `config`，否则指定原配置编号及版本。
3. 现场先核实停服状态、凭据与维护窗口。重新设置 `OPS_ORG_ID`、`OPS_DEVICE_ID`、新回退批次的 `OPS_ROLLOUT_ID` 和未使用的 `OPS_OUTPUT_DIR`。设置旧包对应的 `OPS_PACKAGE_FILE`、`OPS_PACKAGE_SIGNATURE` 和 `OPS_RELEASE_PUBLIC_KEY`，运行 `ops-server prepare`。如果故障程序从未启动且确认本机账本仍指向升级前的部署，才通过 `OPS_RECOVERY_JOURNAL_DEPLOYMENT` 指定该原始编号。正常路径应清除此变量。
4. 服务端允许离线准备回退，仍检查授权、有效凭据、原批次证据、部署与窗口，再次验签并核对摘要。事务中把原待核实操作转入回退，新操作接管占用。暂停的原批次转为失败，未放行目标取消，其他已部署目标仍各自验收。事务失败不会释放旧占用。文件和数据库之间没有跨介质事务，失败残留目录不能直接安装。
5. 核对新部署编号后，由受信安装人员切换 `agent.bin` 和 `profile.json`，保留凭据、SQLite、序号与队列。按[一次发布](STAGE4.md#一次发布)重启。平台核对新部署、原程序版本、配置版本、原服务检查集合、心跳和完整新鲜窗口，默认连续观察 600 秒，再释放占用。回退也异常时保留占用，现场排查并重新验证。禁止删除账本、手动改写版本或强制清锁。

## 指标与容量

每天执行一次 `ops-server partitions`，预建从当天起 15 天的分区。每天执行 `ops-server summarize` 重算当天与前七个 UTC 日，覆盖补传。小时内需要更及时的数据时，可单独刷新当日。

```bash
OPS_UTC_DAY="$(date -u +%F)" ops-server summarize
ops-server retention
```

- `GET /api/v1/devices/{device_id}/metrics/hourly` 按 UTC 小时起点筛选 `[from,to)`，单次最多 90 天。支持 `metric`、`dimension`、`limit`、`cursor`。设备详情中可以查看近 24 小时或 7 天的 CPU、内存。当前小时可能不完整。
- 分组键包括组织、设备、小时、配置版本、窗口秒数、指标和维度。实时值优先，历史补传、时间不可信、完整窗口分别计数。均值按可信采样点数加权，零有效样本时省略均值、极值。缺少整段上报时没有对应行，不能从已收窗口数推算整小时覆盖率。
- `retention` 默认预览 8 天前的 UTC 日，只输出候选点数。实际删除须由维护人员同时指定 `OPS_UTC_DAY` 和 `OPS_RETIRE_DAY`，两者必须是同一个 `YYYY-MM-DD`。仅处理距今 8 至 90 天的日期。执行前先验收备份、检查长期离线设备需求和保留政策。
- 执行时限制锁等待 3 秒，核对所属表与 UTC 边界，锁定分区及补传表，重算并校验窗口点数，同事务删除当日原始分区与补传，并清理早于 90 天的小时记录。已清理日期禁止再汇总覆盖。没有自动删除任务。超过 90 天的遗留原始分区需另行盘点。

按每天实际新增字节与计划保留天数估算容量，另计索引、WAL、备份和恢复临时空间。单台每 30 秒一个窗口，每天最多 2880 个固定周期窗口，展开后的指标点数还要乘以每窗指标及维度数量。采样维度变化和历史补传会改变实际占用。

## 平台监控

设置独立的随机 `OPS_METRICS_TOKEN`，至少 32 字符。未配置时 `GET /metrics` 返回 404，缺少或错误的 Bearer 凭据返回 401 或 403。使用独立受限网络和 HTTPS 代理逐实例抓取。指标为 Prometheus 文本格式，不带用户或设备标签。[告警规则样例](../deploy/platform-alerts.yml) 使用 `remote-ops` 任务名，应接独立的监控和通知通道，避免平台异常时自身无法通知。

| 指标 | 如何使用 |
| --- | --- |
| `ops_db_up`、`ops_db_pool_size`、`ops_db_pool_idle` | 查询失败或超过 2 秒只返回 `ops_db_up 0`。检查连接池和数据库延迟 |
| `ops_mqtt_up`、`ops_mqtt_leader`、`ops_mqtt_epoch` | 前者是集群接入状态。每套平台应有一个已完成订阅的主实例。代次持续增长需排查反复重连 |
| `ops_notification_due`、`ops_notification_failed_24h`、`ops_operations_unconfirmed` | 分别检查到期积压、最近一天失败或未知的投递、待核实占用。共享数据库指标跨实例取最大值 |
| `ops_partitions_missing`、`ops_rollup_days_updated_24h`、`ops_db_bytes` | 覆盖当日至未来七天的分区、最近一天更新的汇总日期数及库大小。磁盘剩余空间须由宿主机监控提供 |

## 备份与恢复演练

[备份工具](../scripts/database.py) 需要 `psql`、`pg_dump`、`pg_restore`。由受限环境注入包含主机、用户、库名的 PostgreSQL URL。源库使用 `DATABASE_URL`。恢复使用单独的 `OPS_RESTORE_DATABASE_URL` 指向能创建数据库的隔离维护库。工具不覆盖已有目录或已有数据库。

```bash
python3 scripts/database.py backup /srv/backup/ops-001
python3 scripts/database.py restore /srv/backup/ops-001
```

1. 按同一导出快照统计记录并生成自定义格式归档，排除平台会话、登录请求和短期限流数据。清单包含 SHA-256 和关键表数量。备份内仍含账户验证串、授权及业务数据，需加密、限权、异地保存。只恢复来源可信的归档，摘要用于检查完整性，不能证明来源。参见 [PostgreSQL 16 的 pg_dump 说明](https://www.postgresql.org/docs/16/app-pgdump.html)。
2. 恢复命令创建新的 `ops_drill_*` 库，在事务内导入、冻结接入、清除会话、标记连接未知，核对设备、部署、在途操作、审计、指标和告警等数量。服务和管理命令拒绝连接已冻结库，迁移命令除外。输出含库名和耗时。失败时隔离库可能留存，应由演练负责人核查后处理。
3. 此流程只做逻辑恢复演练。另行保护数据库角色、签名密钥、凭据吊销记录、Broker ACL、配置文件及设备本地状态。演练库保持隔离。切换前需独立核对最新凭据代次、撤权、在途操作、待投递通知和设备账本，防止旧状态重新生效。切换、回切、连续归档、恢复点目标与恢复时长目标仍需现场验证。
