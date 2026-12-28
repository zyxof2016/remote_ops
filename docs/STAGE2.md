# 第二阶段部署与验收

[本地运行](../README.md) · [设备生命周期](DEVICE_LIFECYCLE.md) · [通信协议](PROTOCOL.md) · [上线检查](PRODUCTION_READINESS.md)

首次部署可使用[接入单生成设备配置并在目标机核验](FIELD_GUIDE.md#实施人员)。已有设备升级沿用原身份与部署流程。

设备继续只安装一个 Rust Agent。SQLite 随程序编译，无需单独启动数据库。设备只向 Broker 上报遥测、订阅自己的入库回执，并按本机配置访问回环 HTTP 健康端点。告警外发由服务端负责。

## 升级已有联调环境

1. 停止旧 Agent 和平台服务，备份 PostgreSQL 与设备状态目录。保留设备证书、设备 ID、部署 ID 和原连接序号。
2. 在工作区执行 `cargo build --locked --workspace`。向迁移进程提供 `DATABASE_URL`，执行 `target/debug/ops-server migrate`，再执行 `target/debug/ops-server partitions`。[第八个迁移](../migrations/0008_monitoring.sql) 增加事件历史标记、合并查询视图、通知字段与入队触发器。不要在运行库导入设计草案。
3. 先启动新平台，确认 `/readyz` 返回 200，再启用新 Agent。新 Agent 需要平台的指标回执，旧平台无法确认且可能拒收新字段。确认设备 ID、证书对应的 Broker ACL 及部署 ID 一致。仅在测试身份上运行模拟器。
4. 本阶段未提供自动降级。回退需核对双方协议和本地状态兼容性，禁止把已使用的连接序号或事件序号回滚。旧版模拟器的事件序号没有写入新队列。已运行过旧模拟器的测试设备请使用新登记的测试身份，避免重用历史事件序号。

## Linux 服务

使用 [systemd 单元](../deploy/ops-agent.service) 和 [环境文件样例](../deploy/agent.env.example)。以下路径用于隔离测试机，永久安装由设备管理员操作。只复现验收时可使用后文临时用户服务，无需修改系统。

- 在目标架构构建 `cargo build --release --locked -p ops-agent`。由管理员安装到 `/usr/local/bin/ops-agent`，服务账号只需执行权限。准备专用非登录用户和组 `ops-agent`。
- 将实际配置放到 `/etc/remote-ops/agent.env`。证书和密钥采用绝对路径。服务账号可读自己的私钥，不可修改程序、配置和证书。不要授予数据库、平台令牌或 CA 签发权限。
- 将单元放到 `/etc/systemd/system/ops-agent.service`。`StateDirectory=remote-ops` 为状态分配 `/var/lib/remote-ops`，与样例配置保持一致。该目录需使用本地持久盘。单元对十分钟内的启动次数设上限 3，异常退出 10 秒后重启。网络中断由进程内退避处理。

在已配置的测试机上核对单元并手动启动，检查状态和日志。按需由管理员设置开机策略。

```bash
systemd-analyze verify /etc/systemd/system/ops-agent.service
systemctl daemon-reload
systemctl start ops-agent.service
systemctl status ops-agent.service
journalctl -u ops-agent.service -n 50
systemctl stop ops-agent.service
```

## Windows 服务

Windows x86_64 使用同一程序的 [SCM 入口](../apps/agent/src/service.rs)。服务名为 `RemoteOpsAgent`，程序路径示例为 `"C:\Program Files\RemoteOps\ops-agent.exe" --service`。前台调试省略 `--service`。由安装人员为单独的低权限服务身份配置相同环境变量，路径均使用绝对路径。可将状态放到 `C:\ProgramData\RemoteOps\state`，只授予该身份必要的目录读写权限。服务环境中的 JSON 直接使用对象文本，不带外层 shell 单引号。

SCM 的停止及系统关机通知会要求 Agent 退出。服务进入运行状态表示本地初始化已完成，设备是否在线由平台另行判定。第六阶段已用 Windows 原生前台进程验证跨版本启动和新鲜指标，仍须在 Windows 上验收服务账户权限、停启、重启后缓存恢复、盘符、网卡和证书读取。

## 采集与业务检查

| 数据 | 实际采集规则 |
| --- | --- |
| CPU、内存使用率和可用字节 | 每 5 秒采样，UTC 30 秒窗口。CPU 首次读数预热 |
| 网卡接收和发送 | 按网卡分组，按实际经过时间计算字节每秒。无基线、计数器回退或间隔超出 2.5 至 7.5 秒时保留缺样 |
| 可用磁盘空间及比例 | 按挂载点分组，UTC 每分钟一次，分钟结束后提交 |
| 服务健康 | 只取 HTTP GET 返回码。2xx 健康，超时、连接错误、其他状态码为异常。首次健康建立基线，首次异常或后续变化产生事件 |

[采集器](../apps/agent/src/collect.rs) 对挂载点和网卡名分别排序，各取前 32 项。名称须为有效 UTF-8、非空、无控制字符且不超过 128 字节。看到的设备和挂载点取决于服务账号与宿主环境。

[健康检查](../apps/agent/src/probes.rs) 默认关闭。以下示例要求本机已有只读、无副作用的健康端点。更新本机环境后重启 Agent。

```bash
export OPS_PROBES='{"api":"http://127.0.0.1:9000/health","worker":"http://[::1]:9100/ready"}'
export OPS_PROBE_INTERVAL_SECS=15
```

最多 32 个服务。逻辑名由 1 至 64 个英文字母、数字、下划线或连字符组成。周期为 5 至 30 秒，默认 30 秒，超时 2 秒。地址必须为 HTTP 回环 IP，不接受域名、用户信息、查询串或片段，不使用代理，不跟随重定向。上报逻辑名称、状态、时间和修订号。未配置或检查结果过期时，不能由“在线”推断“健康”。

## 离线数据和入库回执

`OPS_STATE_DIR/<device_id>/1/` 保存锁、连接序号、`telemetry.sqlite3` 和初始化标记。[SQLite 队列](../crates/agent-core/src/journal.rs) 使用 `synchronous=FULL`。只持久化已经结束的统计窗口。退出时尚未闭合的窗口可能丢失。服务修订号、事件序号和事件在同一事务中写入。

| 队列 | 容量和处理 |
| --- | --- |
| 统计窗口 | 合计 512 个，先处理近期数据。满时淘汰最老记录，接近 7 天的过期记录也会清理。每分钟 2 个主机窗口和 1 个磁盘窗口时约有 2 小时 50 分钟的空间 |
| 服务事件 | 1,024 条，按写入顺序上报。满时保留已有记录，累计缺失序号，收到回执腾出空间后插入 `data_gap` 事件 |
| 上次心跳 | `outbox.events` 和 `outbox.windows` 是待确认数，包含正在发送的记录。`dropped` 为本地累计丢弃数，非零时上报 `degraded=true`。断网期间页面只能展示上一次信息 |

平台提交事务后发回执。每类队列各允许一个待确认项。超过 10 秒未获确认，Agent 重连后使用相同记录标识重发。跨连接和超龄记录进入历史，指标按窗口与维度去重，查询优先使用实时值。补传不会刷新在线状态、推进连续 CPU 阈值或追发一次已经恢复的故障。完整丢失的状态目录不能靠首次初始化自动辨别。若状态缺失、部署不匹配或磁盘写入失败，停止使用该身份并核查，切勿删除缓存来清除降级标记。

## Webhook 通知

默认不向外部发送。要在隔离环境启用，先按 [README](../README.md#1-初始化空库) 启用组织、组和接收用户。管理进程使用该库的 `DATABASE_URL` 登记第一版路由。下面的域名是占位符，改为已批准的测试接收端后，在平台进程配置地址并启动服务。

```bash
OPS_ORG_ID=org_01 OPS_GROUP_ID=north OPS_USER_ID=observer target/debug/ops-server route
export OPS_WEBHOOKS='[{"org_id":"org_01","group_id":"north","version":1,"url":"https://notify.example.invalid/ops"}]'
target/debug/ops-server serve
```

每组一个静态接收人，服务端最多配置 128 个目标。路由版本必须匹配。目标仅在平台配置中保存，使用 HTTPS，本机回环测试允许 HTTP。没有数据库路由时不会入队。已有路由但缺少对应地址时，通知保持排队。告警恢复时，平台取消尚在排队的故障投递。

[投递任务](../apps/server/src/notify.rs) 领取 30 秒租约，复核告警版本、设备启用状态、组、路由、成员权限及维护窗口。HTTP 请求不持有数据库行锁，禁用代理和重定向。每次 POST 超时 5 秒。接收端应按 `Idempotency-Key` 去重，该值等于 JSON 的 `delivery_id`。正文还含 `org_id`、`device_id`、`alert_id`、`version`、`kind`、`at`、`rule_id`、`dimension`、`severity`。`kind` 分为 `fired` 和 `recovered`。

2xx 标为 `submitted`，仅证明接收端接受请求。408、429、5xx 或传输错误在 30、120、300 秒后重试。最终明确拒绝记为 `failed`，传输结果不明记为 `unknown`。已发出的 HTTP 请求无法撤回。接口按告警版本显示投递状态及尝试次数。[第三阶段](STAGE3.md) 已加入平台人工确认与维护窗口。生产接入还需接收端鉴权、轮值和升级策略。

## 复跑和排查

```bash
cargo build --workspace --locked
python3 scripts/demo.py --systemd --check-contracts
```

`--systemd` 要求当前用户有可用的 systemd 用户管理器，在探针和补传场景临时启动并停止用户单元。`--check-contracts` 需要 PyYAML 与 jsonschema 4。可去掉任一选项。脚本在回环地址提供测试服务和 Webhook 接收器，不使用真实值班渠道。

1. 验证登记、授权隔离、双向 TLS、真实主机指标、遗嘱、事件重投和恢复。
2. 让本机 HTTP 服务返回异常，首个通知返回 503，核对重试的投递 ID 和内容不变，再验证服务恢复通知。
3. 停止 Broker，等 SQLite 中出现故障事件和统计窗口，重启 Agent 并在离线时恢复服务。重新启动 Broker，核对指定窗口仅出现一次、故障与恢复按序标为历史、缓存清空、告警和通知没有重复。
4. 使用 `--keep` 保留本轮页面。平台可用但数据未知时，先检查时钟、心跳和完整采样窗口。缺少回执时检查平台迁移版本、Broker ACL、凭据代次、部署 ID 和平台订阅。结束后按 Ctrl+C 清理。
