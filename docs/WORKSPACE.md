# Rust Workspace 工程设计

[总体设计](../DESIGN.md) · [数据库](DATABASE.md) · [通信协议](PROTOCOL.md) · [HTTP 契约](API.md)

[第六阶段构建与交付](STAGE6.md#构建与交付) 增加三种 Agent 候选包、服务端验签暂存、自动化检查及部署模板。打包与签名分别进行。

**第六阶段沿用三个可执行程序**，分别是设备 Agent、平台服务和测试模拟器。[Cargo.toml](../Cargo.toml) 中共有 9 个成员。参见[本地运行和验证](../README.md)、[后台服务部署](STAGE2.md)和[管理控制台](STAGE3.md)。

## 工程结构

```text
remote_ops/
├── Cargo.toml                         # 虚拟 workspace
├── Cargo.lock                         # 应用与库共用锁文件
├── apps/
│   ├── agent/src/
│   │   ├── main.rs                    # 采样调度、心跳、连接与回执
│   │   ├── collect.rs                 # 主机、网卡、磁盘采样
│   │   ├── probes.rs                  # 本机 HTTP 服务检查
│   │   └── service.rs                 # Windows SCM 入口
│   └── server/src/
│       ├── main.rs                    # 配置、连接池、HTTP 和 MQTT 任务
│       ├── admin.rs                   # 迁移、分区、组织初始化和部署确认
│       ├── http/                      # 账号会话、授权、审批、控制台和监控
│       ├── notify.rs                  # Webhook 投递、租约和重试
│       └── ingest.rs                  # MQTT 订阅、有界队列和入库回执
├── crates/
│   ├── protocol/src/                  # 共享消息结构与校验
│   ├── mqtt/src/                      # MQTT 5、双向 TLS 与发布封装
│   ├── domain/src/                    # 判序、实时状态与连续 CPU 计数
│   ├── agent-core/src/                # 采样窗口、连接序号、锁和 SQLite 队列
│   ├── server-core/src/               # 遥测事务、告警和快照
│   └── terminal-profile/src/          # 只读诊断与验收记录读取
├── tools/simulator/src/               # 模拟故障、重复上报、恢复
├── deploy/                            # systemd 单元与设备环境样例
├── migrations/                        # SQLx 内嵌 PostgreSQL 迁移
├── scripts/management.py              # 分组、授权、证书、告警和维护联调
├── scripts/demo.py                    # Linux 临时集成环境与验收
└── docs/contracts/                    # 设计契约及可校验样例
```

包名与 Rust 导入示例为 `ops-protocol` 和 `ops_protocol`。新增内部包 `publish = false`，沿用 edition 2021、`resolver = "2"` 和根锁文件。通用依赖版本集中在 `workspace.dependencies`，成员按需开启特性。遵循 [Cargo Workspace 说明](https://doc.rust-lang.org/cargo/reference/workspaces.html)。平台专用依赖放进各包的目标条件依赖。

## 依赖边界

| 包 | 直接依赖的内部包 | 对外责任与约束 |
| --- | --- | --- |
| `ops-protocol` | 无 | 定义状态、指标、事件和两类入库回执。校验版本、主题、范围和完整性，不依赖异步运行时 |
| `ops-domain` | `ops-protocol` | 接收消息和显式时间，判断连接顺序、数据新鲜度、业务健康和 CPU 告警连续性 |
| `terminal-profile` | 无 | 保留原有 `TerminalPlatform`。`acceptance-json` 按需开启 |
| `ops-agent-core` | `ops-protocol` | 管理每个身份的递增连接序号、独占文件锁、采样与缺失时隙、SQLite 队列和服务修订号 |
| `ops-mqtt` | `ops-protocol` | 复用 rumqttc、rustls、遗嘱和遥测发布逻辑。无数据库依赖 |
| `ops-server-core` | `ops-domain`、`ops-protocol` | 使用 SQLx 处理快照、历史、事件去重和告警事务 |
| `ops-agent` | `ops-agent-core`、`ops-protocol`、`ops-mqtt`、`terminal-profile` | Tokio 单线程入口，sysinfo 读取主机指标，使用本机目标判断。无 SQLx、Axum 或数据库凭据 |
| `ops-server` | `ops-server-core`、`ops-protocol`、`ops-mqtt` | Axum 负责鉴权和 HTTP 接口。组装后台接入与 PostgreSQL 连接池，使用 SQLx 完成登记、查询与管理命令 |
| `ops-simulator` | `ops-protocol`、`ops-agent-core`、`ops-mqtt` | 执行隔离环境下的服务事件回放，精确核验事件回执 |

## 运行与故障边界

[第五阶段](STAGE5.md#迁移与多实例) 支持多个 HTTP 实例，使用数据库租约选出唯一的接入实例，持有一个 MQTT 会话和一个容量为 128 的有序写入队列。单条写入限时 5 秒，队列满或超时后重新建立订阅。PostgreSQL 事务按设备加锁，指标与事件在提交后才发业务确认。Agent 独立调度采样、健康检查和 MQTT 握手，将结束的窗口与事件写入 SQLite。通知由独立任务领取数据库租约后发送。[第四阶段](STAGE4.md) 在服务端增加验收观察与通知升级任务，包登记和部署准备使用独立管理子命令。以下为完整工程的目标，分片消费和 SSE 尚未接入。

| 路径 | 执行方式 | 负载或故障处理 |
| --- | --- | --- |
| Agent 采样 | 单调时钟驱动，每个采集器有限并发，慢调用离开消息循环 | 跳过过期时隙，记录缺样。普通窗口可合并，事件和结果分别入账 |
| Agent 上报 | 独立任务驱动 MQTT，队列按条数和字节双重限额 | 先处理失效与退出，再传新鲜状态及待确认记录。历史回补限速，磁盘不可写则拒绝新变更 |
| 平台接收 | 按设备分配处理队列，数据校验后调用核心用例 | 数据库比较版本和唯一约束是最终判据。指标写入独立限流，不能挤占结果确认与撤权容量 |
| 业务提交 | 一个用例持有一个短事务，写状态、事件、审计和待发送记录 | 失败整体回滚。提交后才返回受理或业务确认，禁止持有数据库锁等待网络 |
| 后台工作 | 时间窗口、告警、通知、受理任务分别调度 | 通知按投递键重试。已存在发送意图的设备变更须核实，不能一律重放 |
| HTTP 与 SSE | 每次读取按权限过滤，事件只提示关联资源发生变化 | 慢订阅限量，超限断开后重新读取快照。授权变化时停止旧订阅 |

**启动顺序。** 平台先校验配置与受支持的数据库迁移版本，再检查存储、身份服务和 Broker，最后开放相应能力。部署流程单独执行迁移，服务运行账户无改表权限。Agent 先检查本地配置、凭据、磁盘与账本，再启用允许的采集和上报。退出先停止新受理，保持撤权有效，限时提交已接收数据和未完成标记，随后断开连接。

**配置边界。** Agent 配置包括 `target`、采样周期、队列条数与字节数、磁盘保留量、身份引用及可信管理端点。服务端配置包括连接池预算、工作并发、最大消息、时钟误差、保留期和通知渠道引用。配置校验失败不得部分应用。敏感值通过受限存储解析，日志只保留配置版本和错误码。资源初值依照[生命周期设计](DEVICE_LIFECYCLE.md#agent-运行与恢复)。

## 两条验收路径

1. **只读。** `Sampler` 产生指标，`ops-agent-core` 生成完整性摘要，`ops-protocol` 序列化。平台验证设备归属和连接，事务写入 `metric_windows`，定稿后推进 `alert_instances` 与通知。值班台通过 `GET /alerts` 和时间线核对触发与恢复。
2. **受控变更。** HTTP 层解析身份和请求，`ops-server-core` 校验权限及审批并取得占用。提交后查询任务状态，接收设备结果后按原操作核对和审计。各步骤的中断行为遵循[人工核实规则](ACCESS_CONTROL.md#中断与人工核实)。

## 构建与演进

- 首批先引入协议、领域模型、只读路径和模拟器，再实现变更。新包加入时同步更新根清单与锁文件。每次变更运行 `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`、`cargo test --workspace --all-features --locked`，另测默认特性。
- 设备包独立构建 `x86_64-unknown-linux-gnu`、`aarch64-unknown-linux-gnu`、`x86_64-pc-windows-msvc`。检查 `cargo tree -p ops-agent -e features`、产物大小与运行开销。每个平台分别验证服务启动、断网、升级及回退。交叉编译不能代替真机验收。
- 协议测试读取[契约样例](contracts/examples.json)，先做结构校验，再验证时序和拒绝条件。服务端集成测试使用临时 PostgreSQL，重放[上线清单](PRODUCTION_READINESS.md)的并发、中断和组织隔离用例。协议或数据库不兼容时先升级兼容读取端，再升级写入端，回退窗口结束后才移除旧结构。
