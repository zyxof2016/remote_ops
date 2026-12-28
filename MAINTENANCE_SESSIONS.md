# 内网设备的维护会话管理

当前已交付的是[只读诊断会话与现场核验](docs/CONSOLE_ADMIN.md#远程运维)。控制台使用 HTTPS，读取服务端已有遥测。后文涉及的交互维护通道仍为设计讨论，不属于当前实现。

## 当前会话契约

- `POST /approvals` 以 `remote_session` 申请单设备授权，绑定台账版本和当前部署。参数只允许 `diagnose` 或带探针与服务名的 `field_stop`。两项截止时间必须相等，服务端上限 20 分钟，控制台使用 15 分钟。
- 审批编号即会话编号。复用独立审批、拒绝和撤回流程。会话期间授权保持可撤销，每次新增诊断均重新验证申请人、审批人权限、授权期限、台账版本、部署和遥测状态。
- `GET /remote-sessions/{id}/events` 获取授权和事件时间线。`POST` 只接受固定类型及幂等键。四类采样操作为 `overview`、`metrics`、`services`、`confirm_stop`。`export` 仅记录已授权的历史报告导出。无命令、地址、路径或外部文件参数。
- 审计日志存放申请、复核、快照、导出和撤回记录。过期状态由截止时间计算。确认停服后，以告警 ID 连接工单事件。恢复许可和回执由既有故障处置流程单独管理。当前有设备范围权限的申请人、审批人或审计人员可查阅，撤销审批权限后审计权限本身不授予操作权。

## 交互维护设计草案

设备只安装一个 Rust Agent，不要求 OpenSSH 或独立堡垒机。下文设计会话管理接口、授权与清理规则，供平台和 Agent 共同实现。范围不包括远程 Shell 的输入输出协议和本地终端桥接。

会话遵守[设备身份与状态](docs/DEVICE_LIFECYCLE.md)、[连接判定](docs/MONITORING.md#连接与实时状态)和[统一权限与变更规则](docs/ACCESS_CONTROL.md)。首版交互维护默认关闭，仅在对应平台实际通过[分项验收](docs/PRODUCTION_READINESS.md#开放交互维护前)且组织批准开放后启用。后台终端状态只供诊断。

**最重要的验收场景**是管理员撤权时设备刚好断网。平台要立即阻止继续访问，设备要能独立收回权限。控制台分别显示平台的决定和设备最后确认的状态。

## 1. 通信边界

| 参与方 | 建议通道 | 责任 |
| --- | --- | --- |
| 浏览器与平台 | HTTPS API | 提交申请、审批、查询、撤销。服务端根据登录身份和设备范围鉴权 |
| 平台到浏览器 | 现有 SSE | 显示状态、截止时间、关闭原因。重连先查快照，再按版本更新 |
| Agent 与平台 | 常驻 MQTT 5 + mTLS 管理连接 | 设备身份、在线状态、维护能力、撤权通知和清理确认。维护权限不允许离线积压或保留 |
| 浏览器、Agent 各自与平台 | 按需使用 WSS | 两端分别认证。浏览器校验登录与来源，设备端校验设备身份。平台执行持续鉴权、资源限额和即时关闭 |

Agent 需要能主动访问组织批准的管理端点。设备无需公网 IP 或公网入站端口。若现场网络只批准访问 MQTT Broker，需单独评估实时交互所需的网络许可，不能依据设备在线就认定终端可用。

管理消息和实时交互分别限制速率、缓冲和并发。交互内容不走普通任务队列，不在断线后补发。浏览器不持有设备证书或 Broker 凭据。设备证书识别设备，操作人的身份、审批和本机安全策略共同决定其权限。

### 三个目标平台共用终端能力接口

首版将系统差异留在 Agent 的平台层。Linux 的两种处理器架构共用显示规则，Windows 单独处理尺寸范围。平台层只报告终端能力。授权、审计、等待超时和重复申请仍由会话服务统一处理。

| 设备 | Rust 构建目标 | 字符尺寸校验 | 本轮验证 |
| --- | --- | --- | --- |
| Linux x86_64 | `x86_64-unknown-linux-gnu` | Linux 共用规则 | 本机运行兼容性测试 |
| Linux ARM64 | `aarch64-unknown-linux-gnu` | Linux 共用规则 | QEMU 模拟运行兼容性测试 |
| Windows x86_64 | `x86_64-pc-windows-msvc` | Windows 规则 | MSVC 目标编译库，GNU 目标链接测试程序。本轮未在 Windows 运行 |

[`NativeTerminal`](crates/terminal-profile/src/native.rs) 和 `PlatformReport` 都实现了 [`TerminalPlatform`](crates/terminal-profile/src/lib.rs)。设备端调用 `NativeTerminal::detect` 取得一次只读快照，服务端使用设备传入的报告。控制台分别展示两个状态。

- **本地控制台**由 `capabilities()` 和 `viewport()` 描述，表示当前进程能否识别本地终端、读到多少列和行。缺少尺寸时返回 `None`。
- **后台终端能力**由 `service_terminal_status()` 单独报告。Linux 的 PTY 和 Windows 的 ConPTY 都需要独立证据。`NativeTerminal` 和 `PlatformReport` 单独使用时始终返回 `ServiceTerminalStatus::Unverified`。用 [`DeployedTerminal`](crates/terminal-profile/src/acceptance.rs) 包装任一快照，即可通过原接口读取部署验收结论。

```rust
use terminal_profile::{NativeTerminal, ProbePolicy, ServiceTerminalStatus, TerminalPlatform};

let snapshot = NativeTerminal::detect(ProbePolicy::Enabled);
let display: &dyn TerminalPlatform = &snapshot;
println!("{:?} {:?}", display.capabilities(), display.viewport());
assert_eq!(display.service_terminal_status(), ServiceTerminalStatus::Unverified);
```

同一个 Agent 在前台运行时可能显示“本地控制台已检测到”，以服务方式运行时可能显示“本地控制台未检测到”。没有验收记录时，两次的后台终端能力都应显示“未验证”。旧代码中限定路径 `Unavailable::BackendUnavailable` 暂保留为已弃用的关联常量，枚举变体名、调试输出和导入请迁移到 `ConsoleNotDetected`。

| 本机情况 | `capabilities()` 结果 | `viewport()` |
| --- | --- | --- |
| 目标不支持 | `UnsupportedTarget` | `None` |
| 受支持的平台禁用探测，默认策略 | `DisabledByPolicy`，不读取标准流 | `None` |
| 标准输入或标准输出没有被识别为终端 | `ConsoleNotDetected` | `None` |
| 两者均被识别为终端，但读不到有效尺寸 | `Unverified` | `None` |
| 两者均被识别为终端，尺寸有效 | `Ok`，只读实现的 `resizable` 为 `false` | 实际列数与行数 |

调用方依据本机策略选择 `ProbePolicy`。启用后，[Rust 的 IsTerminal](https://doc.rust-lang.org/std/io/trait.IsTerminal.html) 分别判断标准输入和标准输出，句柄异常也可能返回 `false`。仅对标准输出使用 [terminal_size](https://docs.rs/terminal_size/0.4.4/terminal_size/) 查询尺寸，不从标准错误或环境变量猜测。窗口、策略或运行环境变化后重新采样。读取尺寸成功不代表当前实现可以修改窗口。

尺寸使用字符列数和行数，顺序为 `check_size(columns, rows)`。例如 120 列、32 行在三个平台的数值表示范围内。[Linux 窗口尺寸](https://man7.org/linux/man-pages/man2/TIOCSWINSZ.2const.html) 使用无符号短整数，[Windows 控制台坐标](https://learn.microsoft.com/en-us/windows/console/coord-str) 使用有符号短整数。接口拒绝非正数和越界值，防止截断。该校验只判断可表示性，实际显示缓冲区还需独立的内存上限。

可用 `cargo test -p terminal-profile` 运行[兼容性测试](crates/terminal-profile/tests/compatibility.rs)，用 `cargo run -p terminal-profile --example inspect_console` 运行[本地检查示例](crates/terminal-profile/examples/inspect_console.rs)。测试时分别检查带控制台、重定向输入、重定向输出和无控制台的情况。

### 接入部署验收结果

部署系统提供当前服务环境的**后台终端专项验收**结果。普通安装成功、Agent 在线、本地控制台有输出都不能代替该项验收。这是有时效的诊断信息，不能据此推断设备此刻可达或授予访问权。

| 最新记录 | `service_terminal_status()` | 显示 |
| --- | --- | --- |
| 匹配且有效，专项验收明确通过 `passed` | `Available` | 可用 |
| 匹配且有效，专项验收明确失败 `failed` | `Unavailable` | 不可用 |
| 未执行、中断、超时或无法判定 `inconclusive` | `Unverified` | 未验证 |
| 缺失、撤回、来源未确认、格式异常、部署不匹配、平台不支持或已过期 | `Unverified` | 未验证 |

调用方从设备清单独立取得当前组织、设备、部署 ID 和目标平台，不能用验收记录自行填充当前清单。重新部署或变更服务账号、权限、运行环境时更新 `deployment_id`。记录与清单必须逐项一致，快照平台也要匹配。验收时间和失效时间均为 UTC Unix 秒，有效区间为 `checked_at <= now < expires_at`。有效期由部署方制定。

**验收记录的顺序由平台管理。** 部署系统作为验收项的唯一可信发布方，在组织、设备、部署 ID 和验收项范围内分配单调递增的 `revision`。平台校验发布身份、数据归属和验收项，追加记录来源、版本、发布或撤回决定、收到时间与原因，并在同一事务中更新最新版本。版本和发布身份保存在导入记录外层，不修改现有 Rust JSON 格式。

| 输入 | 当前展示 |
| --- | --- |
| 新版本有效结果 | 用当前部署及该版本重新判断。较新的失败或无结论覆盖此前通过 |
| 较旧版本迟到、同版本同内容重投 | 保留原最新版本，重投幂等。不能按文件到达时间选取 |
| 同版本不同内容 | 隔离冲突，显示未验证并告警，等待发布方提供更高版本的明确决定 |
| 较新版本撤回、已确认的新版本内容损坏或已过期 | 保留该版本号，展示未验证，禁止回退到旧通过记录 |
| 无法核实来源、部署变更或读取失败 | 不采信不可信输入，不允许其推进版本。无法读取可信当前记录时展示未验证，恢复后重新读取 |

例如第 8 版失败后迟到的第 7 版通过应被忽略。第 9 版撤回后重发第 8 版仍显示未验证。只有新的可信决定可以重新给出结论。控制台同时展示验收时间、有效期和原因。每次刷新只向 `DeployedTerminal` 传入可信的当前记录，缺失或不可采信时传入 `None`。库每次查询重新检查时间，可通过 `assessment_at(now)` 获取 `Expired`、`DeploymentMismatch` 等原因。当前库只判断一条记录，版本存储与来源验证属于待实现的平台职责。

```rust
use terminal_profile::{
    DeployedTerminal, Deployment, ServiceTerminalStatus, TerminalAcceptance, TerminalPlatform,
};

fn service_status(
    snapshot: &dyn TerminalPlatform,
    inventory: &Deployment,
    latest: Option<&TerminalAcceptance>,
) -> ServiceTerminalStatus {
    let view = DeployedTerminal {
        platform: snapshot,
        current: inventory,
        acceptance: latest,
    };
    view.service_terminal_status()
}
```

直接传入 Rust 结构体无需额外依赖。若部署系统导出 JSON，启用 `acceptance-json` 后用 `TerminalAcceptance::from_json(bytes)` 解析。解析只校验数据格式。平台字段可填 `linux_x86_64`、`linux_arm64` 或 `windows_x86_64`。

下面用模拟记录运行[导入示例](crates/terminal-profile/examples/inspect_acceptance.rs)。示例读取运行它的机器的平台，以下数据适用于 Linux x86_64。将最后一个部署 ID 参数换成 `deploy_43`，应看到“未验证”和 `DeploymentMismatch`。

```sh
now=$(date +%s)
record=$(mktemp)
cat > "$record" <<EOF
{
  "deployment": {
    "org_id": "org_01",
    "device_id": "edge_17",
    "deployment_id": "deploy_42",
    "target": "linux_x86_64"
  },
  "terminal_result": "passed",
  "checked_at": $now,
  "expires_at": $((now + 3600))
}
EOF
cargo run -p terminal-profile --features acceptance-json --example inspect_acceptance -- \
  org_01 edge_17 deploy_42 "$record"
rm -f "$record"
```

## 2. 四个标识

| 标识 | 生命周期 | 约束 |
| --- | --- | --- |
| `device_id` | 注册至退役 | 全局唯一且不复用，由可信登记记录确定所属组织，不能由上报正文覆盖 |
| `connection_id` | 一次设备管理连接 | 重连即更换。同步绑定当前 `identity_epoch` 与 `connect_seq`，旧事件不得刷新新连接状态 |
| `request_id` | 一次维护申请 | 绑定申请人、设备、工单、维护范围、审批人和截止时间，最多创建一个会话 |
| `session_id` | 一次人工维护会话 | 绑定申请、操作人当前登录、设备和原连接。仅作资源标识，持有 ID 不代表有权限 |

平台还要保存 `version` 处理并发状态更新。单独生成可公开记录的 `audit_ref`，方便跨服务对账。登录令牌、访问凭据和设备私钥不得进入 URL、应用日志或审计事件。

### 从点击远程终端到确认关闭

平台用一条维护会话记录表达“谁获准在什么时间维护哪台设备”。`session_id` 只定位该记录。浏览器和 Agent 分别证明自己的身份，平台分别核对它们是否符合这条记录的约束。连接先后顺序、客户端自报的设备名、相同的出口 IP 或相同的会话编号都不能证明有访问权。

![维护会话授权时序图，涵盖申请、并行核验、拒绝、撤权与清理](docs/maintenance-authorization.png)

[编辑 Mermaid 时序图源文件](docs/maintenance-authorization.mmd)

图中“授权与审计”是平台内部职责，可以放在现有 Rust 服务和 PostgreSQL 中。图中省略 MQTT Broker 的消息转发，展示两端的授权判断与状态变化，不涉及终端数据传输。状态通知只发给仍有查询权限的用户。

| 核验对象 | 平台需要确认 | 不能通过的情况 |
| --- | --- | --- |
| 操作人 | 当前已认证的组织、用户、原登录和所需权限与审批一致 | 他人知道编号，原用户已注销，或另一标签页试图接管 |
| 设备 | 已认证设备及原管理连接仍符合授权，且本机策略允许维护 | 设备被停用、连接已更换，或设备只上报了心跳 |
| 授权记录 | 同一份审批仍有效，状态允许且未被撤销，没有其他操作者占用 | 迟到的确认、审批过期或同一份审批被重复使用 |

例如 `ms_028` 已批准用户甲维护 `edge_17`。用户乙知道编号也无权访问。如果设备在等待确认期间重新上线，设备编号虽然没有变化，原管理连接已失效。平台停止这次尝试并核查清理结果。此时即使收到了旧连接的成功确认，也不能把会话改回 `active`。

## 3. 申请、会话与设备清理

审批结果属于申请。会话有独立的授权状态与清理状态。首版每设备最多一名操作者，不允许多标签页同时接管。进入 `reserved` 前须取得[整台设备的变更占用](docs/ACCESS_CONTROL.md#设备变更互斥)。普通变更、升级或待核实任务已占用时拒绝预留，不消耗审批。占用期间仍可进行有权的只读诊断与保护性撤权。

```mermaid
stateDiagram-v2
    [*] --> Pending
    Pending --> Denied: 驳回
    Pending --> Expired: 申请过期
    Pending --> Revoked: 撤回
    Pending --> Approved: 审批通过
    Approved --> Expired: 未使用且到期
    Approved --> Revoked: 撤销未使用审批
    Approved --> Reserved: 一次性消费审批并预留设备
    Reserved --> Active: 当前连接确认且再次鉴权通过
    Reserved --> Closing: 超时、拒绝或撤权
    Active --> Closing: 退出、失联、超时或撤权
    Closing --> Closed: 已确认清理
    Closing --> Unconfirmed: 确认超时
    Unconfirmed --> Closed: 核实原会话已清理
```

| 平台会话状态 | 允许继续访问 | 是否占用设备名额 | 控制台文案 |
| --- | --- | --- | --- |
| `reserved` | 否 | 是 | 等待设备确认 |
| `active` | 仅当所有授权条件仍成立 | 是 | 维护中 |
| `closing` | 否 | 是 | 已停止访问，等待设备确认 |
| `unconfirmed` | 否 | 是 | 已停止访问，清理待核实 |
| `closed` | 否 | 否 | 已确认关闭 |

只有 `active` 能通过访问检查。管理员撤权、注销、权限变化、现场禁用、超过截止时间或连接失效都要立即拒绝后续访问，即使数据库里的状态暂时没更新。退出时先停止访问，再等待设备确认。迟到的激活或续期事件不能让会话重新生效。

恢复连接后只核对原会话清理结果。受信的设备清理证明或[独立现场核查](docs/ACCESS_CONTROL.md#中断与人工核实)通过后才能解除占用。普通心跳和超时均不能证明清理完成。清理失败或超时立即产生[紧急告警](docs/MONITORING.md#值班与通知)。值班人员确认告警不能解除占用。

## 4. 控制台 API

字段和返回类型见 [OpenAPI 契约](docs/contracts/openapi.yaml)。以下路径均以 `/api/v1` 开头，只管理访问权限与状态。平台在每次调用时检查组织、用户、设备范围与目标记录之间的关系。

| 方法与路径 | 行为 |
| --- | --- |
| `POST /maintenance-requests` | 提交设备、工单、原因和期望时长。平台从登录态取得操作者，检查 MFA 和维护窗口 |
| `GET /maintenance-requests/{id}` | 查看本人或有审批权限的申请，取得当前版本与期限 |
| `POST /maintenance-requests/{id}/revoke` | 撤回申请，已使用时同时启动相关会话的撤权核实 |
| `POST /maintenance-requests/{id}/decision` | 授权审批人批准或驳回。禁止自批，不能扩大申请范围 |
| `POST /maintenance-sessions` | 申请人使用已通过的申请。复查授权、设备在线及本地策略，原子占用设备，返回 202 与当前状态 |
| `GET /maintenance-sessions/{id}` | 返回授权状态、截止时间、清理结果及状态版本。查询不延长会话 |
| `POST /maintenance-sessions/{id}/revoke` | 本人结束或管理员强制撤销。重复撤销返回现状，禁止覆盖首次撤销原因 |
| `GET /maintenance-sessions/{id}/events` | 仅向有权查阅者推送状态变化。失去读取权限时终止订阅 |

变更请求带 `Idempotency-Key`，按[统一幂等与错误规则](docs/ACCESS_CONTROL.md#鉴权与审批)处理。查询历史结果前重新鉴权，重复创建返回原会话的当前状态。设备占用或原连接已变化返回 409，不允许迟到的重试重新激活已结束会话。

一次网络中断后的状态查询示例

```json
{
  "session_id": "ms_028",
  "device_id": "edge_17",
  "state": "unconfirmed",
  "access_allowed": false,
  "close_reason": "operator_revoked",
  "device_cleanup": "unknown",
  "version": 5,
  "audit_ref": "audit_741"
}
```

## 5. 时间和失效规则

以下是首轮测试参数，可根据现场断网时长和风险调整。

| 参数 | 建议初值 | 约束 |
| --- | --- | --- |
| 首次使用截止 `redeem_by` | 批准后 2 分钟 | 必须在此前消费审批并完成预留，未使用即过期。已经预留的会话受独立的授权截止约束 |
| 等待设备确认 | 15 秒 | 超时停止本次尝试，进入清理流程 |
| 维护总时长 | 最长 30 分钟 | 截止取预留时间加批准时长、审批指定的绝对结束时间 `authorized_until`、维护窗口结束时间和人员授权到期时间中的最早值。预留时已到期则拒绝 |
| 人员空闲上限 | 5 分钟 | 只认有效人员操作，心跳、屏幕刷新、持续输出均不重置 |
| 设备本地授权租期 | 最长 30 秒 | 仅在平台复核权限有效时延长，任何续期均受绝对截止时间约束 |
| 清理确认等待 | 15 秒 | 未获确认则显示待核实并告警 |

**断网时的具体表现**。假设 10:00:00 设备最后一次确认授权有效至 10:00:30，10:00:05 发生网络中断，10:00:08 管理员撤权。平台在 10:00:08 停止访问。假如设备尚未检测到断线，其本地授权最晚应在 10:00:30 到期。平台在 10:00:23 仍未收到清理确认就显示“清理待核实”。重新联网后只核实清理结果。再次维护需新申请。

设备检测到失联时提前失效。租期必须有固定截止时间，不能从收到一条延迟消息时重新计满 30 秒。对时不可信、设备从休眠中恢复或进程重启时，先拒绝旧授权。持续时间采用单调计时，绝对期限另行校验。Rust 的 `Instant` 在不同平台上对系统休眠的计时行为可能不同。30 秒是授权失效目标，实际资源清理时间另行测量。

## 6. Rust 模块与存储

- **平台端**。Axum 做身份与请求校验，`access_policy` 判断范围与时限，`session_manager` 集中处理状态变更，`audit` 写入审计。授权存储不可用时拒绝新授权与续期。撤权时即使审计写入失败也要先阻断访问，记录故障并补审计。
- **Agent 端**。一个二进制内分开维护 `device_identity`、`local_policy`、`session_guard` 和 `cleanup`。由单个任务负责本机维护状态，使用有界队列。撤权与计时器不等待普通指标写入。启动时检查残留资源，拒绝从本地记录恢复旧权限。
- **权限隔离**。监控进程使用非特权账户。限制维护身份访问设备密钥、Agent 配置和审计数据。同一二进制内的 Rust 模块之间没有操作系统级权限隔离。若维护身份可以读取 Agent 私钥或修改其策略，先解决系统账户和文件权限隔离，再开放交互维护。
- **审计**。记录申请人、审批人、设备、工单、授权范围、截止时间、拒绝与撤销原因、清理证据和时间。普通日志不记录交互正文。若需录像，单独设置阅读权限、加密、保留期和访问审计。

PostgreSQL 持久化申请、会话快照和追加式事件。设备 ID 与申请 ID 各自全局唯一。消费审批、创建 `device_operations` 占用、会话预留和审计同一事务提交。会话通过非空、唯一的 `operation_id` 关联同组织、同设备、同申请的占用。跨任务排他性由[共用占用表的唯一索引](docs/ACCESS_CONTROL.md#设备变更互斥)保证。以下会话表约束已包含在[建表草案](docs/contracts/schema.sql)中，无需重复执行。

```sql
CREATE UNIQUE INDEX maintenance_one_per_request
    ON maintenance_sessions (request_id);

CREATE UNIQUE INDEX maintenance_device_busy
    ON maintenance_sessions (org_id, device_id)
    WHERE state IN ('reserved', 'active', 'closing', 'unconfirmed');
```

状态变更校验原状态与版本，在事务内递增版本。多个服务实例处理同一设备时以数据库结果为准。重复事件按事件 ID 去重。只有核实清理并转为 `closed` 时才在同一事务按原操作 ID 释放占用和记录审计。平台重启后对遗留会话停止授权并核对设备状态，不能只凭数据库中残留的 `active` 恢复访问。审计故障按[应急记录规则](docs/ACCESS_CONTROL.md#审计与故障处理)处置。

## 7. 验收用例

| 输入或故障 | 必须成立的结果 |
| --- | --- |
| 两位操作者同时申请使用同一设备 | 至多一个预留成功，另一方收到冲突 |
| 服务重启、升级和维护同时申请占用 | 同一设备至多一个成功，其他批准项未消费。旧清理事件不释放新占用 |
| 审批后首次使用超时，或实际授权结束早于批准时长 | 过期审批无法预留，已预留会话遵守最早的实际结束时间 |
| 浏览器重试同一个创建请求 | 返回原会话，不产生第二个会话 |
| 设备重连后旧连接迟到确认 | 不激活、不延长、不影响新连接 |
| 撤权与续期并发 | 撤权生效后不能重新授权，旧通知不延长截止时间 |
| 设备断网时撤权 | 平台立即拒绝，本地授权按期限失效，设备清理单独确认 |
| 持续输出且无人操作 | 仍按空闲时间退出 |
| 设备休眠超过授权期限或系统时间回拨 | 恢复时拒绝旧授权 |
| 服务端重启、Agent 崩溃或数据库中断 | 不自动恢复权限，需核实残留状态 |
| 监控队列塞满 | 撤销与超时仍生效，内存占用有上限 |
| 操作人访问其他组织的会话或审批本人申请 | 拒绝并记录审计事件 |
| 另一名同组织运维员知道会话编号，或原用户注销后重新登录 | 不允许接管原会话 |
| 两端核验顺序互换，只有一端核验成功 | 始终不开放访问，等待超时后进入清理 |
| MQTT 心跳正常，但实时会话已断开 | 设备仍可显示在线，原会话停止访问 |

## 参考

- [OWASP 会话管理指南](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) 和 [WebSocket 安全指南](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html) 涵盖持续鉴权、会话到期、退出与日志保护。
- [OWASP 资源访问控制指南](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html) 说明为何知道资源标识仍须逐项鉴权。
- [Rust Instant 文档](https://doc.rust-lang.org/std/time/struct.Instant.html) 说明系统休眠与时钟差异。[PostgreSQL 部分索引文档](https://www.postgresql.org/docs/current/indexes-partial.html) 说明如何对部分行强制唯一性。
