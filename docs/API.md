# 控制台 API 契约 v1

[日常运维与变更验收](P0_WORKFLOW.md) 包含工作台、站内通知、故障工单、独立审批、现场实施、恢复结单和 Agent 升级回退。

[账号与发布管理操作](CONSOLE_ADMIN.md) 使用当前登录组织。用户变更携带成员修订号作为 If-Match。首次邀请或重置响应中的邀请码仅返回一次，重试不重放秘密。上传以登录组织、人员、上传 ID 和序号隔离，第一个分片会替换该用户未完成的其他上传。提交时以完整文件字节数和 SHA-256 确认内容，服务端验证预置密钥下的两份签名。

[OpenAPI 3.1 文件](contracts/openapi.yaml) · [数据库与事务](DATABASE.md) · [设备消息](PROTOCOL.md) · [角色和权限](ACCESS_CONTROL.md)

**首次激活**见[接入流程](AGENT_ENROLLMENT.md)。设备管理员用会话和设备版本申请限时授权。设备持激活码和本地签名的 CSR 兑换首代证书。激活码不会放进 URL。恢复只返回同一份证书和配置。安装包状态增加 signature 和 mqtt_port，客户端按接入手册中的字节格式验证签名。设备续期从 MQTT TLS 端口协商独立 ALPN，详见[设备协议](PROTOCOL.md)。

**第五阶段范围**见[运行指南](STAGE5.md)。`GET /auth/oidc/start` 和 `GET /auth/oidc/callback` 为浏览器 303 跳转。回退复用发布审批与 `POST /rollouts`，由 `rollback_of` 绑定原批次。`GET /devices/{device_id}/metrics/hourly` 按小时查询最长 90 天。`/livez`、`/readyz`、`/metrics` 位于站点根路径，独立于管理 API。

本契约描述控制台、平台服务之间的 HTTPS JSON 请求和 SSE 状态提示。路径均相对于 `/api/v1`。完整字段、必填项、枚举、错误和参数以 OpenAPI 文件为准，以下补充跨字段约束及操作顺序。外部身份提供方登录、设备证书签发、安装包分发、告警渠道供应商和部署验收导入属于独立的受信集成边界，不能用普通控制台请求替代。

**第四阶段范围**见[发布、值班与审计接口](STAGE4.md#api-与审计)。`/approvals` 新增 `rollout`、`schedule` 和 `rule_change`。发布按设备顺序冻结部署及台账版本。设备快照增加实报 `config_version`，告警时间线增加各层级的 `deliveries`。

**审批反馈**　审批列表和详情增加可选字段 `review_note`、`revocation_note`、`result_id`。仅向具备原申请读取权限的人员返回。结果编号指向授权、维护窗口、排班、发布批次、工单或设备变更。规则使用规则 ID 与 `parameters.expected_version + 1` 定位。结果对象仍须单独检查权限。旧记录缺失的字段省略。自动发布的 `consumed` 代表已创建批次，最终状态以该批次的设备验收结果为准。

**第三阶段范围**见[管理接口与操作条件](STAGE3.md#申请审批和执行)。实现账号会话、按组织、组或设备过滤、登记与编辑、分组、角色授权、证书轮换、紧急隔离、告警确认和维护窗口。`GET /me` 增加有效授权 `grants`。控制台每 30 秒刷新，监控页每 10 秒刷新。旧 Bearer 入口仅允许纯查看账号执行 GET。外部身份、SSE、其他任务与控制接口仍为目标契约。

**第二阶段新增查询字段。** 设备详情返回 `services[]`、`degraded` 与上次心跳的 `outbox`。旧 Agent 可能没有队列快照。指标查询可选 `latest=true`，在给定时间段内按指标和维度选最新点，仍遵守相同的授权和分页。指标和事件的 `historical` 表示历史记录。告警的 `dimension` 区分具体服务，`notification` 给出对应版本的投递状态与尝试次数。查 `/alerts/{id}/timeline` 可分别查看触发和恢复的通知结果。接收端地址不会进入响应。

## 公共规则

| 项目 | 契约 |
| --- | --- |
| 身份 | 受信登录提供 `ops_session` Cookie，限定安全传输和仅 HTTP 访问。`GET /me` 返回当前人员、组织、角色与策略版本。组织从服务端会话取得，客户端不能任意指定 |
| 写请求 | `Content-Type: application/json`，带 `X-CSRF-Token`、`Idempotency-Key`。使用登录流程提供的 CSRF 令牌。幂等键长 8 至 128，限定字母、数字、短横线与下划线。一次用户意图一个键，重试复用 |
| 并发 | OpenAPI 标出需要 `If-Match` 的操作，使用对应资源最新的强 `ETag`，如 `"7"`。设备台账写入单独使用 `If-Device-Version: 7`，只比较台账 `version`，不比较实时状态 `snapshot_version`。紧急隔离、停用、撤权与暂停不以最新版本为前提 |
| 成功 | 查询或同步更新返回 `200`，同步创建返回 `201`，异步受理返回 `202` 和 `Location`。所有响应含 `X-Trace-Id`。异步受理只表明状态已保存，最终结果查对应资源 |
| 输入 | UTF-8 JSON。拒绝重复键、未知字段、非法 ID 和未声明枚举，拒绝空补丁。首版请求体上限 1 MiB。时间采用 UTC 且最多毫秒精度，ID 和计数沿用[数据约定](DATABASE.md#数据约定) |
| 查询 | `limit` 默认 50，最大 200。`cursor` 不透明，绑定组织、用户、过滤条件、排序和策略版本。没有更多结果时省略 `next_cursor`。策略或条件变化后重新查询第一页 |
| 时序 | `from` 含起点，`to` 不含终点，要求起点早于终点。首轮指标查询跨度最多 7 天，事件及审计最多 31 天。无样本返回空列表，缺样窗口有质量标记，不填零 |
| 可见性 | 列表、详情、幂等命中和推送都先检查当前权限。范围外对象与不存在对象统一返回 `404`。用户无该类操作权返回 `403`。读取不续期，不消费审批 |

**幂等与版本的顺序。** 先认证和鉴权，再用组织、主体、方法、路径及幂等键查已提交记录。指纹基于规范化后的业务字段和首次请求的版本条件，排除 Cookie、CSRF 头和跟踪 ID。同键同意图返回同一资源的当前状态，重试可返回 `200`，不再次检查已经消费的批准项或重复执行。内容变化返回 `409 idempotency_conflict`。未命中才检查前置版本和执行条件。首轮幂等记录至少留存 24 小时，且覆盖批准期限与最长客户端重试期，未决事项不能因清理丢失映射。网络超时保持原键重试，不能另建相同任务。

## 资源与权限

| 路径组 | 主要操作 | 范围和约束 |
| --- | --- | --- |
| `/me`、`/device-groups`、`/devices` | 查看身份、可见组、分页登记与查询设备 | 查看人员只读。设备管理员在获准的组内创建。按组和 ID 稳定排序。设备列表综合 `link`、`freshness`、`health` 和验收状态 |
| `/devices/{device_id}` | 查询、PATCH 修改元数据 | 仅允许名称、站点、负责人和标签。未传字段保留，空标签列表清空。版本取设备台账，不因每次心跳递增 |
| `/devices/{device_id}/transitions`、`/rotations` | 提交登记、隔离、停用、重新登记、退役、移组或轮换 | 依据[设备状态机](DEVICE_LIFECYCLE.md#注册轮换与停用)校验。`202` 后查 `/device-changes/{id}`。紧急隔离和停用优先执行保护性阻断，不能以最新版本为前提 |
| `/devices/{device_id}/metrics`、`/events` | 按时间读取窗口及设备事件 | 前者按时间、周期、配置、指标和维度排序，后者按发生时间、事件 ID 排序。未知时间质量另行标记 |
| `/alerts`、`/alerts/{id}`、`/ack`、`/timeline` | 查看、人工确认和追踪处置 | 按触发时间和 ID 倒序。确认人取当前有权的值班用户，不接受代填。只确认一次，已由他人确认返回冲突，不解除故障 |
| `/alert-rules`、`/maintenance-windows` | 查询或发布已批准的规则版本，创建维护窗口 | 监控管理员提交，复核范围包含设备、规则和起止时间。v1 阈值规则只接受 CPU 和内存百分比指标，恢复阈值低于触发阈值 |
| `/role-bindings`、`/approvals` | 管理角色、申请、决定、撤销 | 指定动作和目标必须同时在授权范围内。复核人不能是申请人。授权扩大需批准，保护性撤销不需再次批准 |
| `/devices/{device_id}/commands`、`/commands/{id}` | 受理和查询限定动作 | 只读状态查询不占设备。指定服务重启必须持有对应审批，返回任务 ID 和操作 ID |
| `/operations/{id}`、`/events`、`/reconciliation`、`/reconciliations/{id}` | 查询操作、提交证据和独立复核 | 证据引用指向受控证据库，禁止任意外部 URL。原操作仍有可能执行或清理未确认时禁止释放 |
| `/rollouts`、`/rollouts/{id}/pause` | 发布、查看批次、暂停 | 发布负责人按已批准的静态设备清单提交。首版每批最多 500 台，逐台核验。暂停只禁止更多设备开始 |
| `/maintenance-requests`、`/maintenance-sessions` | 申请、决定、预留、撤权、状态和清理查询 | 参见[维护会话契约](../MAINTENANCE_SESSIONS.md#4-控制台-api)。仅提供管理面授权和状态，权限收回和设备清理分别报告 |
| `/audit`、`/events` | 查询脱敏审计，订阅当前有权访问的状态变化 | 审计员按时间和跟踪编号检索。全局订阅仅携带资源变化提示，不包含审计正文 |

表中列出的子路径相对于同组资源。例如告警确认的完整路径为 `POST /api/v1/alerts/{id}/ack`，设备事件查询为 `GET /api/v1/devices/{device_id}/events`。组、人员、配置版本和部署包来自授权清单，首版控制台引用已登记的条目。

## 贯穿示例

使用[消息示例](contracts/examples.json)中的 `edge_17`。下列示例假设组织、用户、主分组和允许的本地服务已经登记。示例时间只用于固定回放，不作为真实授权。

### 设备与告警

`POST /devices` 提交 `RegisterDevice`。创建时校验组、负责人、平台和组织内资产编号。返回 `201` 与待登记设备，待受信登记完成后才允许上报。

```json
{"asset_code":"pump-01","name":"一号水泵采集机","group_id":"north","owner_id":"u_1","target":"linux_arm64"}
```

查询 `GET /devices/edge_17`，在故障发生后、服务恢复前，可能得到以下 `Device`。`version` 为台账版本，`service_terminal_status` 不代表当前用户可以操作。

```json
{"device_id":"edge_17","asset_code":"pump-01","name":"一号水泵采集机","group_id":"north","owner_id":"u_1","target":"linux_arm64","state":"enabled","version":7,"snapshot_version":12,"deployment_id":"deploy_42","agent_version":"1.0.0","link":"online","heartbeat_at":"2026-01-01T00:00:30Z","freshness":"fresh","health":"unhealthy","service_terminal_status":"unverified"}
```

`GET /alerts?device_id=edge_17&alert_state=firing` 确认活动故障。值班人员以告警自身的 `If-Match` 提交 `POST /alerts/al_71/ack`，例如 `{"note":"已接手，正在核对服务状态"}`。故障恢复由后续独立健康证据驱动。

### 申请与操作

`POST /approvals` 提交 `ApprovalInput`。`targets` 保存不可变的设备、部署与版本，`parameters` 由 `action` 选择具体结构。组织级非设备事项的目标数组为空。设备变更必须有目标，单台动作恰好一个，批量目标不得重复，必须等于批准范围。时间最终由服务端核定。

```json
{
  "action":"restart_service",
  "parameters":{"target":"collector"},
  "targets":[{"device_id":"edge_17","deployment_id":"deploy_42","device_version":7}],
  "ticket":"INC-731",
  "reason":"采集服务连续健康检查失败",
  "redeem_by":"2026-01-01T00:02:35Z",
  "authorized_until":"2026-01-01T00:15:00Z"
}
```

独立审批人核对 `GET /approvals/ap_731`，带其版本提交 `POST /approvals/ap_731/decision`。申请人取得批准后使用[总体设计中的请求](../DESIGN.md#四可核实的远程控制)提交 `POST /devices/edge_17/commands`。服务端比较申请人、目标、参数、部署和批准期限，提交事务后返回 `202`，`Location` 为 `/api/v1/commands/cmd_73`。

```json
{"command_id":"cmd_73","operation_id":"op_73","device_id":"edge_17","action":"restart_service","target":"collector","state":"accepted","health":"unknown","version":1,"expires_at":"2026-01-01T00:01:10Z"}
```

`GET /commands/cmd_73` 返回同一资源的当前状态。`accepted` 表示受理，`dispatching` 表示存在发送意图，`running` 表示已知执行中，`unconfirmed` 表示证据不足且变更占用未释放。`succeeded/failed` 为有证据的终态，`expired/cancelled` 仅在未执行可证时使用。人工核实已消除风险却仍无法证明历史结果时使用 `unknown`。业务健康与命令结果独立。操作时间线查询 `GET /operations/op_73/events`。

## 错误与恢复

统一使用 [RFC 9457 问题详情](https://www.rfc-editor.org/rfc/rfc9457.html)，媒体类型 `application/problem+json`。`trace_id` 与响应头一致，客户端按 `code` 判断处理方式，不解析翻译文本。例为同设备已有未决事项的 `409` 响应。

```json
{"type":"urn:remote-ops:device-busy","title":"设备已有未结束的变更","status":409,"code":"device_busy","trace_id":"tr_123"}
```

| HTTP | 示例错误码 | 客户端处理 |
| --- | --- | --- |
| 400、413、422 | `invalid_request`、`payload_too_large`、`invalid_scope` | 修正格式、大小或业务字段，改变业务意图后使用新键 |
| 401、403、404 | `login_required`、`forbidden`、`not_found` | 重新登录或停止操作，不猜测资源归属 |
| 409 | `device_busy`、`idempotency_conflict`、`connection_changed` | 先查当前状态，不自动替换幂等键、不改绑到新连接 |
| 410 | `approval_expired`、`cursor_expired` | 重新申请或重新取快照 |
| 412、428 | `version_conflict`、`precondition_required` | 获取最新 ETag 或台账版本，比较新旧内容再决定是否提交 |
| 429、503 | `rate_limited`、`dependency_unavailable` | 按 `Retry-After` 秒数退避，重试保留原幂等键。不能据此推定在途操作未执行 |

## SSE 订阅

`GET /events` 和 `GET /maintenance-sessions/{id}/events` 返回 `text/event-stream`。浏览器先取快照，建立流后再次核对版本弥补首次订阅间隙。事件 ID 是订阅范围内的重放游标，与资源版本不同。示例为告警变化。

```text
id: 17
event: changed
data: {"type":"alert","id":"al_71","version":2}

```

`type` 取 `device/device_snapshot/alert/command/operation/maintenance/rollout`。单资源版本更高时重新查询详情，重复或较低版本丢弃。`device_snapshot` 按独立的 `snapshot_version` 判新，`device` 按台账 `version` 判新。断线后按 [SSE 规范](https://html.spec.whatwg.org/multipage/server-sent-events.html)携带 `Last-Event-ID`。回放窗口初值 5 分钟，过期、跨实例无法恢复或权限版本变化时发 `reset` 提示重新读取快照。无查询权时立即关闭，不能把旧游标当作凭据。心跳注释不延长业务授权。

[OpenAPI 3.1](https://spec.openapis.org/oas/v3.1.0.html) 以字符串描述 SSE 流，事件顺序、重连和持续鉴权按本节测试。新增字段需要评估旧端的严格解析行为，不兼容变更使用新主版本。

## 设备自动处置

GET、POST `/api/v1/remediation` 查询接入能力及管理预设方案。申请由原工单入口发起，审批通过原子消费，自动任务禁止用人工开始或完成接口代替设备回执。字段见 [契约](contracts/openapi.yaml)，操作步骤见 [自动处置](AUTOMATIC_REMEDIATION.md)。

## 原生服务处置

`GET /api/v1/remediation` 返回当前部署上报的 native 映射。原生方案创建、修改、审批快照携带绑定的 service。启用方案时验证别名、服务名及当前能力，提交处置、审批和领取时还需符合动作所要求的实时状态。详情以 [OpenAPI](contracts/openapi.yaml) 中的 RepairDevice、RepairEdit、RepairSnapshot 和 RepairJob 为准。服务能力未上报、过期、已改绑或状态不允许时，刷新设备状态并检查本机配置，不能降级为旧接口动作。
