# 第三阶段管理控制台与验收

[启动项目](../README.md) · [监控与通知](STAGE2.md) · [权限设计](ACCESS_CONTROL.md) · [OpenAPI](contracts/openapi.yaml) · [上线检查](PRODUCTION_READINESS.md)

[现场操作速查](FIELD_GUIDE.md) 提供登记接入、告警接手与排障步骤。仅浏览控制台可执行 `python3 scripts/ops.py demo`，下文演练包含凭据撤销和权限变更。

## 快速体验

在 Linux 测试机上以普通用户从项目根目录运行。依赖与[本地联调](../README.md#本地跑通)相同。仅需体验管理流程时执行

```bash
cargo build --workspace --locked
python3 scripts/demo.py --management-only --keep
```

打开脚本打印的 `/console` 地址，登录时自动匹配组织 `org_01`。在另一个终端执行脚本显示的 `cat …/accounts` 获取本轮随机密码。该文件仅当前用户可读，退出测试后清理。不要在聊天或日志中传递密码。

| 临时账号 | 已授予的测试权限 |
| --- | --- |
| `admin` | 组织级设备管理、监控管理、安全管理与审批。保留审批角色以验证多角色也不能自批 |
| `review` | 组织级审批，可独立核对申请 |
| `duty` | 仅 `north` 组的值班运维，可确认该组活动告警 |
| `observer` | 组织级查看权限，另有兼容只读监控页的临时令牌 |

1. 在 **设备台账** 打开详情，核对资产、设备 ID、台账版本、部署与凭据状态。点击“监控”可直接复用当前登录查看该设备的趋势。
2. 用 `admin` 在 **设备分组** 新建组，回台账登记设备。新设备先处于待登记状态。部署侧核实凭据并执行 `provision` 后再启用。已有设备的名称和负责人可在详情编辑。
3. 用 `admin` 在 **维护窗口** 选择设备、规则和时间，填写工单、原因后提交。另开独立浏览器会话，用 `review` 到 **变更审批** 核对并批准。回到申请人页面刷新，打开申请执行。已生效的窗口可提前结束。
4. 用 `duty` 检查可见设备和告警。`south` 内已隔离设备对该账号不可见。告警确认需填写接手备注，操作人取自会话，时间线保留触发、确认和恢复。
5. 按 Ctrl+C 退出。要覆盖真实探针、窗口抑制和通知重试，请去掉 `--management-only` 和 `--quick`。测试只访问本机临时环境。

## 已有环境升级

先备份数据库并停止旧平台实例。保留第二阶段的设备目录、证书和部署 ID。在迁移进程设置 `DATABASE_URL` 后运行 `target/debug/ops-server migrate` 和 `target/debug/ops-server partitions`。[第九项迁移](../migrations/0009_console.sql) 适用于前八项 SQLx 迁移建立的运行库。`docs/contracts/schema.sql` 仍是独立回放草案。

### 初始化账号

以下示例在隔离环境创建初始管理员和复核人。`bootstrap` 是持有数据库管理权限的离线引导入口，直接写入组织级授权。日常变更走控制台审批。`passwd` 从标准输入读取一个密码，设置或重置登录凭据。对于新账号，它只创建成员与凭据，成员还需获得授权才能登录。

```bash
export OPS_ORG_ID=org_01 OPS_GROUP_ID=north
OPS_USER_ID=admin OPS_ROLE=device_admin target/debug/ops-server bootstrap
OPS_USER_ID=admin OPS_ROLE=security_admin target/debug/ops-server bootstrap
OPS_USER_ID=review OPS_ROLE=approver target/debug/ops-server bootstrap

read -rs -p '管理员初始密码 ' secret
printf '%s' "$secret" | OPS_USER_ID=admin target/debug/ops-server passwd
unset secret
read -rs -p '审批人初始密码 ' secret
printf '%s' "$secret" | OPS_USER_ID=review target/debug/ops-server passwd
unset secret
```

使用各自独立的密码，至少 14 个字符，最多 1,024 个 UTF-8 字节。账号密码由 Argon2id 加盐处理，参数选择参考 [OWASP 密码存储指南](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)。数据库只存密码验证串和随机会话令牌的摘要。密码更新、停用成员或控制台撤销绑定会使对应账号的数据库会话失效。

### 会话与权限

平台仍只监听回环地址。设置 `OPS_CONSOLE_ORIGIN` 为浏览器实际访问的 HTTPS 来源，例如 `https://ops.example.invalid`，不带路径或尾斜线。仅在本机测试时可显式设置与 `OPS_LISTEN` 完全对应的 `http://127.0.0.1:8080`。HTTPS 模式写入 Secure Cookie，会话保护参考 [OWASP 会话管理指南](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)。账号登录无需 `OPS_SESSIONS`，该兼容变量只供旧联调，真实账号环境请移除。静态令牌独立于数据库会话，不受改密和会话注销控制。

- `POST /api/v1/auth/login` 接收 JSON `org_id`、`user_id`、`password`，返回 HttpOnly、SameSite=Strict Cookie 和 `csrf`。同一账号每分钟最多 6 次连续尝试，成功后清除计数。平台最多同时执行 4 次口令校验。
- `GET /api/v1/auth/session` 读取当前浏览器会话的 CSRF 令牌。`GET /api/v1/me` 返回有效角色、范围与组织策略版本。会话最长 8 小时，连续 30 分钟无请求失效。页面前台刷新会产生请求。
- 登录以外的写入均需要 `X-CSRF-Token` 和 `Idempotency-Key`。`POST /api/v1/auth/logout` 删除当前会话并清除 Cookie。角色与时效在每次请求中重新查询。旧监控页的 Bearer 令牌只允许纯查看角色执行 GET。
- `ops.current_bindings` 和 `ops.allowed` 从同一条绑定匹配角色、组织、组或设备、有效时间。授权查询先过滤再分页。设备移组与授权变化会更新组织策略版本，游标还绑定本次实际授权范围。按设备授权只允许该设备，不自动开放该设备所属组的其他资产。
- `device_admin` 负责登记、编辑、启用及申请调组和轮换。创建组需要组织级设备管理员。调组同时核对原设备及目标组权限。`operator` 负责确认活动告警。`monitoring_admin` 申请维护及提前结束。`security_admin` 可紧急隔离设备，组织级安全管理员管理角色绑定。`approver` 当前需要组织级授权才能独立复核。`viewer` 和 `auditor` 仅查看范围内的业务数据。审计查询与批量导出未开放。

### 申请、审批和执行

`POST /approvals` 支持 `bind_role`、`move_group`、`maintenance_window`、`rotate` 四类申请。以下路径均相对 `/api/v1`。每次申请限定一个设备，授权申请使用空设备清单和明确的人员、角色、范围及起止时间。决策使用 `POST /approvals/{id}/decision` 和强版本头 `If-Match: "1"`。申请人、被授权人不能审批自身事项。未使用的申请可撤回。批准后仍由申请人执行。

| 业务动作 | 生效接口与条件 |
| --- | --- |
| 分组与资产 | `POST /device-groups`、`POST /devices`、`PATCH /devices/{device_id}`。编辑带 `If-Device-Version` |
| 设备调组 | `POST /devices/{device_id}/transitions`，动作 `move_group`。提交已批准的组、原因、审批 ID 和台账版本 |
| 角色绑定 | `POST /role-bindings`，授权参数须与申请一致，成员必须有效。`POST /role-bindings/{id}/revoke` 立即缩小权限 |
| 告警确认 | `POST /alerts/{id}/ack`，带 `If-Match` 和 `note`。仅活动且未确认的告警可确认，不改变故障状态 |
| 维护窗口 | `POST /maintenance-windows`，按设备与 `cpu_high`、`service_down` 规则选择，最长 7 天。`POST /maintenance-windows/{id}/cancel` 提前结束 |
| 证书变更 | `GET /devices/{device_id}/credentials` 查询代次及确认状态，`POST /devices/{device_id}/rotations` 开始批准的轮换 |

申请时冻结参数、设备版本及指定的部署。执行时重新核对申请人权限、审批人权限、参数、期限、目标版本与已用状态。审批消费、业务更新、审计和幂等记录在一个事务内提交。同一操作重试保留原幂等键。版本冲突需重新读取记录，变更目标后重新申请。控制台的执行期限为 1 小时。

维护窗口仅影响选定业务规则的通知。故障和恢复照常入库。窗口内已恢复时取消排队通知。窗口到期或提前结束时，仍在持续的故障恢复投递。投递前复核当前分组、路由、成员和权限。已离开平台的请求无法撤回。

## 证书轮换与紧急吊销

当前分离平台接入和 Broker 放行。新证书由部署方使用既有 CA 签发。平台不保存设备私钥，不持有 Broker 管理权限。`stage` 校验叶证书有效期、非 CA、唯一 CN 与客户端认证扩展。签发链、私钥匹配、证书吊销列表和实际监听器权限由部署方核验。

1. 保持设备 ID 和部署 ID。第一代证书 CN 为设备 ID，第二代示例为 `<device_id>.e2`。新证书必须使用新的密钥、唯一序号及下一代 CN。提前检查旧 Agent 缓存并尽量排空。新 Agent 按代次隔离状态，不会自动补送旧代次遗留记录。
2. 在可信部署环境设置 `DATABASE_URL`、`OPS_ORG_ID`、`OPS_DEVICE_ID` 和 `OPS_NEW_CERT`，运行 `target/debug/ops-server stage`。它只读取 PEM 公钥证书，新增预置记录并增加设备版本。此时旧代次仍可用。预置身份暂不获业务主题权限。
3. 设备管理员刷新详情并申请轮换，独立审批通过后执行。平台撤销原代次，设备进入隔离状态，变更为 `pending`。此时没有任何一代可写入平台。保存变更 ID。若切换失败，保持隔离并由部署人员核查。
4. 部署方停止旧 Agent，撤销旧证书、移除旧 ACL、断开已有连接并核查拒绝结果。只给新 CN 配置该设备该代的精确主题。不要允许设备自行选择其他代次。示例使用纯测试 ID，平台证书另行配置。证书身份映射参见 [Mosquitto 监听器与 ACL 配置](https://mosquitto.org/man/mosquitto-conf-5.html)。

```text
user dev_example.e2
topic write v1/devices/dev_example/2/presence
topic write v1/devices/dev_example/2/metrics
topic write v1/devices/dev_example/2/events
topic read v1/devices/dev_example/2/receipts
```

5. 第六阶段起，确认步骤改用[部署方签名证据](STAGE6.md#吊销与轮换)。`confirm` 校验变更、设备、撤销集合、签发方、签名和时效。原来的 `OPS_BROKER_EVIDENCE` 文本编号不能完成确认。证书轮换时还要设置 `OPS_CERT_SERIAL` 为新证书序号。成功后按新代次配置设备并核实实时数据。
6. 紧急隔离和停用仍由安全管理员触发，撤销活动及预置代次，阻止接入并中断待办轮换。确认前必须收齐待移除证书的吊销证据。完成确认后设备保持隔离或停用，不自动恢复。

## 验收命令

```bash
cargo fmt --all -- --check
cargo test --workspace --all-features --locked
cargo clippy --workspace --all-features --all-targets --locked -- -D warnings
cargo build --workspace --locked
python3 scripts/demo.py --systemd --check-contracts
```

`--systemd` 需要可用的用户服务管理器。`--check-contracts` 需要 PyYAML 和 jsonschema 4。[管理联调脚本](../scripts/management.py) 验证登录、CSRF、跨组隔离、独立复核、错误参数、重复消费、撤权、双代证书切换、紧急隔离、告警确认和维护抑制。测试账号与证书仅供本地短期联调。生产环境仍需外部身份与多因素认证、完整拒绝审计、真实证书基础设施、值班升级和容量验证。
