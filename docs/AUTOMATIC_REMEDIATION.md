# 0.2.7 原生服务与受控故障处置

## 上线与存量设备

1. 保留可还原的 PostgreSQL 备份、旧版本安装包及设备配置。先在隔离库恢复，执行两次 migrate，检查已到 0019。正式库迁移后由所有者应用 deploy/workflow-grants.sql。控制面和设备接入服务须使用相同迁移版本。无需新增端口、变更 MQTT ACL 或停库。
2. 使用已有更新组件，按「升级与回退 → 存量设备迁移」检查。建立维护窗口，选择一台灰度，审批升级到签名的 0.2.7，等待原有连续健康验收。失败沿用原有自动回退。旧版和未启用设备仍可监控、人工处置。
3. 设备管理员在 Agent 服务的受保护配置中保留原有 OPS_PROBES。本机配置 OPS_REPAIR_PIN 为部署方已有许可公钥的 32 字节 Ed25519 原始公钥的标准 Base64，先用独立渠道核对 permit.der 的 SHA-256。该公钥与安装包签名公钥用途不同。缺省关闭。设备需使用已登记的 mTLS 身份和支持 ops-repair/1 的设备接入服务。当前适用身份代次 1。
4. 仅对旧版应用回调，如需授权重启，为每项服务单独生成 32 字节随机令牌，以 64 位十六进制字符串保存。OPS_RESTART_TOKENS 是探针名到令牌的 JSON 对象，默认空。仅服务与 Agent 可读，禁止放入审批、日志、安装包或探针 URL。配置按本机服务管理器格式转义，在维护窗口内重启 Agent。撤权时先停用方案并等在途任务结束，再删除本地授权并轮换令牌。Linux 与 Windows 使用相同接口。
5. 在「处置方案 → 接入检查」核对版本、能力上报和探针。监控管理员可以新建、改名、停用和启用。一个设备的每个探针的相同服务名和动作至多有一个方案，修改增加版本。先验证只读动作，再对独立演练服务验证原生启动。

## 原生服务接入

系统已托管的业务服务无需实现重启接口。设备管理员审查服务程序、配置、依赖和运行身份，确保 Agent 账号无法修改被管服务文件或配置。选择独立服务，避开宿主机核心服务、Agent、本平台与共享进程。仅在受保护的服务环境中按别名声明授权。目标名、命令行、脚本和令牌均不能通过控制台下发。

| 动作 | 设备本机授权 | 执行前提 |
| --- | --- | --- |
| service_start | start | 已停止或失败，无需 HTTP |
| service_restart | restart | 运行中且同名回环健康检查失败 |
| service_recover | start 和 restart | 同名回环检查已配置，停止时启动，运行异常时重启 |

Linux x86_64 和 ARM64 的 EnvironmentFile 示例

```sh
OPS_NATIVE_SERVICES='{"orders":{"service":"orders.service","start":true,"restart":false}}'
```

Linux 使用系统总线及 systemd 的 StartUnit 或 TryRestartUnit，拒绝别名、模板、禁用单元和存在冲突风险的操作。只给实际 Agent 账号配置特定单元和操作的 polkit 规则。下例仅允许启动，替换前先核实服务账户及单元，规则由 root 持有。

```js
polkit.addRule(function(action, subject) {
    if (action.id === "org.freedesktop.systemd1.manage-units" &&
        subject.user === "remote-ops-agent" &&
        action.lookup("unit") === "orders.service" &&
        action.lookup("verb") === "start") {
        return polkit.Result.YES;
    }
});
```

在已运行的 Agent 上以管理员身份执行下面的只读授权检查。为避免进程号复用，核对 PID、启动时间和 UID。检查目标 start 通过，并确认 stop、其他服务的 start 均被拒绝。普通账号无法在 polkit 预检中附带单元细节，控制台显示本地配置，实际操作由 systemd 再次鉴权。禁止为此给 Agent 免密 sudo 或全局服务管理权限。

```sh
pid=$(systemctl show remote-ops-agent.service --property MainPID --value)
pkcheck --action-id org.freedesktop.systemd1.manage-units \
  --process "$pid,$(awk '{print $22}' /proc/$pid/stat),$(id -u remote-ops-agent)" \
  --detail unit orders.service --detail verb start
```

Windows x86_64 的服务环境变量 OPS_NATIVE_SERVICES 值示例

```json
{"orders":{"service":"OrdersSvc","start":true,"restart":false}}
```

Windows SCM 使用内部服务名。仅支持独立进程，服务账号需有管理器连接和目标服务的 QUERY_CONFIG、QUERY_STATUS、START 权限。授权重启另需 STOP。启动不传参，重启先等停止再启动，超时不强杀其他进程。禁止在服务 DACL 上授予更改配置、删除或修改权限的能力。用真实服务账户运行 ops-agent.exe --service-check 只读检查。交叉编译无法验证现场 DACL 或服务行为。

配置同名 OPS_PROBES 后进程与回环健康检查都正常才算恢复。无 HTTP 的启动方案仅在本机配置服务绑定，按进程状态上报，业务可用性需另行确认。最多 16 个原生服务，与 HTTP 探针合并最多 32 个不同别名。禁止同一别名同时授权旧版回调和原生操作。

先执行离线预检，再以 Agent 账号运行 ops-agent --service-check。原生配置可在升级前预置，0.2.6 不识别新动作。切换后在「处置方案 → 接入检查」核对上报的管理器、别名、目标名、PID 和授权。按实际服务创建新方案，旧方案不自动转换。审批时只确认一个部署和动作。操作前重新读取状态，五分钟内同一服务最多一次，不因切换动作或 Agent 重启绕过限制。系统回执保留前后状态及 PID，验收必须继续收到本次部署相同目标的运行状态。回退时先停用方案，核清在途任务，移除临时权限和配置，保留正式探针及审计记录。

## 兼容 0.2.6 的 HTTP 约定

- 复查仅 GET 原健康地址。诊断另返回 HTTP 状态码和耗时。仅允许回环 IP、禁用代理和重定向，不上传正文。
- 重启只适合有自恢复接口且健康监听仍可响应的服务。Agent 在原健康地址同源固定路径 /.well-known/remote-ops/restart 发送空 POST，携带 Bearer 令牌和 Idempotency-Key（审批号）。服务应限制回环访问、独占监听端口、恒定时间校验令牌、去重、复核故障、只接受自己的重启，先返回 202 再由本机进程管理器拉起。不要为宿主机、通用命令执行器或控制平面配置此接口。完全停止、连接失败、无授权时转人工。仅凭 202 无法判定恢复。
- 设备向原接入端口主动发起 mTLS 短连接，正常约每 12 秒检查一次，失败退避。仅传探针名与权限布尔值。接入端按设备证书、当前部署、版本、设备状态识别，返回签名的设备、部署、随机数、时效和固定动作。许可最长 25 秒。禁止动态命令、路径或参数。

## 业务流程和接口

- GET /api/v1/remediation 使用与工单相同的分页。POST 同路径，带 Idempotency-Key 和 CSRF，提交 device_id、probe、name、action、enabled、version。新建版本传 0，编辑另传 plan_id 与现有版本，设备、探针与动作不可改变。动作包括 recheck、diagnose、restart 及下表中的原生动作。
- 操作员接手 service_down 后，从「故障工单 → 申请自动处置」选择本设备且对应同一异常探针的方案。原 POST /approvals 的 remediation 参数保留 incident_id、version、plan，自动模式增加 automatic 对象，含 plan_id、version、name、probe、action。原生方案额外包含 service，与设备本机映射完全一致。禁止自行审批。已恢复、版本变化、设备忙、授权过期或撤销时须重新核对。待审批可撤回。批准与占用设备、消费审批、建任务同事务。
- 领取前再次检查故障与权限，90 秒未领取则跳过。每次只签发一次，设备在 SQLite 同步落盘后才执行。进程中断仅补发回执。65 秒缺回执或结果未知时保持占用，负责人核实现场后在工单记录核实结果，解除占用。不得无证据重发或绕开审批。
- GET /api/v1/incidents 中的 automatic、job 与事件时间线回显设备执行、验收与证据。回执后 180 秒内须同部署三次不同时间的健康采样、原告警恢复、无同维度复发、新心跳且整体健康。通过后负责人用「核实恢复并结单」再次检查。失败回到待处置，重新申请或转人工。告警恢复由监控产生，站内通知沿用既有策略。

## 存量设备离线预检

可在有 Python 3 的管理环境运行仓库中的只读预检。请从独立的受信渠道获取许可公钥指纹。文件含设备配置，只在受保护的本地环境检查。示例从安装根目录运行。

```sh
python3 /path/to/scripts/repair_preflight.py --permit update/permit.der --expected-sha256 "$TRUSTED_FINGERPRINT" --env-file identity/agent.env
```

工具不会写配置或重启服务，仅显示探针名、允许重启的服务名和待补的公钥配置。Windows 系统安装的配置文件位于 ProgramData 下的 RemoteOpsAgent 目录。按安装时的服务配置流程同步受保护的服务环境，确认访问控制后重启。勿在普通用户可读的注册表项中存放服务令牌。无法保证隔离时仅启用只读动作。预检不代表服务已接入，须在控制台确认能力及实时心跳。

## 隔离回归

在已编译 debug 工作区的非特权测试机上执行以下命令。使用临时 PostgreSQL、独立 MQTT、临时证书和测试账号，模拟设备许可领取与回执，实际 Agent 上报健康数据。

```sh
python3 -B scripts/test_repair_preflight.py
OPS_TEST_REMEDIATION=1 python3 -B scripts/demo.py --stage4 --check-contracts
```
