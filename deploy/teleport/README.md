# 独立 Teleport 网关封闭验收

适用于 Ubuntu 24.04 x86_64、systemd 255、cgroup v2 和 Teleport Community 19.1.0。使用前确认[社区版许可](https://goteleport.com/blog/teleport-community-license/)及[版本支持情况](https://goteleport.com/docs/installation/)。本目录不含厂商软件、私钥、个人账号或节点加入凭据。

## 能验收什么

- 启动独立 Auth 和 Proxy，固定为私有网络命名空间中的回环监听。宿主机和公网都没有新增监听端口。只在命名空间内核验 HTTPS。测试证书和集群名保留在测试环境，不用于个人注册。
- 禁用本地登录、无密码登录和无界面登录，关闭 Teleport SSH 节点。没有主机授权、Agent 变更或系统 SSH 变更。保留现有隔离终端和控制台配置。
- 读取实际生效的 WebAuthn、逐会话 MFA、严格锁定、证书到期断开、默认 15 分钟、空闲 5 分钟和同步录像策略。仅在确认空集群后，可选测试一个随机且未使用的申请 UUID 的临时锁。测试不修改 Remote Ops 数据库。
- 空集群无法验证真实 MFA、终端访问、在线强制断开和录像内容。严禁据此标记这几项验收通过。

## 部署和复核

1. 确保生产目录、单元和账号没有被其他服务使用。对照现有设备的连接序号、采样窗口和服务探针，记录原有服务 PID、容器和可用内存。若存在主机资源争用，先在测试环境复现并评估影响。
2. 核对[官方 APT 签名密钥](https://goteleport.com/docs/reference/public-certificates/)，验证 Ubuntu noble 的 InRelease、stable/v19/binary-amd64/Packages.gz 和 [19.1.0 amd64 包](https://apt.releases.teleport.dev/ubuntu/pool/stable/rolling/t/teleport/teleport_19.1.0_amd64.deb)。使用非特权用户在私有目录执行 `bash deploy/teleport/extract-ce.sh "$DEB" "$NEW_BIN_DIR"`，提取并复核两个固定摘要。版本变更需要重新核对官方签名、摘要和策略读回测试。将二进制、配置、单元和校验脚本一同纳入发布签名。目标机使用既有发布公钥验签并逐文件核对。不要运行系统包安装钩子。
3. 在 `/data/remote-ops/teleport` 独立安装。创建无登录、无附加组的系统用户和组 `rops-tp`。根目录、bin、tls 归 root:rops-tp，模式 0750。bin 下仅放 teleport 和 tctl，模式 0750。根目录放 teleport.yaml 和 verify.py，模式 0640。state 归 rops-tp，模式 0700。保留其加密材料和审计日志，控制台账号无读取权限。
4. 在本机创建独立、短期、仅供验收的 TLS 叶证书，SAN 仅含 `gateway.ops-pam.test`，用途为 serverAuth，禁止 CA 用途。将其及私钥分别保存为 tls/proxy.crt 和 tls/proxy.key，root:rops-tp 0640。只由校验程序显式信任证书，禁止加入系统信任库。证书到期前停止测试或重新签发并复验，不复用控制台证书。
5. 运行 Teleport 的 `configure --test` 和 `systemd-analyze verify`。将已验签的单元以 root:root 0644 放入 /etc/systemd/system。重载单元定义后仅启动 `remote-ops-teleport.service`。它是静态测试单元，主机重启后不会自动启动。进程最多使用单核 20%、384 MiB 内存，禁止交换。首次严格锁定检查可能因锁视图尚未就绪而拒绝启动，保留严格模式，检查日志和有限重试结果。
6. 在服务器由本机管理员执行以下检查。核对 PID、服务用户和命名空间，校验器在无特权身份下运行。需要测试临时锁时仅在空集群为最后一行追加 `--test-lock`。测试生成一个 45 秒有效的锁，过期后记录可能仍在，需要由本机管理员核对唯一名称、目标、过期时间和测试标记后单独清理。保留原生事件。严禁批量解锁。

```sh
set -eu
unit=remote-ops-teleport.service
root=/data/remote-ops/teleport
pid=$(systemctl show -p MainPID --value "$unit")
test "$pid" -gt 0
test "$(systemctl show -p User --value "$unit")" = rops-tp
test "$(readlink /proc/"$pid"/exe)" = "$(realpath "$root/bin/teleport")"
test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/"$pid"/ns/net)"
cd "$root"
nsenter -t "$pid" -n -- runuser -u rops-tp -- /usr/bin/python3 -IB "$root/verify.py"
```

7. 核查宿主机无新监听、原进程与容器未切换、正式探针正常、采样连续。检查单元内存峰值、重启和 OOM 计数。如果影响原服务，停止本单元，保留 state 和审计材料。无需改动系统 SSH、代理、Agent、数据库或 Remote Ops 当前版本链接。

## 封闭环境使用内部 CA

网关也可以用专用内部 CA 为同一名称签发的叶证书。保持原有 WebAuthn RP ID，签发时同时校验 CSR 签名、名称、密钥和用途。叶证书仅用于服务端认证。CA 私钥不应进入服务器、浏览器或发布包。单次签发后销毁签发密钥的试点需要在下次到期前重新分发信任。

在 tls 目录中单独放置 `pilot-ca.crt`，仅含签发方的公开证书。不要替换系统信任库。在 Teleport 专用 systemd 配置片段的 `[Service]` 下设置 `Environment=SSL_CERT_FILE=/data/remote-ops/teleport/tls/pilot-ca.crt`。重新加载单元定义并只重启该空集群。保留原密钥、叶证书和单元定义，以便一同回退。切换前确认公私钥匹配、有效期和客户端时间，使用以下命令校验。

```sh
openssl verify -x509_strict -CAfile tls/pilot-ca.crt -purpose sslserver \
  -verify_hostname gateway.ops-pam.test tls/proxy.crt
```

`verify.py` 检测到专用 CA 后，向 tctl 和 HTTPS 检查同时指定该信任。文件无效时停止检查。没有该文件时保留原自签名验收行为。封闭检查仅在网关仍禁用登录、没有用户和节点、私有网络中只有原始两个监听端口时执行。

受控登录测试另行验收。客户端密钥仅由本人在使用的 Windows 账户中生成，登记前独立核对公钥证书指纹。任何客户端证书、用户身份和真实网络信息都不应提交仓库。必须独立验证无证书、错误证书、域名不符、跨站请求和协议升级均被拒绝。浏览器证书只用于接入控制，WebAuthn 仍由本人单独完成。测试结束撤销入口并清理专用信任。

## 真实主机验收前

使用独立受信域名、证书和稳定的 WebAuthn RP ID。仅改端口无法隔离同主机的 Cookie。不要将测试命名空间或自签名证书作为登录入口。依据[逐会话 MFA](https://goteleport.com/docs/zero-trust-access/authentication/per-session-mfa/)、[录像](https://goteleport.com/docs/reference/architecture/session-recording/)和[锁定](https://goteleport.com/docs/identity-governance/locking/)文档单独评审正式网关。

由实名操作人本人注册 MFA，审批人独立复核。确认主机最小权限、目标部署与节点映射、授权过期、拒绝越权、录像保留和访问隔离。需要对在线会话验证撤权、禁止重连、录像完整性和超时。Remote Ops 仅关联审计，不提供原生角色授予或锁定执行。不得将平台审批或锁事件显示作为真实主机权限执行的证明。详见[工作台审计关联](../../docs/MAINTENANCE_SESSIONS.md#teleport-审计对接)。
