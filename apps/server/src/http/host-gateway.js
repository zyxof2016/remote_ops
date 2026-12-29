// A host gateway owns authentication, the OS account, recording and termination.
// Never treat a sandbox or an ordinary handoff as a verified host route.
const hostRoutes = (d) => terminalRoutes(d).filter((r) => r.host_access?.deployment_id === d.deployment_id);
const hostTier = (h) => h.level === "elevated" ? "高级 · 双人复核 · 5 分钟" : "日常 · 单人复核 · 15 分钟";
const hostPolicyFields = (h) => [
  ["本人网关身份", h.subject],
  ["主机账号", h.login],
  ["受限角色", h.role],
  ["权限与时限", hostTier(h)],
];
const hostPending = (d) => (workRooms?.host_pending || []).filter((r) => r.device_id === d.device_id);
function hostState(d) {
  const pending = hostPending(d);
  if (pending.length) return pending.length + " 项待核验";
  if (hostRoutes(d).length) return remoteReady(d) ? "可申请 · 需本人 MFA" : "等待设备就绪";
  if (terminalRoutes(d).some((r) => r.host_access)) return "部署已变更 · 请复核";
  return "未授权主机访问";
}
const endCause = {
  revoked: "网关确认因撤权断开",
  user_exit: "用户退出",
  recording_failed: "录像故障导致断开，须复核",
  lease_expired: "网关租约到期",
  gateway_error: "网关错误",
};
function gatewayFollowup(r) {
  const status = r.reason ? endCause[r.reason] + (r.reason === "recording_failed" ? "" : " · 待归档")
    : r.revoked || Date.parse(r.deadline) <= workTime() ? "授权已结束 · 尚未确认断开" : "已交接 · 等待断开回执";
  return row(pair(r.ticket + " · " + r.provider, status), button("查看回执", async () => {
    const a = await api("/approvals/" + r.id);
    await openRemote(a, "audit");
  }));
}
function hostPermissions(selected) {
  const rows = selected ? [selected] : devices.filter(remoteAccess);
  const parts = [node("p", "guide", "选择设备后核对本人身份、受限角色和审批时限。主机终端须逐次验证 MFA，网关负责录像和断开。")];
  for (const d of rows) {
    parts.push(pair(d.asset_code + " · " + d.name, hostState(d)));
    for (const r of hostRoutes(d)) parts.push(facts(hostPolicyFields(r.host_access)));
    parts.push(row(button("网关接入检查", () => gatewayCheck(d)), button("查看会话记录", () => remoteDesk(d))));
  }
  if (!rows.length) parts.push(node("small", "muted", "当前没有可见设备。"));
  if (rows.some((d) => deviceProfiles(d).length))
    parts.push(row(button("独立审计关联", () => teleportPermissions(selected))));
  parts.push(sheetActions(refreshRecord("刷新权限", () => hostPermissions(selected ? device(selected.device_id) : null))));
  sheet("主机权限", parts, [], "remote");
}
function gatewayCheck(d) {
  const routes = hostRoutes(d);
  const isolated = terminalRoutes(d).some((r) => r.isolated);
  const current = remoteSessions(d).find(remoteOwn);
  const parts = [
    facts([["当前设备", d.asset_code], ["当前部署", d.deployment_id], ["操作人", me.user_id],
      ["主机终端", hostState(d)], ["隔离终端", isolated ? "仅限容器" : "无可用容器"]]),
    ...hostPending(d).map(gatewayFollowup),
  ];
  if (!routes.length) parts.push(
    node("p", "guide", "真实主机登录已禁用。当前账号在本部署没有匹配的个人通道。设备在线或隔离终端可用都不能代替主机授权。"),
    facts([["个人身份", "待绑定网关账号和受限主机角色"], ["逐次 MFA", "待本人使用 WebAuthn 验证"],
      ["在线撤权", "待验证实际断开及禁止重连"], ["全程录像", "待验证归档、完整性和回放"]]),
  );
  for (const r of routes) {
    parts.push(node("strong", "sectionLabel", "主机终端 · " + r.id), facts(hostPolicyFields(r.host_access)),
      node("p", "guide", "审批通过后由本人在网关验证 WebAuthn。网关必须先开启录像，撤权时断开并发送签名回执。"));
    if (!remoteReady(d)) parts.push(node("small", "muted", "等待设备在线、采样新鲜且未降级。"));
    else if (!current) {
      const start = button("申请主机终端", () => requestHostGateway(d, r), "primary");
      parts.push(routes.length === 1 ? sheetActions(start) : row(start));
    }
  }
  if (current) parts.push(sheetActions(approvalButton(current)));
  if (deviceProfiles(d).length) parts.push(row(button("独立审计关联", () => teleportCheck(d))));
  parts.push(sheetActions(
    refreshRecord("重新检测", () => gatewayCheck(device(d.device_id))),
    orgRole("security_admin") && d.deployment_id && button("配置身份映射", () => gatewayDraft(d)),
    button("主机权限", () => hostPermissions(d)),
  ));
  sheet("网关接入检查 · " + d.asset_code, parts, [], "remote");
}
function requestHostGateway(d, r) {
  const policy = r.host_access;
  const minutes = policy.level === "elevated" ? 5 : 15;
  sheet("申请主机终端", [
    facts([["目标设备", d.asset_code], ["部署", d.deployment_id], ["申请人", me.user_id],
      ["独立网关", r.id], ...hostPolicyFields(policy)]),
    node("p", "guide", "4 小时内完成审批并进入。仅限一次终端交接，须本人 MFA 和全程录像。不包含文档交付和服务启停。"),
    ticket(), reason(), sheetActions(button("返回设备", () => gatewayCheck(d))),
  ], [["提交申请", async (f, key) => {
    const now = workTime(), end = iso(now + 4 * 3600000);
    return trackedRequest(await api("/approvals", {
      action: "remote_session", ticket: f.ticket, reason: f.reason, redeem_by: end, authorized_until: end,
      targets: [{device_id:d.device_id,device_version:d.version,deployment_id:d.deployment_id}],
      parameters: {purpose:"workbench",starts_at:iso(now),minutes,actions:["terminal"],provider:r.id},
    }, {key}));
  }]], "remote");
}
function gatewayDraft(d) {
  if (!orgRole("security_admin") || !d.deployment_id) return;
  const fields = [
    field("通道编号", "provider"), field("Remote Ops 个人账号", "operator"),
    field("网关个人身份", "subject"), field("受限主机账号", "login"), field("网关角色", "role"),
    field("权限级别", "level", "routine", [["routine","日常 · 单人复核"],["elevated","高级 · 双人复核"]]),
  ];
  const out = node("code", "bindingDraft"), status = node("small", "muted");
  const copy = button("复制映射片段", async () => {
    await navigator.clipboard.writeText(out.textContent);
    status.textContent = "已复制映射草稿。网关管理员还需核实受限角色、录像和断开能力。";
  }, "primary");
  function update() {
    const x = Object.fromEntries(fields.map((f) => [f.lastChild.name, f.lastChild.value.trim()]));
    const ok = [x.provider,x.operator,x.role].every((k) => /^[a-zA-Z0-9_-]{1,64}$/.test(k))
      && !["default","agent","isolated","document","teleport"].includes(x.provider)
      && /^[a-zA-Z_][a-zA-Z0-9_-]{0,63}$/.test(x.login) && !/^(root|administrator|system)$/i.test(x.login)
      && /^[a-zA-Z0-9_.@+-]{1,128}$/.test(x.subject);
    out.hidden = copy.disabled = !ok;
    out.textContent = ok ? JSON.stringify({id:x.provider,actors:[x.operator],
      gateway:{org_id:me.org_id,device_id:d.device_id},
      host:{deployment_id:d.deployment_id,subject:x.subject,login:x.login,role:x.role,level:x.level}}) : "";
    status.textContent = ok ? "部署管理员需单独配置网关来源、认证密钥和验签公钥。复制草稿不会授权。"
      : "请填写通道、个人账号和受限角色。禁止填写特权账号。";
  }
  for (const f of fields) f.oninput = update;
  update();
  sheet("配置身份映射 · " + d.asset_code, [
    node("p", "guide", "仅在浏览器生成 OPS_ACCESS_PROVIDERS 配置草稿。请勿输入密钥、密码或验证码。"),
    ...fields, out, status, sheetActions(button("返回网关检查", () => gatewayCheck(d)), copy),
  ], [], "remote");
}
function hostProgress(s) {
  if (!s.data.session.parameters.host_access || !issued(s, "redeem")) return "";
  if (issued(s, "recorded")) return "已断开 · 录像已归档";
  if (issued(s, "disconnected")) {
    return s.data.events.some((e) => e.details.result?.attestation?.reason === "recording_failed")
      ? "已断开 · 录像故障" : "已断开 · 待归档";
  }
  if (s.data.session.state !== "approved" || s.expired) return "待断开回执";
  return "";
}
function hostReceipts(s, main) {
  const {session:a,events} = s.data;
  const get = (kind) => events.find((e) => e.details.kind === kind)?.details.result;
  const start = get("redeem"), end = get("disconnected")?.attestation, archive = get("recorded")?.attestation;
  const expired = ["revoked","expired"].includes(a.state);
  main.append(facts([
    ...hostPolicyFields(a.parameters.host_access),
    ["个人 MFA", start?.attestation ? "网关已签名确认 WebAuthn" : "未验证"],
    ["平台授权", approvalState(a)],
    ["网关断开", end ? endCause[end.reason] + " · " + time(end.ended_at * 1000) : start ? "尚未确认断开" : "未交接"],
    ["录像", archive ? "已收到签名归档回执 · " + archive.bytes + " 字节" : end?.reason === "recording_failed" ? "录像故障，禁止回放" : start ? "已启录 · 等待归档" : "尚未启录"],
    ...(start ? [["录像编号",start.recording_id]] : []),
    ...(archive ? [["SHA-256",archive.sha256]] : []),
  ]));
  if (expired && start && !end) main.append(node("p","guide awaitingDisconnect","平台授权已结束，网关尚未确认断开。请立即在独立网关核实并阻止重连。"));
  if (archive) main.append(node("small","muted","归档回执已验签。播放时由网关核对录像内容和查看权限。"));
}
