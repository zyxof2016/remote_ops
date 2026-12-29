// Audit-only integration. The platform never grants a Teleport role or host login.
Object.assign(remoteKinds, {
  first_review: "初审通过",
  teleport_start: "Teleport 会话开始",
  teleport_end: "Teleport 会话结束",
  teleport_upload: "Teleport 录像上传",
  teleport_lock: "Teleport 已记录申请锁定",
  teleport_unlock: "Teleport 已记录解除锁定",
  teleport_replay: "申请回放链接",
});
Object.assign(messages, {
  repeat_review: "你已完成初审，需要另一位审批人复核。",
  teleport_unavailable: "Teleport 审计尚未接入或主机映射已变更。",
  teleport_request_used: "该 Teleport 申请已关联，请核对原工作台记录。",
  teleport_pending: "尚未收到完整的会话结束和录像上传记录。",
  teleport_mismatch: "请核对主机映射和 Teleport 申请编号。",
});
const tierLabel = (h) =>
  h.level === "elevated" ? "高级维护 · 双人复核 · 5 分钟" : "日常运维 · 单人复核 · 15 分钟";
const reviewLabel = (a) =>
  [a.first_review?.reviewer, a.reviewer].filter(Boolean).join("、") ||
  (a.state === "pending" ? "等待审批" : "—");
const hostFields = (h) => [
  ["Teleport 集群", h.cluster],
  ["节点编号", h.node_id],
  ["身份映射", h.operator + " → " + h.user + " → " + h.login],
  ["权限等级", tierLabel(h)],
  ...(h.request_id ? [["Teleport 申请", h.request_id]] : []),
];
function teleportPermissions(selected) {
  const parts = [
    node(
      "p",
      "guide",
      "真实主机登录已禁用。平台仅核对权限和关联审计。实际登录、MFA、录像与断开由独立 Teleport 网关负责。",
    ),
  ];
  const scope = selected ? [selected] : devices.filter(remoteAccess);
  const rows = workRooms?.host_profiles || [];
  for (const d of scope) {
    const profiles = rows.filter((h) => h.device_id === d.device_id);
    parts.push(node("strong", "sectionLabel", d.name + " · " + d.asset_code));
    parts.push(row(button("网关接入检查", () => gatewayCheck(d))));
    if (!profiles.length) {
      parts.push(node("small", "muted", "暂无可见的 Teleport 身份映射。当前设备不能发起主机审计关联。"));
    }
    for (const h of profiles) {
      const same = h.deployment_id === d.deployment_id;
      parts.push(facts([...hostFields(h), ["映射状态", same ? "仅审计" : "部署已更换，请核对映射"]]));
      if (same && h.operator === me.user_id) {
        const current = remoteSessions(d).find(remoteOwn);
        if (current) parts.push(approvalButton(current));
        else if (remoteReady(d))
          parts.push(row(button("申请审计关联", () => requestHostAudit(d, h), "primary")));
        else parts.push(node("small", "muted", "等待设备在线且采样新鲜。"));
      }
    }
    parts.push(row(button("查看会话记录", () => remoteDesk(d))));
  }
  if (!scope.length) parts.push(node("small", "muted", "当前没有可见设备。"));
  parts.push(
    sheetActions(
      refreshRecord("刷新权限", () => hostPermissions(selected ? device(selected.device_id) : null)),
    ),
  );
  sheet("主机权限 · Teleport", parts, [], "remote");
}
function requestHostAudit(d, h) {
  const minutes = h.level === "elevated" ? 5 : 15;
  const request = field("Teleport Access Request 编号", "request_id");
  request.lastChild.placeholder = "独立网关生成的 UUID";
  const start = Date.now();
  sheet(
    "申请 Teleport 审计关联",
    [
      facts([["设备", d.asset_code], ["部署", d.deployment_id], ...hostFields(h)]),
      node("p", "guide", "审批窗口 4 小时。仅关联既有外部申请和审计记录，不签发主机登录权限。"),
      request,
      ticket(),
      reason(),
      sheetActions(button("返回主机权限", () => hostPermissions(d))),
    ],
    [
      [
        "提交申请",
        async (f, key) => {
          const request_id = f.request_id.trim().toLowerCase();
          if (!/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(request_id))
            throw Error("请输入有效的 Teleport 申请编号。");
          const end = iso(start + 4 * 3600000);
          const a = await api(
            "/approvals",
            {
              action: "remote_session",
              ticket: f.ticket,
              reason: f.reason,
              redeem_by: end,
              authorized_until: end,
              targets: [
                { device_id: d.device_id, device_version: d.version, deployment_id: d.deployment_id },
              ],
              parameters: {
                purpose: "workbench",
                starts_at: iso(start),
                minutes,
                actions: ["teleport"],
                host: { profile: h.profile, request_id },
              },
            },
            { key },
          );
          return trackedRequest(a);
        },
      ],
    ],
    "remote",
  );
}
function hostAudit(s, main) {
  const { session: a, events } = s.data;
  const host = a.parameters.host;
  const details = node("details", "");
  details.append(
    node("summary", "", "查看身份映射与申请编号"),
    facts(hostFields(host)),
    node("small", "muted", "平台只关联审计记录，主机登录和锁定由独立网关负责。"),
  );
  main.append(node("h3", "", "Teleport · " + host.user + " → " + host.login), details);
  const started = events.filter((e) => e.details.kind === "teleport_start");
  const locks = events
    .filter((e) => ["teleport_lock", "teleport_unlock"].includes(e.details.kind))
    .sort((x, y) => Date.parse(y.details.result.time) - Date.parse(x.details.result.time));
  const latest = locks[0]?.details;
  main.append(
    facts([
      ["平台撤权", a.state === "revoked" ? "已撤销" : "未记录撤销"],
      [
        "最近网关锁事件",
        latest
          ? (latest.kind === "teleport_lock" ? "锁定申请" : "解除锁定") + " · " + time(latest.result.time)
          : "未收到锁事件",
      ],
    ]),
    node("small", "muted", "锁可能过期。撤权后，请在 Teleport 核查锁定状态和每条会话的结束时间。"),
  );
  if (!started.length) main.append(node("small", "muted", "尚未收到匹配的 Teleport 会话。"));
  for (const e of started) {
    const { sid, time: at, outside_window } = e.details.result;
    const find = (k) =>
      events.find((v) => v.details.kind === k && v.details.result.sid === sid)?.details.result;
    const end = find("teleport_end"),
      upload = find("teleport_upload");
    main.append(
      facts([
        ["会话编号", sid],
        ["会话 MFA", e.details.result.mfa_present === true ? "有网关记录" : "未验证，请核查"],
        ["网关开始", time(at)],
        ["网关结束", end ? time(end.time) : "未确认断开"],
        ["录像", upload ? "收到上传事件" : "等待上传记录"],
      ]),
    );
    if (outside_window) main.append(node("p", "guide", "开始时间在平台授权窗口外，请立即核查。"));
    if (a.state === "revoked" && !end)
      main.append(node("p", "guide", "平台授权已撤销，网关尚未确认此会话结束。请立即核实。"));
    if (end && upload)
      main.append(
        row(
          button(
            "打开 Teleport 录像",
            async () => {
              const v = await workAction(a, "teleport_replay", { sid });
              if (station !== s) return;
              const link = node("a", "", "在 Teleport 中回放");
              link.href = v.url;
              link.target = "_blank";
              link.rel = "noopener noreferrer";
              sheet(
                "Teleport 录像",
                [pair(sid, "由独立网关校验登录和录像查阅权限。"), row(link)],
                [],
                "remote",
              );
            },
            "primary",
          ),
        ),
      );
  }
}

// A matching profile and a completed audit trail are different facts. Never
// treat a sandbox, a launch URL or a lock notification as host access.
const deviceProfiles = (d) => (workRooms?.host_profiles || []).filter((h) => h.device_id === d.device_id);
function hostSummary(d) {
  const profiles = deviceProfiles(d);
  if (!profiles.length) return "未授权主机访问";
  if (!profiles.some((h) => h.deployment_id === d.deployment_id)) return "部署已变更 · 请复核";
  return profiles.some((h) => h.deployment_id === d.deployment_id && h.operator === me.user_id)
    ? "仅审计关联"
    : "无本人身份映射";
}
function teleportCheck(d) {
  const profiles = deviceProfiles(d).filter((h) => h.deployment_id === d.deployment_id);
  const routes = terminalRoutes(d);
  const sessions = remoteSessions(d)
    .filter((a) => {
      const h = a.parameters.host;
      return (
        h &&
        a.reviewer &&
        profiles.some((p) => Object.entries(p).every(([k, v]) => h[k] === v)) &&
        (a.applicant === me.user_id || orgRole("approver") || can("auditor", d))
      );
    })
    .sort((a, b) => Date.parse(b.parameters.starts_at) - Date.parse(a.parameters.starts_at));
  const parts = [
    node(
      "p",
      "guide",
      "真实主机登录已禁用。这里核对当前设备、身份映射和已接收的审计证据。隔离终端与主机网关分开验收。",
    ),
    facts([
      ["设备", d.asset_code],
      ["当前部署", d.deployment_id],
      ["隔离终端", routes.some((p) => p.isolated) ? "已配置 · 仅限容器" : "未配置"],
      [
        "外部审计通道",
        routes
          .filter((p) => !p.isolated)
          .map((p) => p.id)
          .join("、") || "无可见通道",
      ],
      ["Teleport 映射", hostSummary(d)],
      ["操作人", me.user_id],
      ["个人 MFA、结束及录像", sessions.length ? "请逐次核对下方记录" : "尚无本部署匹配的复核记录"],
      ["在线强制撤权", "需在独立网关验收。平台撤权和锁事件不能证明连接已断开。"],
    ]),
    node("strong", "sectionLabel", "接入步骤"),
    node(
      "p",
      "muted",
      "1. 由网关管理员准备受信 HTTPS、个人账号与逐会话 MFA，确认指定节点、低权限登录身份、强制录像和在线撤权。",
    ),
    node(
      "p",
      "muted",
      "2. 由部署管理员在服务端配置 OPS_TELEPORT_AUDIT，并核对新部署和个人映射。独立审计接收凭据只能通过受保护的配置交付。",
    ),
    node(
      "p",
      "muted",
      "3. 由本人从主机权限申请审计关联。复核通过后，核对同一申请下每个会话的 MFA、结束、录像和锁定记录。",
    ),
  ];
  for (const a of sessions.slice(0, 5)) {
    parts.push(
      row(
        pair(a.ticket, a.parameters.host.user + " · " + time(a.parameters.starts_at)),
        button("核对网关证据", () => openRemote(a, "audit")),
      ),
    );
  }
  parts.push(
    sheetActions(
      refreshRecord("重新检测", () => gatewayCheck(device(d.device_id))),
      orgRole("security_admin") && d.deployment_id && button("配置身份映射", () => profileDraft(d)),
      button("主机权限", () => hostPermissions(d), "primary"),
    ),
  );
  sheet("网关接入检查 · " + d.asset_code, parts, [], "remote");
}
// Generate just a mapping for the administrator. No endpoint, secret,
// arbitrary destination or policy change is sent from this form.
function profileDraft(d) {
  if (!orgRole("security_admin") || !d.deployment_id) return;
  const fields = [
    field("映射编号", "profile"),
    field("Teleport 节点 UUID", "node_id"),
    field("Remote Ops 个人账号", "operator"),
    field("Teleport 个人账号", "user"),
    field("受限的主机登录身份", "login"),
    field("复核级别", "level", "routine", [
      ["routine", "日常运维 · 单人复核"],
      ["elevated", "高级维护 · 双人复核"],
    ]),
  ];
  const out = node("code", "bindingDraft"),
    status = node("small", "muted");
  const copy = button(
    "复制映射片段",
    async () => {
      await navigator.clipboard.writeText(out.textContent);
      status.textContent = "已复制。由管理员复核后合并至服务端 profiles，当前权限未改变。";
    },
    "primary",
  );
  function update() {
    const x = Object.fromEntries(fields.map((f) => [f.lastChild.name, f.lastChild.value.trim()]));
    const ok =
      [x.profile, x.operator, x.login].every((k) => /^[a-zA-Z0-9_-]{1,64}$/.test(k)) &&
      !/^(root|administrator|system)$/i.test(x.login) &&
      /^[a-zA-Z0-9_.@+-]{1,128}$/.test(x.user) &&
      /^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(x.node_id) &&
      !/^0+(-0+)+$/.test(x.node_id);
    out.hidden = copy.disabled = !ok;
    out.textContent = ok
      ? JSON.stringify({ ...x, device_id: d.device_id, deployment_id: d.deployment_id })
      : "";
    status.textContent = ok
      ? "已生成本部署的映射草稿。账号归属、节点和主机权限仍需网关管理员复核。"
      : "请填写个人映射和有效节点 UUID，禁止特权登录身份。";
  }
  for (const f of fields) f.oninput = update;
  update();
  sheet(
    "配置身份映射 · " + d.asset_code,
    [
      facts([
        ["部署编号", d.deployment_id],
        ["实际生效位置", "服务端 OPS_TELEPORT_AUDIT.profiles"],
      ]),
      node("p", "guide", "只在当前浏览器生成映射片段，不开通登录。请勿输入密码、密钥或验证码。"),
      ...fields,
      out,
      status,
      sheetActions(
        button("返回网关检查", () => gatewayCheck(d)),
        copy,
      ),
    ],
    [],
    "remote",
  );
}
