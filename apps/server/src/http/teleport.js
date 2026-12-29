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
function hostPermissions(selected) {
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
