Object.assign(paths, {
  desk: "M3 3h7v9H3z M14 3h7v5h-7z M3 16h7v5H3z M14 12h7v9h-7z",
  incidents: "M4 3h16v18H4z M8 8h8M8 12h8M8 16h4",
  inbox: "M3 5h18v14H3z M3 6l9 7 9-7",
  routes: "M6 3h4v5H6z M14 16h6v5h-6z M3 16h6v5H3z M8 8v4h9v4 M6 16v-4h2",
  probes: paths.link,
  repairs: paths.refresh,
  tasks: paths.refresh,
});
Object.assign(labels, {
  remediation: "故障处置",
  assigned: "待处置",
  executing: "处置中",
  closed: "已结单",
  failed: "失败",
  cancelled: "已取消",
  fired: "触发告警",
});
Object.assign(messages, {
  repair_not_ready: "设备不可用、故障已恢复、方案已变更或正在变更中，请刷新核对。",
  updater_not_ready: "更新组件未就绪、已被占用或实报版本不符。请查看存量设备迁移。",
  signed_package_required: "缺少已签名的候选版本或原版本。",
  new_approval_required: "本批次已失败或回退。请终止余下目标并重新申请。",
  device_busy: "设备正在处置或变更中，请先核对原任务。",
  invalid_probe: "请填写本机 HTTP 健康地址，使用 127.0.0.1 和明确的端口，不含参数。",
  incident_changed: "工单或审批已变化，请刷新后核对负责人、状态和执行期限。",
  recovery_pending:
    "尚未满足结单条件。请确认原告警已恢复且没有复发，等候处置与恢复之后的新心跳、有效指标和健康探针。",
  handoff_blocked: "实施检查未通过。请复核批次状态、授权窗口、操作冲突、配置和前后两个版本的签名材料。",
  handoff_closed: "实施窗口已关闭，或批次已暂停、完成。请刷新后核对。",
  source_unhealthy: "设备须在线、采样新鲜、采集正常且各服务健康。请先排除异常。",
});
const incidentFor = (id) => stage.cases.find((c) => c.alert_id === id);
const caseById = (id) => stage.cases.find((c) => c.id === id);
const taskFor = (id) => approvals.find((a) => a.approval_id === id);
const caseTitle = (c) => [c.dimension, labels[c.rule] || c.rule].filter(Boolean).join(" · ");
const alertTitle = (a) => caseTitle({ rule: a.rule_id, dimension: a.dimension });
const ownReview = (a) =>
  pendingApproval(a) && a.first_review?.reviewer !== me.user_id &&
  orgRole("approver") &&
  a.applicant !== me.user_id &&
  !(["bind_role","inspect_grant"].includes(a.action) && a.parameters.user_id === me.user_id);
const toExecute = (a) => a.state === "approved" && !a.consumed && a.action !== "remote_session" && !isAutomatic(a) && a.applicant === me.user_id;
const activeCase = (c) => c.state !== "closed";
const mine = (c) => c.owner === me.user_id && activeCase(c);
const inboxUnread = (n) => !n.read;
const reviewing = (c) =>
  c.state === "assigned" && ["pending", "approved"].includes(c.review) && !taskFor(c.approval_id)?.consumed;
function caseState(c) {
  if (repairPending(c)) return repairStates[c.job.state];
  if (reviewing(c)) return c.review === "approved" ? "待开始" : "待审批";
  if (c.state === "verifying") return c.recovered ? "待验证结单" : "等待恢复";
  if (c.state === "assigned" && c.recovered) return "已恢复待核实";
  return labels[c.state];
}
const taskRows = () => stage.batches.flatMap((b) => b.targets.map((t) => ({ b, t })));
function deskTiles() {
  return [
    [
      "待接手",
      alerts.filter(notTaken).length,
      "活动告警 " + alerts.filter((a) => a.state === "firing").length,
      "alerts",
      "amber",
      "alerts",
      "unclaimed",
    ],
    [
      "我的工单",
      [...stage.cases,...patrolTicketSummary()].filter(mine).length,
      "待验证 " + [...stage.cases,...patrolTicketSummary()].filter((c) => mine(c) && c.state === "verifying").length,
      "incidents",
      "",
      "incidents",
      "mine",
    ],
    [
      "待我审批",
      approvals.filter(ownReview).length,
      "独立复核",
      "approvals",
      "purple",
      "approvals",
      "review",
    ],
    [
      "待我执行",
      approvals.filter(toExecute).length,
      "批准后需手动执行",
      "releases",
      "green",
      "approvals",
      "execute",
    ],
  ];
}
function jobs() {
  const items = stage.patrol.issues.filter(i=>!i.closed && (!i.owner || i.owner===me.user_id)).map(i=>
    ["巡视异常",patrolChecks[i.kind]+" · "+i.name,device(i.device_id)?.asset_code,i.updated,findingState(i),"跟踪",()=>findingSheet(i)]);
  for (const a of alerts.filter(notTaken)) {
    const d = device(a.device_id),
      ok = d && can("operator", d);
    items.push([
      "活动告警",
      alertTitle(a),
      d?.name || a.device_id,
      a.fired_at,
      "待接手",
      ok ? "接手建单" : "时间线",
      () => (ok ? ack(a) : timeline(a)),
    ]);
  }
  for (const a of approvals.filter((a) => ownReview(a) || toExecute(a))) {
    items.push([
      ownReview(a) ? "独立审批" : "已批准",
      labels[a.action],
      a.ticket + " · " + a.applicant,
      a.redeem_by,
      "截止",
      ownReview(a) ? "审批" : "执行",
      () => review(a),
    ]);
  }
  for (const c of stage.cases.filter(mine)) {
    if (reviewing(c) && toExecute(taskFor(c.approval_id) || {})) continue;
    items.push([
      "故障工单",
      caseTitle(c),
      device(c.device_id)?.name || c.device_id,
      c.updated,
      caseState(c),
      "处理工单",
      () => caseDetail(c),
    ]);
  }
  for (const { b, t } of taskRows().filter(
    ({ b, t }) =>
      ["running", "paused"].includes(b.state) && ["ready", "verifying", "unconfirmed"].includes(t.state),
  )) {
    items.push([
      "变更任务",
      batchName(b),
      device(t.device_id)?.name,
      t.deadline || b.created_at,
      b.state === "paused" ? "已暂停" : labels[t.state],
      b.automatic ? "查看自动任务" : t.state === "ready" ? "实施检查" : "核对结果",
      () => batchDetail(b),
    ]);
  }
  for (const b of stage.batches.filter(
    (b) =>
      ["running", "paused"].includes(b.state) &&
      b.targets.every((t) => !["ready", "verifying", "unconfirmed"].includes(t.state)),
  ))
    items.push([
      "变更任务",
      batchName(b),
      b.rollout_id,
      b.created_at,
      b.state === "paused" ? "已暂停" : "等待放行",
      "核对批次",
      () => batchDetail(b),
    ]);
  for (const n of stage.flow.inbox.filter(inboxUnread))
    items.push([
      "站内通知",
      noticeTitle(n),
      noticeObject(n),
      n.at,
      noticePhase(n),
      "查看通知",
      () => noticeDetail(n),
    ]);
  const grouped=new Set([...patrolOpen().filter(i=>!i.owner||i.owner===me.user_id),...stage.cases.filter(mine),...alerts.filter(notTaken)].map(i=>i.device_id));
  for (const d of devices.filter(x=>needsAttention(x)&&!grouped.has(x.device_id)))
    items.push([
      "设备异常",
      d.name,
      d.asset_code,
      d.heartbeat_at,
      d.link !== "online"
        ? labels[d.link]
        : d.degraded
          ? "采集降级"
          : d.health === "unhealthy"
            ? "服务异常"
            : "采样异常",
      "设备详情",
      () => detail(d),
    ]);
  const order=["活动告警","故障工单","漏巡提醒","巡视异常","独立审批","已批准","变更任务","设备异常","站内通知"];
  if(dutyExpired())for(const x of dutyPending()){
    const d=device(x.device_id);
    if(dutyEligible(d))items.push(["漏巡提醒",d.name,d.asset_code,onDuty().due,"待补巡","补巡",()=>patrolForm([d])]);
  }
  return items.sort((a,b)=>order.indexOf(a[0])-order.indexOf(b[0]));
}
function workflowRows(add, matches) {
  if (view === "repairs") return repairRows(add,matches);
  if (view === "desk") {
    for (const [kind, title, who, at, state, label, act] of jobs()) {
      if (matches(kind, title, who, state))
        add(
          badge(kind === "活动告警" ? "firing" : kind === "已批准" ? "approved" : "", kind),
          pair(title, who),
          state,
          time(at),
          button(label, act),
        );
    }
    return ["类型", "事项 / 关联对象", "状态", "发生或截止时间", "下一步"];
  }
  if (view === "incidents") {
    patrolTickets(add,matches);
    for (const c of stage.cases) {
      const d = device(c.device_id);
      if (!fits(c) || !matches(c.id, c.device_id, c.alert_id, c.owner, d?.name, caseTitle(c), caseState(c)))
        continue;
      add(
        pair(caseTitle(c), d?.name || c.device_id),
        pair(c.id.slice(0, 10), c.owner),
        badge(c.state === "closed" ? "active" : "pending", caseState(c)),
        badge(c.recovered ? "recovered" : "firing"),
        time(c.updated),
        button(mine(c) ? "处理" : "详情", () => caseDetail(c)),
      );
    }
    return ["故障 / 设备", "工单 / 负责人", "工单状态", "监控状态", "最后更新", "操作"];
  }
  if (view === "inbox") {
    for (const n of stage.flow.inbox) {
      const d = device(n.device_id);
      if (fits(n) && matches(n.rule, noticeTitle(n), noticeObject(n), n.ref, noticePhase(n), n.device_id, d?.name))
        add(
          pair(noticeTitle(n), noticeObject(n)),
          badge(n.message ? (n.read ? "": "pending"):n.kind === "fired" ? "firing" : "recovered", noticePhase(n)),
          time(n.at),
          n.read ? "已读" : "未读",
          button("查看通知", () => noticeDetail(n)),
        );
    }
    return ["通知 / 关联对象", "事件", "时间", "阅读状态", "操作"];
  }
  if (view === "routes") {
    if(stage.notices.channels && noticeTab!=="internal") return messageRows(add,matches);
    for (const r of stage.flow.routes) {
      if (matches(r.group_id, groupName(r.group_id), r.recipient, r.on_call))
        add(
          groupName(r.group_id),
          badge(r.enabled ? "active" : "disabled", r.enabled ? "已启用" : "未启用"),
          r.on_call || "未排班",
          r.recipient || "未设置",
          r.webhook ? "已登记" : "未配置",
          row(button("通知设置", () => editRoute(r)),
            orgRole("monitoring_admin") && button("安排值班", () => planShift(null, r.group_id))),
        );
    }
    return ["设备组", "站内通知", "当前主值", "备用接收人", "旧版 Webhook", "操作"];
  }
  if (view === "probes") {
    for (const d of devices.filter((d) => d.state === "enabled")) {
      const p = probePlan(d),
        live = d.services || [],
        expected = Object.keys(p?.checks || {}),
        missing = expected.filter((k) => !live.some((s) => s.target === k));
      if (!matches(d.name, d.device_id, d.asset_code, ...expected, ...live.map((s) => s.target))) continue;
      add(
        pair(d.name, d.asset_code),
        pair(
          live.map((s) => s.target).join("、") || "暂无上报",
          missing.length ? "待上报 " + missing.join("、") : p ? "计划 v" + p.version : "",
        ),
        live.length ? badge(d.health) : "—",
        time(
          live
            .map((s) => s.checked_at)
            .sort()
            .at(-1),
        ),
        row(
          button("服务详情", () => serviceDetail(d)),
          can("monitoring_admin", d) && button("配置探针", () => editProbes(d)),
          monitorLink(d),
        ),
      );
    }
    return ["设备", "服务 / 计划", "业务健康", "最近检查", "操作"];
  }
  for (const item of taskRows()) {
    const { b, t } = item,
      d = device(t.device_id);
    if (
      !fits(item) ||
      !matches(batchName(b), b.rollout_id, b.approval_id, t.device_id, t.deployment_id, t.operation_id, d?.name)
    )
      continue;
    add(
      pair(d?.name || t.device_id, batchName(b)),
      badge(
        t.state === "verified" ? "active" : t.state === "unconfirmed" ? "failed" : "pending",
        phaseLabel(t),
      ),
      pair(labels[b.state], b.rollout_id.slice(0, 10)),
      time(t.deadline),
      button(b.automatic ? "查看自动任务" : t.state === "ready" ? "实施检查" : "查看结果", () => batchDetail(b)),
    );
  }
  return ["设备 / 变更", "任务状态", "所属批次", "验收期限", "操作"];
}
function noticeDetail(n) {
  if(n.message) return messageDetail(n);
  const c = incidentFor(n.alert_id),
    a = alerts.find((x) => x.alert_id === n.alert_id);
  sheet(
    "站内通知",
    [
      facts([
        ["设备", device(n.device_id)?.name],
        ["事件", labels[n.kind]],
        ["阅读状态", n.read ? "已读" : "未读"],
        ["规则", labels[n.rule] || n.rule],
        ["时间", time(n.at)],
      ]),
      sheetActions(
        c && button("查看工单", () => caseDetail(c)),
        a && button("时间线", () => timeline(a)),
        a && notTaken(a) && can("operator", device(a.device_id)) && button("接手建单", () => ack(a)),
      ),
    ],
    n.read ? [] : [["标为已读", async (_, key) => {
      await api("/workflow/inbox/" + n.alert_id + "/" + n.version, {}, { key });
      return () => {
        const current = stage.flow.inbox.find((x) => x.alert_id === n.alert_id && x.version === n.version);
        if (current) noticeDetail(current);
        else show("通知已读。请到告警记录核对后续进度。");
      };
    }]],
  );
}
function editRoute(r) {
  const picks = r.choices.map((id) => [id, id]);
  const desc = node(
    "p",
    "guide",
    "触发告警时先通知当班主值，无排班时发给备用人员。恢复时优先通知工单负责人。维护窗口内按规则静默，企业微信、钉钉与邮件由组织监控管理员在「外部渠道」单独配置。",
  );
  if (!picks.length && !r.recipient)
    return sheet("通知设置", [desc, ...operatorGuide()]);
  if (r.recipient && !r.choices.includes(r.recipient)) picks.push([r.recipient, r.recipient + " · 已失效"]);
  sheet(
    "通知设置 · " + groupName(r.group_id),
    [
      desc,
      field("站内通知", "enabled", r.enabled ? "yes" : "no", [
        ["yes", "启用"],
        ["no", "关闭"],
      ]),
      field("备用接收人", "recipient", r.recipient || "", picks),
    ],
    [
      [
        "保存设置",
        async (f, key) => {
          await api(
            "/workflow/routes/" + r.group_id,
            { ...f, enabled: f.enabled === "yes", version: r.version },
            { key },
          );
          return () => {
            change("routes", "", r.group_id);
            show(groupName(r.group_id) + " 的站内通知已" + (f.enabled === "yes" ? "启用。" : "关闭。"));
          };
        },
      ],
    ],
  );
}
function caseDetail(c) {
  if (!c) throw Error("工单已变化，请刷新。");
  const d = device(c.device_id),
    a = taskFor(c.approval_id),
    src = alerts.find((x) => x.alert_id === c.alert_id);
  const navigation = row(
      src && button("原始告警", () => timeline(src)),
      d && monitorLink(d),
      a && button("审批详情", () => review(a)),
      activeCase(c) && refreshRecord("刷新工单", () => caseDetail(caseById(c.id))),
  );
  const content = [
    facts([
      ["工单号", c.id],
      ["设备", d?.name || c.device_id],
      ["告警", caseTitle(c)],
      ["负责人", c.owner],
      ["进度", caseState(c)],
      ["监控恢复", c.recovered ? time(c.recovered) : "等待监控恢复"],
      ...(c.plan
        ? [
            ["处置方案", c.plan],
            ["授权截止", time(c.until)],
          ]
        : []),
    ]),
    navigation,
  ];
  if(c.automatic) content.push(repairFacts(c));
  const actions = sheetActions();
  const doIt = (k, label) => button(label, () => caseAction(c, k, label),
    ["close","finish","resolve","start"].includes(k) ? "primary" : k === "failed" ? "link danger" : "link");
  if (mine(c) && can("operator", d)) {
    if (c.state === "assigned" && !reviewing(c)) {
      if(!c.recovered && c.rule==="service_down"){
        const plans=availablePlans(readiness(d)).filter(p=>p.probe===c.dimension && applicablePlan(readiness(d),p));
        if(plans.length) actions.append(button("申请自动处置",()=>requestAutomatic(c,plans),"primary"));
        else if(readiness(d)) actions.append(button("检查自动处置条件",()=>repairList(d)));
      }
      actions.append(
        button("申请处置", () => requestFix(c), actions.querySelector(".primary") ? "" : "primary"),
        c.recovered ? doIt("resolve", "自行恢复结单") : node("small", "muted", "监控恢复后可自行恢复结单。"),
      );
    }
    if (reviewing(c) && toExecute(a || {})) actions.append(doIt("start", "开始处置"));
    if (!c.job && c.state === "executing" && Date.parse(c.until) > Date.now())
      actions.append(doIt("finish", "提交处置结果"));
    if (c.state === "verifying")
      actions.append(c.recovered ? doIt("close", "核实恢复并结单") : node("small", "muted", "等待告警恢复，再刷新工单核实结单。"));
    if (!c.job && c.state === "executing" && Date.parse(c.until) <= Date.now())
      actions.append(node("small", "error", "处置授权已过期。请记录未通过原因，再申请处置。"));
    if(c.job?.state==="unconfirmed") actions.append(doIt("failed","人工核实并解除占用"));
    if (!repairPending(c) && ["executing", "verifying"].includes(c.state)) actions.append(doIt("failed", "处置未通过"));
    actions.append(doIt("note", "补充记录"));
  }
  if (["assigned", "verifying"].includes(c.state) && !reviewing(c) && (mine(c) || can("monitoring_admin", d)))
    actions.append(doIt("transfer", "转派"));
  if (!actions.querySelector("button")) navigation.classList.add("sheetActions");
  content.push(actions, node("strong", "", "处理时间线"));
  const trail = node("div", "caseTrail");
  const kinds = {
    open: "接手建单",
    request: "申请处置",
    approve: "已批准",
    deny: "已拒绝",
    revoke: "已撤回",
    transfer: "转派",
    note: "补充记录",
    start: "开始处置",
    finish: "提交结果",
    failed: "未通过",
    close: "结单",
    resolve: "自行恢复",
  };
  for (const e of c.events) {
    const item = pair(e.kind.startsWith("agent_") ? "自动处置 · "+repairStates[e.details.state] : (kinds[e.kind] || e.kind) + " · " + e.actor, time(e.at));
    item.append(node("p", "", e.note + (e.details.to ? " → " + e.details.to : "")));
    if (e.details.heartbeat_at)
      item.append(
        node("small", "", "验证心跳 " + time(e.details.heartbeat_at) + " · 采样版本 " + e.details.snapshot),
      );
    trail.append(item);
  }
  content.push(trail);
  sheet("故障工单", content, [], "incidents");
}
function requestFix(c) {
  sheet(
    "申请处置",
    [
      facts([
        ["关联工单", c.id],
        ["设备", device(c.device_id).name],
        ["故障", caseTitle(c)],
      ]),
      field("现场处置方案与验证方式", "plan", c.plan || ""),
      reason(),
    ],
    [
      [
        "提交申请",
        (f, key) =>
          apply(
            "remediation",
            device(c.device_id),
            { incident_id: c.id, version: c.version, plan: f.plan },
            { ...f, ticket: c.id },
            key,
          ),
      ],
    ],
  );
}
async function caseAction(c, action, label) {
  const parts = [
    facts([
      ["设备", device(c.device_id)?.name],
      ["工单", c.id],
      ["处置方案", c.plan || "未提交"],
    ]),
  ];
  if (action === "transfer"){
    const users=(await dutyUsers(c.device_id,true)).filter(x=>x!==c.owner);
    if(!users.length)throw Error("当前设备没有其他可接手的值班运维人员。");
    parts.push(field("接手人用户名","recipient","",[["","选择已授权人员"],...users.map(x=>[x,x])]));
  }
  if (action === "start")
    parts.push(
      node("p", "guide", "确认后占用本次审批。请按批准方案在现场处置，完成后回到工单提交实际结果。"),
    );
  if (["close", "resolve"].includes(action))
    parts.push(node("p", "guide", "平台将核对原始恢复事件、最新心跳及采样，异常未消除时无法结单。"));
  parts.push(
    field(
      ["close", "resolve"].includes(action)
        ? "恢复依据与结论"
        : action === "finish"
          ? "实际操作与结果"
          : "说明",
      "note",
    ),
  );
  sheet(label, parts, [
    [
      label,
      async (f, key) => {
        await api(
          "/incidents/" + c.id,
          { action, ...f, approval_id: action === "start" ? c.approval_id : undefined },
          { key, etag: c.version },
        );
        return () => caseDetail(caseById(c.id));
      },
    ],
  ]);
}
const probePlan = (d) => stage.flow.probes.find((x) => x.device_id === d.device_id);
function serviceDetail(d) {
  const p = probePlan(d),
    live = d.services || [],
    parts = [
      facts([
        ["设备", d.name],
        ["最近心跳", time(d.heartbeat_at)],
        ["已上报", live.length + " 项"],
      ]),
    ];
  for (const s of live) parts.push(pair(s.target + " · " + labels[s.health], time(s.checked_at)));
  if (p) {
    const env = JSON.stringify(p.checks);
    parts.push(
      node("strong", "", "探针计划 v" + p.version),
      node("code", "", "OPS_PROBES=" + env),
      node(
        "small",
        "",
        "在本机 Agent 服务设置 OPS_PROBES 并按维护流程重启。请核对上报名称与时间，设备不会回传实际地址。",
      ),
      button("复制环境变量值", async () => {
        await navigator.clipboard.writeText(env);
        parts[0].after(node("small", "", "已复制 JSON 值。"));
      }),
    );
  }
  if (!live.length) parts.push(node("small", "", "未收到服务采样，请核对配置、连接和服务日志。"));
  parts.push(sheetActions(monitorLink(d), can("monitoring_admin", d) && button("配置探针", () => editProbes(d))));
  sheet("服务健康", parts);
}
function editProbes(d) {
  const p = probePlan(d),
    inputs = node("div");
  let n = 0;
  function appendCheck(k = "", url = "") {
    const i = n++,
      line = node("div", "checkPair");
    line.append(
      field("服务名", "k" + i, k),
      field("本机健康地址", "u" + i, url),
      button("移除", () => line.remove(), "link danger"),
    );
    inputs.append(line);
  }
  for (const [k, v] of Object.entries(p?.checks || {})) appendCheck(k, v);
  if (!p) appendCheck();
  sheet(
    "探针计划 · " + d.name,
    [
      node(
        "p",
        "guide",
        "示例 api 和 http://127.0.0.1:8080/health。最多 32 项，仅支持本机 HTTP 健康地址，禁止口令与查询参数。保存后须在现场应用完整计划。",
      ),
      inputs,
      button("添加服务", () => appendCheck()),
    ],
    [
      [
        "保存并查看部署配置",
        async (f, key) => {
          const entries = Object.keys(f)
            .filter((k) => k.startsWith("k"))
            .map((k) => [f[k].trim(), f["u" + k.slice(1)].trim()]);
          if (new Set(entries.map((x) => x[0])).size !== entries.length) throw Error("服务名不可重复。");
          await api(
            "/workflow/probes/" + d.device_id,
            { checks: Object.fromEntries(entries), version: p?.version || 0 },
            { key },
          );
          return () => serviceDetail(device(d.device_id));
        },
      ],
    ],
  );
}
function deviceWork(d) {
  const parts = [
    facts([
      ["设备", d.name],
      ["Agent", d.agent_version],
      ["当前部署", d.deployment_id],
      ["配置", d.config_version],
    ]),
    row(
      monitorLink(d),
      button("服务健康", () => serviceDetail(d)),
      can("monitoring_admin", d) && button("申请维护", () => maintenance(d)),
      orgRole("release_manager") && button("升级检查", () => planRelease(d)),
    ),
  ];
  const list = (label, items) => {
    parts.push(node("strong", "", label + " · " + items.length), ...items);
  };
  list(
    "关联工单",
    stage.cases
      .filter((c) => c.device_id === d.device_id)
      .map((c) => button(caseTitle(c) + " · " + caseState(c), () => caseDetail(c))),
  );
  list(
    "变更记录",
    taskRows()
      .filter(({ t }) => t.device_id === d.device_id)
      .map(({ b, t }) =>
        button(batchName(b) + " · " + labels[t.state] + " · " + time(b.created_at), () => batchDetail(b)),
      ),
  );
  list(
    "审批",
    approvals
      .filter((a) => a.targets.some((t) => t.device_id === d.device_id))
      .map((a) =>
        button(
          a.ticket +
            " · " +
            labels[a.action] +
            " · " +
            (a.consumed ? "已执行" : a.state === "pending" ? "待审批" : labels[a.state]),
          () => review(a),
        ),
      ),
  );
  sheet("设备运维记录", parts);
}
const assetFor = (d, v) => stage.flow.artifacts.find((x) => x.target === d?.target && x.version === v);
const inWindow = (d) =>
  windows
    .filter(
      (w) =>
        w.device_id === d.device_id &&
        !w.cancelled_at &&
        Date.parse(w.starts_at) <= Date.now() &&
        Date.parse(w.ends_at) > Date.now(),
    )
    .sort((a, b) => Date.parse(b.ends_at) - Date.parse(a.ends_at))[0];
const nextWindow = (d) => windows
  .filter((w) => w.device_id === d.device_id && !w.cancelled_at && Date.parse(w.starts_at) > Date.now())
  .sort((a, b) => Date.parse(a.starts_at) - Date.parse(b.starts_at))[0];
const sourceOk = (d) =>
  d?.state === "enabled" && !needsAttention(d) && !d.services?.some((x) => x.health !== "healthy");
const priorOk = (d) =>
  !!assetFor(d, d.agent_version) &&
  (d.config_version === 1 ||
    stage.configs.some((c) => c.target === d.target && c.version === d.config_version));
const newer = (v, old) => !!old && v.localeCompare(old, "en", { numeric: true }) > 0;
function initialCheck(d) {
  const w = inWindow(d), next = nextWindow(d);
  return facts([
    ["当前版本", d.agent_version || "等待上报"],
    ["自动升级", updateBlock(d) || "已就绪 · " + updaterOf(d).free_mib + " MiB 可用"],
    ["采样与健康", sourceOk(d) ? "正常" : "请排查连接、采集和服务"],
    ["回退材料", priorOk(d) ? "程序与配置已登记" : "缺少原签名程序或配置"],
    ["维护窗口", w ? "有效至 " + time(w.ends_at) : next ? "将于 " + time(next.starts_at) + " 开始" : "实施前需另行审批并执行"],
  ]);
}
function handoffPath(b, t) {
  return "/rollouts/" + b.rollout_id + "/devices/" + t.device_id;
}
async function downloadHandoff(b, t) {
  const r = await fetch("/api/v1" + handoffPath(b, t) + "/handoff", { cache: "no-store", redirect: "error" });
  if (!r.ok)
    throw Error(
      messages[(await r.json().catch(() => null))?.code] || "下载失败，请检查执行权限、批次状态和维护窗口。",
    );
  const a = node("a");
  a.href = URL.createObjectURL(await r.blob());
  a.download = "remote-ops-" + t.device_id + "-" + t.deployment_id + ".tar";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 30000);
}
function handoffControls(b, t, entries) {
  const d = device(t.device_id),
    x = stage.flow.checks.find((q) => q.rollout === b.rollout_id && q.device === t.device_id);
  if (!x || !d) return;
  const w = inWindow(d),
    pkg = assetFor(d, b.package_version);
  const source = stage.batches
    .find((old) => old.rollout_id === b.rollback_of)
    ?.targets.find((y) => y.device_id === t.device_id);
  const checks = [
    ["批次运行中", b.state === "running"],
    ["设备已启用且版本未变化", d.state === "enabled" && x.same_source],
    ["有效的设备证书", x.credential],
    ["独立审批与授权", x.permitted],
    ["维护窗口已开启", !!w],
    ["已登记目标签名包", !b.package_version || (pkg && (b.rollback_of || !pkg.recovery_only))],
    ...(!b.rollback_of
      ? [
          ["在线且采集与服务正常", sourceOk(d)],
          ["原程序与配置可回退", priorOk(d)],
        ]
      : []),
  ];
  if (t.state === "ready") {
    entries.push(facts(checks.map(([name, ok]) => [name, ok ? "通过" : "未通过"])));
    if (!w) {
      const next = nextWindow(d);
      if (next) entries.push(node("p", "guide", "最近的维护窗口将于 " + time(next.starts_at) + " 开始，届时请刷新验收结果。"));
      else if (can("monitoring_admin", d)) entries.push(button("申请维护窗口", () => maintenance(d)));
      entries.push(button("查看维护窗口", () => change("windows", "", d.device_id)));
    }
    const end = Math.min(Date.parse(w?.ends_at), Date.parse(x.authorized_until), Date.now() + 1800000);
    if (w)
      entries.push(
        node(
          "small",
          "",
          "实施截止 " + time(end) + "，须预留至少 " + stage.flow.observation_secs + " 秒持续健康观察。",
        ),
      );
    if (checks.every((x) => x[1]) && end > Date.now() + Number(stage.flow.observation_secs) * 1000) {
      entries.push(
        button(
          "准备现场实施",
          () => {
            const choice =
              source && source.state !== "verified"
                ? field("已在本机核对的部署状态", "journal", "", [
                    ["", "选择实际状态"],
                    ["current", "已切至目标部署"],
                    ["old", "切换前失败，仍在原部署"],
                  ])
                : null;
            sheet(
              "确认现场就绪",
              [
                facts([
                  ["设备", d.name],
                  ["设备 ID", d.device_id],
                  ["原部署", x.source],
                  ["目标", batchName(b)],
                  ["截止", time(end)],
                ]),
                node(
                  "p",
                  "advice",
                  "确认后立即切换平台的预期部署，旧心跳将不再计入。请先准备本机维护权限、备份和独立发布公钥。下载材料后需在现场执行切换。",
                ),
                choice,
                field("输入资产编号 " + d.asset_code + " 确认", "asset"),
              ],
              [
                [
                  "确认生成实施包",
                  async (f, key) => {
                    if (f.asset !== d.asset_code) throw Error("资产编号不匹配。");
                    await api(
                      handoffPath(b, t) + "/prepare",
                      { unswitched: f.journal === "old" },
                      { key, etag: b.version },
                    );
                    return () => batchDetail(stage.batches.find((q) => q.rollout_id === b.rollout_id));
                  },
                  "danger",
                ],
              ],
            );
          },
          "primary",
        ),
      );
    } else if (w && checks.every((x) => x[1]))
      entries.push(node("p", "error", "剩余时间不足，请延长实施窗口或重新申请。"));
  } else if (
    t.state === "verifying" &&
    x.handed_off &&
    b.state === "running" &&
    w &&
    Date.parse(t.deadline) > Date.now()
  ) {
    entries.push(
      node(
        "p",
        "guide",
        "现场核验签名和摘要，保留原证书、探针和状态目录。按包内说明切换程序与 OPS_PROFILE_FILE，重启后在此查看验收。",
      ),
      button("下载实施包", () => downloadHandoff(b, t), "primary"),
    );
  }
  if (["ready", "verifying", "unconfirmed"].includes(t.state))
    entries.push(
      button("刷新验收结果", async () => {
        await refresh();
        if (!unavailable && me) batchDetail(stage.batches.find((q) => q.rollout_id === b.rollout_id));
      }),
    );
}
// Open a new, editable request. Never silently widen scope or choose a substitute target.
function staleRollout(a) {
  if (a.action !== "rollout") return false;
  return a.targets.some((t) => {
    const d = device(t.device_id), p = a.parameters;
    return !d || d.state !== "enabled" || d.deployment_id !== t.deployment_id ||
      (!p.rollback_of && ((p.package_version && !newer(p.package_version, d.agent_version)) ||
        (p.config && p.config.version <= d.config_version)));
  });
}
function reapply(a) {
  const d = device(a.targets[0]?.device_id), p = a.parameters;
  const invalid = () => {
    const key = approvalViews[a.action]?.find(canView);
    sheet("无法复用原申请", [
      node("p", "guide", "原对象、权限或版本已变化。请核对当前记录后重新发起。"),
      key && button("查看" + titles[key], () => change(key)),
      button("返回原申请", () => review(a)),
    ]);
    throw Error("未提交任何变更。");
  };
  const local = (v) => {
    const date = new Date(v);
    return new Date(date - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
  };
  let values = {};
  if (a.targets.some((t) => !device(t.device_id))) invalid();
  switch (a.action) {
    case "remote_session":
      if (!can("operator", d)) invalid();
      return remoteDesk(d);
    case "remediation": {
      const c = caseById(p.incident_id);
      if (!c || !mine(c) || c.state !== "assigned" || reviewing(c) || !can("operator", d)) invalid();
      requestFix(c);
      values = { plan: p.plan };
      break;
    }
    case "maintenance_window": {
      if (d.state !== "enabled" || !can("monitoring_admin", d)) invalid();
      const rule = p.rule_ids.length === 1 ? p.rule_ids[0] :
        p.rule_ids.includes("service_down") && p.rule_ids.includes("cpu_high") ? "all" : null;
      if (!rule) invalid();
      maintenance(d);
      values = { rule, starts_at: local(p.starts_at), ends_at: local(p.ends_at) };
      break;
    }
    case "rollout": {
      if (!orgRole("release_manager") || a.targets.some((t) => device(t.device_id).deployment_id !== t.deployment_id)) invalid();
      if (p.rollback_of) {
        const b = stage.batches.find((b) => b.rollout_id === p.rollback_of);
        const t = b?.targets.find((t) => t.device_id === d.device_id);
        if (!t || t.deployment_id !== d.deployment_id || !t.evidence?.previous_agent) invalid();
        requestRecovery(b, t);
      } else {
        planRelease(d);
        values = { trial: d.device_id, mode: p.automatic ? "auto" : "manual", limit: p.max_parallel,
          package: p.package_version || "keep", config: p.config?.version || "keep" };
        for (const t of a.targets.slice(1)) values["next_" + t.device_id] = true;
      }
      break;
    }
    case "bind_role": {
      if (!orgRole("security_admin") || !stage.accounts.items.some((u) => u.active && u.user_id === p.user_id)) invalid();
      grant(p.user_id);
      values = { user_id: p.user_id, role: p.role,
        scope: p.scope.scope === "org" ? "org" : p.scope.scope + ":" + (p.scope.group_id || p.scope.device_id),
        valid_from: local(p.valid_from), valid_until: local(p.valid_until) };
      break;
    }
    case "rotate":
      if (d.state !== "enabled" || !can("device_admin", d)) invalid();
      rotate(d);
      break;
    case "move_group": {
      const choices = groupChoices().filter(([id]) => id !== d.group_id);
      if (!can("device_admin", d) || !choices.some(([id]) => id === p.group_id)) invalid();
      move(d, choices);
      values = { group_id: p.group_id };
      break;
    }
    case "schedule": {
      if (!orgRole("monitoring_admin")) invalid();
      const shift = stage.shifts.find((s) => s.shift_id === p.cancel_shift_id);
      if (p.cancel_shift_id && (!shift || shift.cancelled_at || Date.parse(shift.ends_at) <= Date.now())) invalid();
      planShift(shift, p.group_id);
      if (!shift) values = { group_id: p.group_id, user_id: p.user_id, tier: p.tier,
        starts_at: local(p.starts_at), ends_at: local(p.ends_at) };
      break;
    }
    case "rule_change": {
      const rule = stage.rules.find((r) => r.rule_id === p.rule_id);
      if (!orgRole("monitoring_admin") || (rule?.version || 0) !== p.expected_version) invalid();
      editRule(rule);
      values = { metric: p.metric, severity: p.severity, high: p.trigger_min_pct, low: p.recover_max_pct,
        count: p.trigger_windows, clear: p.recover_windows,
        ...(rule ? { disabled: p.disabled ? "yes" : "no" } : { rule_id: p.rule_id }) };
      break;
    }
    default: invalid();
  }
  const fields = $("edit").elements;
  if (!fields.namedItem("reason")) return; // A prerequisite dialog is already open.
  if (fields.namedItem("ticket")) values.ticket = a.ticket;
  values.reason = a.reason;
  for (const [name, value] of Object.entries(values)) {
    const input = fields.namedItem(name);
    if (!input || (input.options && !Array.from(input.options).some((o) => o.value === String(value)))) {
      review(a);
      invalid();
    }
    if (input.type === "checkbox") input.checked = value;
    else input.value = value;
  }
  if (a.action === "rollout") fields.namedItem("mode")?.dispatchEvent(new Event("change", { bubbles: true }));
  if (a.action === "bind_role") fields.namedItem("user_id")?.dispatchEvent(new Event("change"));
  const expired = Date.parse(values.ends_at || values.valid_until) <= Date.now() ||
    (a.action === "maintenance_window" && Date.parse(values.starts_at) <= Date.now() - 3600000);
  if (expired) {
    for (const name of ["starts_at", "ends_at", "valid_from", "valid_until"]) {
      const field = fields.namedItem(name);
      if (field) field.value = "";
    }
  }
  $("sheetBody").prepend(node("p", "guide", (expired ? "原时间范围已失效，请重新选择起止时间。其他内容已带入，请核对后提交。" :
    "已带入原申请，请核对范围、时间和版本后提交新申请。") +
    (a.revocation_note || a.review_note || "")));
}

const updatePhases = {
  queued: "等待窗口与设备领取", downloading: "下载与验签", trial: "试运行验收",
  accept: "等待本机确认", committed: "已确认新版", revert: "等待保护性回退",
  restoring: "回退后验收中", restored: "已回退并验收", failed: "升级前检查失败",
  blocked: "回退失败，需排查", cancelled: "已取消",
};
const updateReasons = {
  local_recovery: "本机启动失败、重启或确认超时",
  staging_failed: "备用目录写入或验签失败，保留原版",
  degraded: "健康检查失败",
  recovery_failed: "本机恢复失败，请保留身份目录并检查服务和磁盘",
  mismatch: "实报版本或配置不符", health_timeout: "心跳、采样或观察时间未达标",
};
const phaseLabel = (t) => t.state === "waiting" ? "等待前一批" :
  updatePhases[t.update?.phase] || labels[t.state] || t.state;
const updaterOf = (d) => stage.flow.updaters?.find((u) => u.device_id === d.device_id);
function updateBlock(d) {
  const u = updaterOf(d);
  if (!u) return "未验证，请先迁移";
  if (!u.current) return "更新组件超过 5 分钟未联系";
  if (!u.matches || u.deployment !== d.deployment_id) return "部署或签名程序摘要待复核";
  if (u.free_mib < 128) return "可用空间不足 128 MiB";
  return "";
}
function migrationGuide(initial) {
  const enabled = devices.filter((d) => d.state === "enabled");
  const list = stage.catalogInfo?.items || [];
  const detail = node("div");
  const entries = [node("p", "muted",
    "首次迁移只安装更新组件，保留设备 ID、证书、监控程序和历史数据。自 0.2.4 起系统服务安装包可包含该组件。已就绪设备无需重复迁移。")];
  if (enabled.length) {
    const pick = field("选择设备", "device", initial?.device_id || "", enabled.map((d) => [d.device_id, d.name + " · " + d.asset_code]));
    const show = () => {
      const d = device(pick.lastChild.value), u = updaterOf(d);
      detail.replaceChildren(facts([
        ["平台", labels[d.target]], ["当前版本", d.agent_version], ["自动升级", updateBlock(d) || "已就绪"],
        ["自动处置", readiness(d)?.ready ? "已连接，请核对方案" : "未就绪，请在处置方案中检查接入"],
        ["更新组件", u?.updater], ["最近联系", u ? time(u.seen_at) : "尚未收到更新检查"],
        ["可用空间", u && u.free_mib + " MiB"], ["本机 SHA-256", u?.digest],
      ]));
    };
    pick.lastChild.onchange = show;
    show();
    entries.push(pick, detail, button("刷新组件状态", refreshRecordAction));
    async function refreshRecordAction() {
      const id = pick.lastChild.value;
      await refresh();
      if (me && !unavailable && $("sheet").open && pick.isConnected) migrationGuide(device(id));
    }
  }
  entries.push(node("p", "", "下载目标平台的签名 ZIP，完整解压后使用管理员权限先检查再迁移。可通过已有软件分发系统执行。平台本机安装在 /data 的设备，两条 Linux 命令末尾都要追加 --server。"));
  entries.push(facts([["Linux 检查","sudo bash install.sh --check"],["Linux 迁移","sudo bash install.sh --migrate"],
    ["Windows 检查",".\\install.ps1 -CheckOnly"],["Windows 迁移",".\\install.ps1 -Migrate"]]));
  for (const [target, title] of systems) {
    const pkg = list.find((p) => p.target === target && p.default && p.sha256 && !p.archived &&
      (p.version === "0.2.4" || newer(p.version, "0.2.4")));
    entries.push(pkg ? button(title + " · 下载 " + pkg.version + " 迁移包", () => installerDownload(pkg))
      : node("small","",title + " · 请先核对默认首装包，需支持迁移的 0.2.4 或更高版本。"));
  }
  entries.push(button("查看安装包管理", () => change("installers")));
  entries.push(node("small", "", "迁移后约一分钟刷新核对。未就绪时禁止自动发布。已迁移设备无需重复安装。"));
  sheet("存量设备迁移", entries);
}
