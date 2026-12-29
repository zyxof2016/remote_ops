// Each action reuses the existing scoped API. Only a device administrator
// can install a native binding. A health check alone grants no control.
function serviceIssues(d, probe) {
  const matches = (x) => x.device_id === d.device_id && (!probe || x.dimension === probe);
  const open = stage.cases.filter((c) => matches(c) && c.rule === "service_down" && activeCase(c));
  const firing = alerts.filter((a) => matches(a) && a.rule_id === "service_down" && a.state === "firing");
  const unassigned = firing.filter((a) => !incidentFor(a.alert_id));
  return { open, firing, unassigned, total: open.length + unassigned.length };
}
function serviceQueue(d, probe) {
  const { open, unassigned } = serviceIssues(d, probe);
  const items = [];
  for (const a of unassigned) items.push(pair(alertTitle(a), "等待接手"), remoteIncident(a));
  for (const c of open) {
    const a = taskFor(c.approval_id);
    items.push(
      pair(caseTitle(c), caseState(c) + " · " + c.owner + " · " + c.id),
      row(
        button("查看工单", () => caseDetail(c), "primary"),
        a && ownReview(a) && button("复核处置", () => review(a)),
      ),
    );
  }
  return items;
}
function serviceCenter(d) {
  const q = serviceIssues(d);
  const r = readiness(d);
  const closed = stage.cases
    .filter((c) => c.device_id === d.device_id && c.rule === "service_down" && !activeCase(c))
    .sort((a, b) => Date.parse(b.updated) - Date.parse(a.updated))
    .slice(0, 3);
  sheet(
    "故障处置 · " + d.asset_code,
    [
      facts([
        ["未恢复服务告警", q.firing.length],
        ["未结工单", q.open.length],
        ["可用处置方案", availablePlans(r).length],
        ["处置通道", r?.ready ? "已连接" : "等待设备上报"],
      ]),
      node(
        "p",
        "guide",
        q.total
          ? "接手告警并建单，由负责人选择处置方案。审批后 Agent 执行一次，验收通过后由负责人结单。"
          : "当前没有待处理的服务故障。例行巡检和变更核验可从主动维护发起。",
      ),
      ...serviceQueue(d),
      closed.length && node("strong", "sectionLabel", "最近结单"),
      ...closed.map((c) =>
        row(
          pair(c.dimension, time(c.updated)),
          button("工单详情", () => caseDetail(c)),
        ),
      ),
      sheetActions(
        refreshRecord("刷新处置", () => serviceCenter(device(d.device_id))),
        button("服务授权", () => serviceAccess(d)),
        r && button("处置方案", () => repairList(d)),
      ),
    ],
    [],
    "incidents",
  );
}

function serviceAccess(d) {
  const r = readiness(d);
  const admin = can("monitoring_admin", d);
  const bindings = r?.native || {};
  const plans = availablePlans(r);
  const checks = probePlan(d)?.checks || {};
  const names = new Set([
    ...Object.keys(checks),
    ...(d.services || []).map((s) => s.target),
    ...Object.keys(bindings),
    ...Object.keys(r?.probes || {}),
  ]);
  const parts = [
    facts([
      ["设备", d.asset_code + " · " + (labels[d.target] || d.target)],
      ["处置能力", r?.ready ? "已连接 · " + time(r.last_seen) : "未上报或已过期"],
      ["本机服务", Object.keys(bindings).length + " 项"],
      ["启用且匹配的原生方案", plans.filter((p) => p.service).length + " 项"],
    ]),
    node(
      "p",
      "guide",
      "先配置探针，再由设备管理员在本机授权具体服务。确认 Agent 已上报后，监控管理员可启用方案。每次执行仍需故障工单和独立审批。",
    ),
  ];
  if (!names.size) parts.push(node("small", "muted", "尚无探针或服务上报，先登记业务探针。"));
  for (const alias of names) {
    const s = d.services?.find((x) => x.target === alias);
    const v = Object.hasOwn(bindings, alias) ? bindings[alias] : null;
    const matched = plans.filter((p) => p.probe === alias && p.service);
    const enabled = r?.plans.filter((p) => p.enabled && p.probe === alias && p.service) || [];
    const notes = [
      Object.hasOwn(checks, alias) ? "已登记" : "无探针计划",
      s ? labels[s.health] + " · " + time(s.checked_at) : "未收到采样",
    ];
    const access = v ? [v.start && "启动", v.restart && "重启"].filter(Boolean).join("、") : "";
    parts.push(
      node("strong", "sectionLabel", alias),
      facts([
        ["业务探针", notes.join(" · ")],
        ["原生服务", v?.service || "未绑定"],
        ["本机动作", !r?.ready ? "待核实" : access || "只读"],
        ["可用方案", matched.map((x) => repairActions[x.action]).join("、") || "无"],
        [
          "下一步",
          !r?.ready
            ? "核对 Agent 版本和处置通道"
            : v?.blocked
              ? unitResults[v.blocked] || "检查本机权限"
              : !v
                ? "若需自动处置，请申请本机授权"
                : !access
                  ? "等待设备管理员授权"
                  : !s
                    ? "等待服务采样"
                    : !matched.length
                      ? "启用与本机授权一致的方案"
                      : v.manager === "systemd"
                        ? "systemd 在执行时核验权限"
                        : "SCM 动作已上报",
        ],
      ]),
      row(
        admin && !v && r?.ready && button("配置本机授权", () => bindingDraft(d, alias)),
        admin && r?.ready && v && access && button("配置处置方案", () => editRepair(d, null, false, alias)),
        ...enabled.map(
          (p) => admin && button("停用" + repairActions[p.action], () => editRepair(d, p, true)),
        ),
      ),
    );
  }
  parts.push(
    sheetActions(
      refreshRecord("重新检测", () => serviceAccess(device(d.device_id))),
      button("探针配置", () => serviceDetail(d)),
      r && button("处置方案", () => repairList(d)),
    ),
  );
  sheet("服务授权 · " + d.asset_code, parts, [], "repairs");
}
function bindingDraft(d, alias) {
  const r = readiness(d);
  if (!can("monitoring_admin", d) || !r?.ready || Object.hasOwn(r.native || {}, alias))
    return serviceAccess(d);
  const linux = d.target?.startsWith("linux_");
  const name = field(linux ? "systemd 服务单元" : "Windows 服务名", "unit");
  name.lastChild.placeholder = linux ? "orders.service" : "OrdersService";
  name.lastChild.maxLength = 128;
  const actions = [["start", "仅启动已停止服务"]];
  if (Object.hasOwn(r.probes, alias))
    actions.push(["restart", "仅重启运行异常服务"], ["both", "启动及异常重启"]);
  const action = field("允许的动作", "permission", "start", actions);
  const output = node("code", "bindingDraft"),
    note = node("small", "muted");
  const copy = button(
    "复制配置片段",
    async () => {
      await navigator.clipboard.writeText(output.textContent);
      note.textContent = "已复制。请设备管理员在本机复核并合并，保留原有授权。";
    },
    "primary",
  );
  function update() {
    const service = name.lastChild.value.trim(),
      op = action.lastChild.value;
    const denied = workRooms?.protected_service_prefixes;
    const stem = service.toLowerCase().replace(/\.service$/, "");
    const invalid =
      !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/.test(service) ||
      service.includes("..") ||
      (linux && !service.endsWith(".service")) ||
      (!linux && d.target !== "windows_x86_64") ||
      !denied?.length ||
      denied.some((p) => stem.startsWith(p)) ||
      !/^[A-Za-z0-9_-]{1,64}$/.test(alias) ||
      Object.values(r.native || {}).some((v) => v.service.toLowerCase() === service.toLowerCase()) ||
      Object.keys(r.native || {}).length >= 16;
    copy.disabled = !!invalid;
    output.hidden = !!invalid;
    output.textContent = invalid
      ? ""
      : JSON.stringify({ [alias]: { service, start: op !== "restart", restart: op !== "start" } });
    note.textContent = invalid
      ? "请填入合法、未重复的独立服务名，排除系统和平台服务。最多绑定 16 项。"
      : "仅生成单项 OPS_NATIVE_SERVICES 配置，未写入设备。";
  }
  name.oninput = action.onchange = update;
  update();
  sheet(
    "配置本机授权 · " + alias,
    [
      facts([
        ["设备", d.asset_code],
        ["探针别名", alias],
        ["部署", d.deployment_id],
      ]),
      name,
      action,
      output,
      note,
      node(
        "p",
        "guide",
        "设备管理员核对服务归属和依赖，将片段合并到受保护的 Agent 配置。仅授予该服务所需的 " +
          (linux ? "polkit" : "SCM") +
          " 权限。在维护窗口重启监控 Agent，再重新检测。撤权时先停用方案，确认在途任务结束后移除本机授权。",
      ),
      sheetActions(
        button("返回服务授权", () => serviceAccess(d)),
        copy,
      ),
    ],
    [],
    "repairs",
  );
}

function maintenanceBlock(d) {
  if (!can("operator", d)) return "需设备运维权限";
  if (!remoteReady(d)) return "等待在线设备和新采样";
  if (!(d.services || []).some((s) => s.health === "healthy")) return "需要健康探针";
  if (!d.services.some((s) => s.health === "healthy" && !serviceIssues(d, s.target).total))
    return "先处理未结工单";
  return "";
}
function maintenanceCheck(d) {
  const current = remoteSessions(d).find(remoteOwn);
  if (current) return current.state === "approved" ? openRemote(current) : review(current);
  const block = maintenanceBlock(d);
  if (!block) return requestPlan(d, false, true);
  sheet(
    "主动维护 · 接入检查",
    [
      facts([
        ["设备", d.asset_code],
        ["当前状态", block],
      ]),
      node("p", "guide", "主动维护需要已启用的在线设备、新鲜采样和没有待处理故障的健康探针。"),
      sheetActions(
        button("查看探针", () => serviceDetail(d)),
        button("故障处置", () => serviceCenter(d)),
        refreshRecord("重新检测", () => maintenanceCheck(device(d.device_id))),
      ),
    ],
    [],
    "remote",
  );
}
function maintenanceProgress(d, s) {
  const p = s.data.session.parameters,
    probe = p.probe,
    events = s.data.events;
  const last = events.findLast((e) => e.details.kind === "inspect");
  const start = events.find((e) => e.details.kind === "begin");
  const before = start?.details.result.probe;
  const sample = d.services?.find((x) => x.target === probe);
  const checked = last?.details.result.services.find((x) => x.target === probe);
  const queue = serviceQueue(d, probe);
  const ready =
    Date.parse(d.heartbeat_at) > Date.parse(last?.at) &&
    Date.parse(sample?.checked_at) > Date.parse(last?.at);
  const accepted = events.find((e) => e.details.kind === "accept");
  const recheck = alerts.some(
    (a) =>
      a.device_id === d.device_id &&
      a.rule_id === "service_down" &&
      a.dimension === probe &&
      Date.parse(a.fired_at) >= Date.parse(start?.at) &&
      Date.parse(a.recovered_at) >= Date.parse(last?.at),
  );
  const status = accepted
    ? "已完成"
    : queue.length
      ? "先核对关联告警和工单"
      : !start
        ? "等待维护前检查"
        : !last
          ? "等待首次巡检"
          : sample?.health !== "healthy"
            ? "等待服务恢复"
            : recheck || checked?.health !== "healthy"
              ? "恢复后请重新巡检"
              : ready
                ? "可提交验收"
                : "等待巡检后的新心跳和健康采样";
  const box = node("div", "operationProgress");
  box.append(
    pair("主动维护 · " + probe, status),
    facts([
      ["维护前", before ? time(before.checked_at) + " · " + labels[before.health] : "待检查"],
      ["最近巡检", checked ? time(last.at) + " · " + labels[checked.health] : "未巡检"],
      ["当前探针", sample ? time(sample.checked_at) + " · " + labels[sample.health] : "未上报"],
    ]),
  );
  if (!accepted) box.append(...queue);
  box.append(
    row(
      button("故障处置", () => serviceCenter(d)),
      button("服务授权", () => serviceAccess(d)),
    ),
  );
  return box;
}
function operationEntries(d, current) {
  const root = node("div", "operationEntries");
  const entry = (label, hint, open, emphasis = false) => {
    const b = button(label, open, "operationEntry");
    b.setAttribute("aria-label", label);
    b.append(node("small", emphasis ? "attention" : "", hint));
    root.append(b);
  };
  const r = readiness(d),
    q = serviceIssues(d);
  const native = Object.values(r?.native || {}).filter((v) => v.start || v.restart).length;
  const plans = availablePlans(r).filter((p) => p.service).length;
  entry(
    "服务授权",
    !r?.ready
      ? "处置通道未就绪"
      : native
        ? native + " 个本机授权 · " + plans + " 项方案"
        : "无原生授权 · 去配置",
    () => serviceAccess(d),
  );
  entry("主动维护", current ? "已有申请 · 查看进度" : maintenanceBlock(d) || "预约巡检与验收", () =>
    maintenanceCheck(d),
  );
  entry("故障处置", q.total ? q.total + " 项待处理" : "无待办 · 查看结单", () => serviceCenter(d), !!q.total);
  entry("网关接入", hostPending(d).length ? "有待核验回执" : "身份、MFA 与录像", () => gatewayCheck(d), !!hostPending(d).length);
  return root;
}
